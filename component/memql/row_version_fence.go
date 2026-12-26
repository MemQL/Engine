package memql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

// ErrRowVersionChanged means the read that authorized a write is no longer
// current. The caller must read and decide again, never blindly repeat effects.
var ErrRowVersionChanged = errors.New("row version changed before the write committed")

// IsRowVersionChanged reports whether err is ErrRowVersionChanged, whether it
// arrives wrapped or flattened to its text by a hop that does not wrap (an
// automation step's result, a bus reply). A caller deciding a lost race on it
// needs both.
func IsRowVersionChanged(err error) bool {
	return err != nil && (errors.Is(err, ErrRowVersionChanged) || strings.Contains(err.Error(), ErrRowVersionChanged.Error()))
}

// rowVersionLost is ErrRowVersionChanged, with the row that has another version by now.
type rowVersionLost struct{ id string }

func (*rowVersionLost) Error() string { return ErrRowVersionChanged.Error() }
func (*rowVersionLost) Unwrap() error { return ErrRowVersionChanged }

type rowVersionFence struct {
	concept, id string
	version     time.Time
}
type rowVersionFencesKey struct{}

// ContextWithRowVersionFence requires a row to retain its observed version
// until a mutation commits. A zero version requires the row to be absent.
// Fences compose, restrict writes only, and grant no read/write authority.
//
// The compare, advisory transaction lock and mutation use ONE connection.
// All writers of an ownership row must participate in this protocol; this is
// not a lock against arbitrary SQL or an old, unfenced engine process. The
// fence covers durable writes, not external calls or before-write effects.
func ContextWithRowVersionFence(ctx context.Context, concept, rowID string, version time.Time) context.Context {
	concept = strings.TrimSpace(concept)
	rowID = strings.TrimSpace(rowID)
	if rowID != "" && !strings.HasPrefix(rowID, concept+":") {
		rowID = concept + ":" + rowID
	}
	fences := append([]rowVersionFence(nil), rowVersionFences(ctx)...)
	fences = append(fences, rowVersionFence{concept: concept, id: rowID, version: version.UTC().Truncate(time.Microsecond)})
	return context.WithValue(ContextWithFreshRead(ctx), rowVersionFencesKey{}, fences)
}

// HasRowVersionFence reports whether the caller already supplied the witness
// for this row. Adapters must preserve it rather than silently refresh it.
func HasRowVersionFence(ctx context.Context, concept, rowID string) bool {
	concept = strings.TrimSpace(concept)
	rowID = strings.TrimSpace(rowID)
	if rowID != "" && !strings.HasPrefix(rowID, concept+":") {
		rowID = concept + ":" + rowID
	}
	for _, f := range rowVersionFences(ctx) {
		if f.concept == concept && f.id == rowID {
			return true
		}
	}
	return false
}
func rowVersionFences(ctx context.Context) []rowVersionFence {
	fences, _ := ctx.Value(rowVersionFencesKey{}).([]rowVersionFence)
	return fences
}

// lockRowVersions holds the versions of one row still until the transaction is over: a
// write that is fenced on the row waits, and so does another holder. Whoever takes the lock of
// all authority too takes the two in the order that accountAuthorityLock says.
func lockRowVersions(ctx context.Context, tx bun.Tx, concept, rowID string) error {
	if !strings.HasPrefix(rowID, concept+":") {
		rowID = concept + ":" + rowID
	}
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(1296387415, hashtext(?))`, rowID)
	return err
}

// lockVersionsOfRows is lockRowVersions for many rows of one concept. They are named by their
// whole ids, and in the order of everybody who takes more than one of these locks.
func lockVersionsOfRows(ctx context.Context, tx bun.Tx, ids []string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(1296387415, hashtext(id)) FROM unnest(?::text[]) AS id`, pgdialect.Array(ids))
	return err
}

// checkRowVersionFences executes inside the mutation's own transaction. A
// killed database session rolls back the mutation along with its locks.
//
// Everybody takes the locks in one order: people first, as the write does that ends all of
// a person's access (address_shown.go), and then by id.
func (e *MemQLEngine) checkRowVersionFences(ctx context.Context, tx bun.Tx) error {
	fences := append([]rowVersionFence(nil), rowVersionFences(ctx)...)
	sort.Slice(fences, func(i, j int) bool {
		if person := fences[i].concept == conceptIdentityUser; person != (fences[j].concept == conceptIdentityUser) {
			return person
		}
		return fences[i].id < fences[j].id
	})
	for _, f := range fences {
		if f.concept == "" || f.id == "" || f.id == f.concept+":" {
			return fmt.Errorf("row version fence requires a concept and row id")
		}
		if e.concepts == nil {
			return fmt.Errorf("row version fence requires a concept registry")
		}
		if _, err := e.concepts.Get(f.concept); err != nil {
			return fmt.Errorf("row version fence: %w", err)
		}
		if err := lockRowVersions(ctx, tx, f.concept, f.id); err != nil {
			return err
		}
		var at time.Time
		err := versionsOfOneID(tx.NewSelect().Model((*memorynodes.MemoryNode)(nil)).ModelTableExpr(`"MemoryNodes" AS mn`).Column("createdAt").Where("concept = ?", f.concept), f.id, false).Limit(1).Scan(ctx, &at)
		if errors.Is(err, sql.ErrNoRows) {
			if f.version.IsZero() {
				continue
			}
			return &rowVersionLost{f.id}
		}
		if err != nil {
			return err
		}
		if f.version.IsZero() || !at.Equal(f.version) {
			return &rowVersionLost{f.id}
		}
	}
	return nil
}

// fenceWriteTarget records the version whose payload is about to be merged.
// A concurrent write invalidates the entire decision rather than losing fields.
func (e *MemQLEngine) fenceWriteTarget(ctx context.Context, concept, rowID string) (context.Context, error) {
	if HasRowVersionFence(ctx, concept, rowID) {
		return ctx, nil
	}
	at, err := e.latestRowVersion(ctx, concept, rowID)
	if err != nil {
		return nil, err
	}
	return ContextWithRowVersionFence(ctx, concept, rowID, at), nil
}

// latestRowVersion is when the newest version of one row was written, or zero
// when the row has none: the witness a fenced write is checked against, and
// the version a write stamps its own after (VersionTimeAfter), so a writer
// whose clock lags the last writer's still writes the newest version.
func (e *MemQLEngine) latestRowVersion(ctx context.Context, concept, rowID string) (time.Time, error) {
	canonical := rowID
	if !strings.HasPrefix(canonical, concept+":") {
		canonical = concept + ":" + canonical
	}
	db := e.database()
	if db == nil {
		return time.Time{}, fmt.Errorf("row version fence requires a database")
	}
	var at time.Time
	err := versionsOfOneID(db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).ModelTableExpr(`"MemoryNodes" AS mn`).Column("createdAt").Where("concept = ?", concept), canonical, false).Limit(1).Scan(ctx, &at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, err
	}
	return at, nil
}

func fenceWriteClock(ctx context.Context, concept, rowID string, params *memorynodes.CreateParams) {
	if !strings.HasPrefix(rowID, concept+":") {
		rowID = concept + ":" + rowID
	}
	for _, f := range rowVersionFences(ctx) {
		if f.concept != concept || f.id != rowID || f.version.IsZero() {
			continue
		}
		now := time.Now()
		if params.Clock != nil {
			now = params.Clock()
		}
		at := VersionTimeAfter(f.version, now)
		params.Clock = func() time.Time { return at }
	}
}
