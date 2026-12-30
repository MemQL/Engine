// Package authactivity owns retention for v1:identity:authActivity -- the
// routine authentication-mechanics log split out of the audit log in
// memql#4328.
//
// # Why this deletes and the audit sweep does not
//
// v1:identity:auditEvent has a daily automation (auditEventRetentionSweep,
// dsl/identity/logic.memql) that COUNTS candidate rows and changes nothing,
// because MemQL has no delete() mutation and an append-only audit log cannot
// be soft-deleted via active=false without changing what the log means.
//
// authActivity is a different kind of record and needs a different answer. It
// is one row per refresh-token rotation and one per PAT-authenticated request:
// two orders of magnitude more volume than the audit log, with value that
// decays in weeks. Leaving it to grow forever is not a compliance posture, it
// is a table nobody pruned.
//
// So this job deletes from the node table DIRECTLY, bypassing the engine's
// versioning model on purpose, on the pattern component/node/delivery_store_pg.go
// already established for the mesh delivery substrate. Two consequences worth
// stating rather than leaving to be rediscovered:
//
//   - It removes EVERY VERSION past the window, not only the latest of a row.
//     MemoryNodes is keyed (id, createdAt); deleting the newest version alone
//     would leave the older ones behind as rows no read ever returns.
//   - Nothing else is notified. There is no graph event, no CDC row and no
//     subscriber fan-out for these deletions, which is correct for a
//     retention sweep and would not be for a user-visible delete.
//
// # What depends on the window
//
// Refresh-token reuse detection (memql#4329) reaches back exactly as far as
// these rows survive: a replayed token is recognised by matching a
// retiredTokenHash some rotation recorded, and once the row is pruned the
// replay is indistinguishable from a stale cookie. The default 30 days exceeds
// both the 14-day idle timeout and the 30-day refresh-token TTL, so a token
// older than the window is already dead on its own account -- which is what
// makes the limit safe rather than merely documented.
package authactivity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/metrics"
)

// ConceptID is the concept whose rows this job prunes.
const ConceptID = "v1:identity:authActivity"

const (
	// DefaultBatchSize bounds one DELETE. Large enough that a busy cluster
	// drains in a handful of statements, small enough that no single
	// statement holds locks across a meaningful slice of the hypertable.
	DefaultBatchSize = 1000

	// DefaultInterval is how often the sweep runs. Daily: the window is
	// measured in days, so a finer cadence buys nothing and a coarser one
	// lets a burst sit past its retention.
	DefaultInterval = 24 * time.Hour
)

// batchDeleter is the one operation this package performs against storage.
// An interface so the LOOP can be tested without a database -- what the SQL
// does is covered by prune_db_test.go against real Postgres.
//
// TWO COUNTS, because they answer different questions. `found` is how many
// versions the batch selected, which is what the LIMIT bounded and therefore the
// only number the drained-yet test can compare against. `deleted` is how many it
// removed, which is what the counter reports. It is less when a sibling's sweep
// removed some of them meanwhile, and that does not mean that nothing is left.
type batchDeleter interface {
	deleteOlderThan(ctx context.Context, cutoff time.Time, limit int) (found, deleted int64, err error)
}

// Pruner hard-deletes authActivity rows past the retention window.
//
// Safe to run on every identity replica. Deletes are idempotent -- a row a
// sibling already removed simply is not there -- so concurrent sweeps race
// harmlessly and neither errors. That is the same multi-node posture
// delivery_store_pg.go's SweepOlderThan records, and it is why there is no
// advisory lock here: a lock would serialize the replicas for no correctness
// gain and add a failure mode (a dropped lock under a transaction pooler) that
// the work itself does not have.
type Pruner struct {
	// DB returns the database handle. A func so the caller can hand over a
	// getter resolved at boot without this package caring how it was built.
	DB func() *sql.DB

	// Retention is the window. Rows older than now-Retention are deleted.
	// Zero is REFUSED rather than defaulted: a zero window means "delete
	// everything up to this instant", and guessing on behalf of a caller who
	// left it unset would be the worst possible guess.
	Retention time.Duration

	// Interval between sweeps. Zero uses DefaultInterval.
	Interval time.Duration

	// BatchSize bounds one DELETE. Zero or negative uses DefaultBatchSize.
	BatchSize int

	Logger *slog.Logger

	// Now is injectable for tests. Nil uses time.Now.
	Now func() time.Time

	// deleter is the storage operation. Nil resolves to the Postgres
	// implementation over DB.
	deleter batchDeleter
}

// ErrNoRetentionWindow is returned when Retention is not positive.
var ErrNoRetentionWindow = errors.New("authactivity: retention window must be positive")

// Run sweeps once and then on every Interval until ctx is done. Intended to be
// started as a goroutine at boot.
//
// It sweeps IMMEDIATELY rather than after the first interval. A pod that
// restarts daily would otherwise never prune at all, which is the failure mode
// where the job exists, is wired, and does nothing.
func (p *Pruner) Run(ctx context.Context) {
	p.sweep(ctx)
	ticker := time.NewTicker(p.interval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.sweep(ctx)
		}
	}
}

// sweep runs one prune and logs the outcome. Errors are logged, never fatal:
// a retention job that took the node down would be worse than one that is
// behind.
func (p *Pruner) sweep(ctx context.Context) {
	started := p.now()
	deleted, err := p.PruneOnce(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		p.log().Warn("auth activity retention sweep failed",
			slog.Int64("deleted", deleted),
			slog.String("error", err.Error()),
			slog.String("component", "identity"))
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	// ONE LINE PER RUN, including the zero-row run. A sweep that logs only
	// when it deletes something is indistinguishable from a sweep that is not
	// running, which is precisely the question an operator asks of it.
	p.log().Info("auth activity retention sweep",
		slog.Int64("deleted", deleted),
		slog.String("older_than", p.cutoff().Format(time.RFC3339)),
		slog.Duration("took", p.now().Sub(started)),
		slog.String("component", "identity"))
}

// PruneOnce deletes every row past the window, in bounded batches, and returns
// how many it removed.
//
// On an error mid-sweep it returns the count deleted SO FAR alongside the
// error: those rows are gone either way, and a caller that reported only the
// error would under-count the metric by a whole batch on every hiccup.
func (p *Pruner) PruneOnce(ctx context.Context) (int64, error) {
	if p.Retention <= 0 {
		return 0, ErrNoRetentionWindow
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	del, err := p.resolveDeleter()
	if err != nil {
		return 0, err
	}

	cutoff := p.cutoff()
	limit := p.batchSize()
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		found, deleted, err := del.deleteOlderThan(ctx, cutoff, limit)
		total += deleted
		if err != nil {
			metrics.AuthActivityPruned(total)
			return total, err
		}
		// A SHORT batch means the window is drained. Stopping only on zero
		// would cost one extra round trip per sweep, forever.
		if found < int64(limit) {
			break
		}
	}
	metrics.AuthActivityPruned(total)
	return total, nil
}

func (p *Pruner) resolveDeleter() (batchDeleter, error) {
	if p.deleter != nil {
		return p.deleter, nil
	}
	if p.DB == nil {
		return nil, errors.New("authactivity: no database handle")
	}
	db := p.DB()
	if db == nil {
		return nil, errors.New("authactivity: database handle is nil")
	}
	return &pgDeleter{db: db}, nil
}

func (p *Pruner) cutoff() time.Time { return p.now().Add(-p.Retention) }

func (p *Pruner) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now().UTC()
}

func (p *Pruner) batchSize() int {
	if p.BatchSize <= 0 {
		return DefaultBatchSize
	}
	return p.BatchSize
}

func (p *Pruner) interval() time.Duration {
	if p.Interval <= 0 {
		return DefaultInterval
	}
	return p.Interval
}

func (p *Pruner) log() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.Default()
}

// pgDeleter is the real storage operation.
type pgDeleter struct{ db *sql.DB }

// staged-data: MUST-NOT-GATE -- a staged row omitted here becomes PERMANENTLY
// UNPRUNABLE. This sweep is the only thing that ever deletes from
// v1:identity:authActivity (the DSL has no delete() mutation), so a row it
// cannot see is a row nothing will ever remove: the log grows without bound,
// and the retention window that memql#4329's reuse-detection limit rests on
// silently stops holding while the counter still reports work being done.
//
// It is also moot, and saying so matters as much as the bug: authActivity is
// engine-owned and written by exactly one Go sink on the authentication path
// (component/identity.ActivitySink). It is not a promoted authoring concept,
// nothing stages its rows, and there is no seam through which a staged one
// could arrive. Gating would therefore buy nothing and cost the above.
//
// expiredVersions picks the versions of rows that are past the cutoff, within one
// stretch of time.
//
// THREE THINGS IN THE PREDICATE, each load-bearing:
//
//   - `concept = $1` scopes the sweep. Without it the whole graph would go.
//   - the range of "createdAt" is one chunk's (expired). It is what keeps the read
//     to that chunk.
//   - the CASE on `occurredAt` is what makes it CORRECT against the field the
//     concept actually documents as the event time. It is wrapped in a CASE
//     rather than cast directly because a malformed value would abort the
//     whole statement, and one bad row must not stop retention for every other
//     row; CASE is the idiom Postgres guarantees evaluates in order. A row
//     whose occurredAt is unreadable falls back to createdAt, which for an
//     append-only log written at the moment of the event is the same instant
//     to within milliseconds.
//
// Each version is judged by itself, and goes once it is past the cutoff. So none
// is left behind when a newer one of its row has gone.
const expiredVersions = `
SELECT id, "createdAt"
  FROM "MemoryNodes"
 WHERE concept = $1
   AND "createdAt" >= $2 AND "createdAt" < $3
   AND (CASE
          WHEN payload->>'occurredAt' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T'
          THEN (payload->>'occurredAt')::timestamptz
          ELSE "createdAt"
        END) < $4
 %s
 LIMIT $5`

// expired asks for up to limit expired versions, chunk by chunk and the oldest
// first. ask runs one statement and answers how many it found.
//
// A BATCH HAS TO COST WHAT IT DELETES, and not what the backlog holds: one that
// reads the whole of a large backlog runs into the statement timeout, and then
// every sweep does. No index has the order of time. A plain chunk is read by its
// index of concept and id, so that a late batch does not pass again what lies
// before its rows. A compressed one is read as it is stored, which is by concept
// and time: that is one packed batch after the other, and the delete unpacks no
// more than those (component/database/compressed_rows.go).
func expired(ctx context.Context, tx *sql.Tx, cutoff time.Time, limit int, ask func(query string, args ...any) (int, error)) error {
	chunks, err := database.MemoryNodesChunks(ctx, tx)
	if err != nil {
		return err
	}
	for _, chunk := range chunks {
		if limit <= 0 || !chunk.From.Before(cutoff) {
			break
		}
		order, to := "ORDER BY id", chunk.To
		if chunk.Compressed {
			order = ""
		}
		if cutoff.Before(to) {
			to = cutoff
		}
		found, err := ask(fmt.Sprintf(expiredVersions, order), ConceptID, chunk.From, to, cutoff, limit)
		if err != nil {
			return err
		}
		limit -= found
	}
	return nil
}

// version is the full key of one version of a row.
type version struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

// staged-data: MUST-NOT-GATE -- see above. This half deletes exactly the versions
// that the read selected, so a gate here could only ever DISAGREE with it: the
// sweep would loop on rows it selects again and never removes.
const deleteVersions = `
DELETE FROM "MemoryNodes" m
 USING jsonb_to_recordset($1::jsonb) AS d(id text, at timestamptz)
 WHERE m.concept = $2 AND m.id = d.id AND m."createdAt" = d.at
   AND m."createdAt" BETWEEN $3 AND $4`

func (d *pgDeleter) deleteOlderThan(ctx context.Context, cutoff time.Time, limit int) (found, deleted int64, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("authactivity: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := database.LiftUnpackingLimit(ctx, tx); err != nil {
		return 0, 0, fmt.Errorf("authactivity: %w", err)
	}
	var versions []version
	if err := expired(ctx, tx, cutoff, limit, func(query string, args ...any) (int, error) {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		before := len(versions)
		for rows.Next() {
			var one version
			if err := rows.Scan(&one.ID, &one.At); err != nil {
				return 0, err
			}
			versions = append(versions, one)
		}
		return len(versions) - before, rows.Err()
	}); err != nil {
		return 0, 0, fmt.Errorf("authactivity: select expired versions: %w", err)
	}
	for _, portion := range database.PortionsByAge(versions, func(v version) time.Time { return v.At }) {
		keys, err := json.Marshal(portion.Rows)
		if err != nil {
			return 0, 0, err
		}
		result, err := tx.ExecContext(ctx, deleteVersions, string(keys), ConceptID, portion.From, portion.To)
		if err != nil {
			return 0, 0, fmt.Errorf("authactivity: delete expired versions: %w", err)
		}
		n, _ := result.RowsAffected()
		deleted += n
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("authactivity: delete expired versions: %w", err)
	}
	return int64(len(versions)), deleted, nil
}
