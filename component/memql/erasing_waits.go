package memql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// erasing_waits.go -- when nobody is erased although their days are over (person_erasing.go).
//
// THE DAYS ARE COUNTED BY CLOCKS, and the node and its database often have the same one. So a
// clock that was set wrong, and a store that is older than it seems, must not erase anybody:
//
//   - A node compares its clock with the time that it ran. Where they differ by more than
//     clockMayDiffer since the last pass it erases nobody, until they agree again, the Owner
//     has said that it goes on, or the node is started anew. A host that slept is behind with
//     the time that it ran, and for less than a day that is no difference if the database
//     has the same time of day.
//   - As a node starts, the newest entry of the log from more than an hour before is at most
//     logMayBeOld old. Otherwise the store is a backup from then, or the instance stood still
//     that long, and whoever was to be brought back in that time could not be. All nodes wait
//     then, until the Owner says that it goes on. So they do for a clock that went ahead by as
//     much. The hour is for what this node or another has written since. An instance where
//     nobody did anything for a day waits as well when it is started anew: that is on the safe
//     side, and only peopleRemoved tells the Owner.
//   - The day of a removal is not before what was stored of the person before it, and not in
//     the future.
//
// Each time that somebody is due and is not erased for this, the pass says so as an error.

const (
	clockMayDiffer = 5 * time.Minute
	logMayBeOld    = 24 * time.Hour
	logOfTheStart  = time.Hour
	overdueAfter   = 3 * time.Hour // the pass comes every hour
)

const (
	erasingWaits  = "erasing_waits"
	erasingGoesOn = "erasing_goes_on"
)

// Why it waits, for the Owner and Managers.
const (
	waitsForTheLog   = "This instance stood still for more than a day, or it was restored from a backup. So nobody's data is erased until the Owner says that it goes on."
	waitsForTheClock = "The clock of a server went ahead by more than a day. So nobody's data is erased until the Owner says that it goes on."
)

// ErasingWait is that nobody's data is erased for now.
type ErasingWait struct {
	Since time.Time
	Why   string
}

// erasingClock is what a node knows of its clock since the last pass.
type erasingClock struct {
	mu     sync.Mutex
	judged bool // the log was looked at after the start
	set    bool
	wall   time.Time
	ran    time.Duration
	ended  time.Time                                  // when the Owner last let it go on, as it was known then
	read   func() (wall time.Time, ran time.Duration) // a test's own
}

var nodeStarted = time.Now()

func (c *erasingClock) now() (time.Time, time.Duration) {
	if c.read != nil {
		return c.read()
	}
	now := time.Now()
	return now.Round(0), now.Sub(nodeStarted)
}

// ahead is how much further the clock went than the node ran since the last time that they
// agreed. there is the clock of the database, and ended when the Owner last let it go on. The
// caller holds mu.
func (c *erasingClock) ahead(there, ended time.Time) time.Duration {
	wall, ran := c.now()
	if c.set && ended.Equal(c.ended) {
		ahead := wall.Sub(c.wall) - (ran - c.ran)
		slept := ahead > 0 && ahead < logMayBeOld && wall.Sub(there).Abs() <= clockMayDiffer
		if ahead.Abs() > clockMayDiffer && !slept {
			return ahead
		}
	}
	c.set, c.wall, c.ran, c.ended = true, wall, ran, ended
	return 0
}

// clockAhead is ahead, with what the database knows.
func (e *MemQLEngine) clockAhead(ctx context.Context) (time.Duration, error) {
	db := e.database()
	if db == nil {
		return 0, errNoDatabaseForCatalog
	}
	var there time.Time
	var ended sql.NullTime
	if err := db.QueryRowContext(ctx, `SELECT clock_timestamp(), (SELECT max(ended_at) FROM erasing_waits)`).Scan(&there, &ended); err != nil {
		return 0, fmt.Errorf("the clock of the database: %w", err)
	}
	return e.erasing.ahead(there, ended.Time), nil
}

// BeginErasing looks at the log and the clock as a node starts, before it lets anybody in. A
// pass does it where this could not.
func (e *MemQLEngine) BeginErasing(ctx context.Context) error {
	if on, err := ErasingIsOn(); err != nil || !on || !auth.PlacesDecide() {
		return err
	}
	e.erasing.mu.Lock()
	defer e.erasing.mu.Unlock()
	if _, err := e.clockAhead(ctx); err != nil {
		return err
	}
	return e.judgeTheLog(ctx)
}

func (e *MemQLEngine) judgeTheLog(ctx context.Context) error {
	if e.erasing.judged {
		return nil
	}
	db := e.database()
	if db == nil {
		return errNoDatabaseForCatalog
	}
	// Where the Owner has let it go on since that entry, they know of it.
	var old sql.NullBool
	if err := db.QueryRowContext(ctx, `WITH node AS (SELECT now() - ? * interval '1 second' AS started),
			log AS (SELECT max("createdAt") AS newest FROM "MemoryNodes", node WHERE concept IN (?) AND "createdAt" < started - ? * interval '1 second')
		SELECT newest < started - ? * interval '1 second' AND NOT EXISTS (SELECT 1 FROM erasing_waits WHERE ended_at > newest) FROM node, log`,
		int64(time.Since(nodeStarted)/time.Second), bun.In([]string{conceptIdentityAuditEvent, "v1:identity:authActivity"}),
		int64(logOfTheStart/time.Second), int64(logMayBeOld/time.Second)).Scan(&old); err != nil {
		return fmt.Errorf("how old the log is: %w", err)
	}
	if old.Bool { // an instance without an entry is new
		if err := e.erasingHasToWait(ctx, waitsForTheLog); err != nil {
			return err
		}
	}
	e.erasing.judged = true
	return nil
}

// clockHolds is an error while the clock of this node is not to be believed.
func (e *MemQLEngine) clockHolds(ctx context.Context) error {
	e.erasing.mu.Lock()
	defer e.erasing.mu.Unlock()
	ahead, err := e.clockAhead(ctx)
	if err != nil {
		return err
	}
	if err := e.judgeTheLog(ctx); err != nil {
		return err
	}
	if ahead == 0 {
		return nil
	}
	err = fmt.Errorf("the clock of this node went %s more than the node ran, so nobody is erased; set it right, or start the node anew where it is right", ahead.Round(time.Second))
	if ahead > logMayBeOld {
		err = errors.Join(err, e.erasingHasToWait(ctx, waitsForTheClock))
	}
	return err
}

// erasingHasToWait stores that every node waits for the Owner. Where they do it stays as it is.
func (e *MemQLEngine) erasingHasToWait(ctx context.Context, why string) error {
	return e.saveUnderAuthority(ctx, "", func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		done, err := tx.ExecContext(ctx, `INSERT INTO erasing_waits (since, why) VALUES (clock_timestamp(), ?) ON CONFLICT DO NOTHING`, why)
		if err != nil {
			return nil, nil, err
		}
		if stored, err := done.RowsAffected(); err != nil || stored == 0 {
			return nil, nil, err
		}
		return e.recordErasing(ctx, tx, nil, erasingWaits, map[string]any{"why": why})
	})
}

func (e *MemQLEngine) recordErasing(ctx context.Context, tx bun.Tx, by *memorynodes.MemoryNode, action string, detail map[string]any) (written []memorynodes.Node, refused, err error) {
	s, actor := &accountAccessState{users: map[string]memorynodes.MemoryNode{}}, ""
	if by != nil {
		actor = bareSpelling(by.ID)
		s.users[actor] = *by
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, actor, accountAuthorityMutation{}, "erasing")
	err = w.record(ctx, action, "account", primaryAccountBareId(), detail)
	return w.written, nil, err
}

// ErasingWaits answers that everybody waits for the Owner, or nil.
func (e *MemQLEngine) ErasingWaits(ctx context.Context) (*ErasingWait, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	var is ErasingWait
	err := db.NewRaw(`SELECT since, why FROM erasing_waits WHERE ended_at IS NULL`).Scan(ctx, &is.Since, &is.Why)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &is, err
}

// LetErasingGoOn is the Owner's word that whoever is due is erased again. saver is somebody in
// their own session, which the caller has asked, and since is what they were shown.
func (e *MemQLEngine) LetErasingGoOn(caller context.Context, saver, since string) error {
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	return e.saveUnderAuthority(caller, saver, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		by := team.person(saver)
		if by.Standing.Place != auth.PlaceOwner {
			return nil, roleRefused("erasing_not_yours", "Only the Owner says that the data of people who were removed is erased again."), nil
		}
		is, err := e.ErasingWaits(ctx)
		if err != nil {
			return nil, nil, err
		}
		if is == nil {
			return nil, roleRefused("erasing_not_waiting", "Nothing waits for this."), nil
		}
		if at, ok := dayOf(since); !ok || !at.Equal(is.Since) {
			return nil, refusedToLookAgain(), nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE erasing_waits SET ended_at = now(), ended_by = ? WHERE ended_at IS NULL`, by.ID); err != nil {
			return nil, nil, err
		}
		user := team.rows[by.ID].user
		return e.recordErasing(ctx, tx, &user, erasingGoesOn, map[string]any{"since": is.Since.UTC().Format(time.RFC3339Nano), "why": is.Why})
	})
}

// dayHolds is why the day of somebody's removal is not to be believed, or nil.
func dayHolds(ctx context.Context, tx bun.IDB, person string, removedAt any) (not, err error) {
	at, _ := dayOf(removedAt)
	var before sql.NullTime
	err = tx.NewRaw(`SELECT max("createdAt") FROM "MemoryNodes" WHERE concept = ? AND id IN (?) AND coalesce(payload->>'removedAt', '') <> ?`,
		conceptIdentityUser, bun.In([]string{person, conceptIdentityUser + ":" + person}), stringFromAny(removedAt)).Scan(ctx, &before)
	if err == nil && before.Valid && at.Before(before.Time.Add(-clockMayDiffer)) {
		not = fmt.Errorf("the day of their removal, %s, is before a change of their row of %s", at.UTC().Format(time.RFC3339), before.Time.UTC().Format(time.RFC3339))
	}
	return not, err
}

// whyOverdue is why the data of somebody is there though it should be erased for hours, for a
// person to read, or "". What only a sign-in node knows stands in its log.
func (e *MemQLEngine) whyOverdue(ctx context.Context, team *wholeTeam, person TickedPerson) (string, error) {
	row := accountRowPayload(team.rows[person.ID].user)
	if at, kept := dayOf(row["removedAt"]); !kept || time.Since(at) < RemovedDataStays+overdueAfter {
		return "", nil
	}
	if on, err := ErasingIsOn(); err != nil || !on {
		return "This instance keeps the data of people who were removed.", err
	}
	db := e.authorityReader(ctx)
	if db == nil {
		return "", errNoDatabaseForCatalog
	}
	s, err := loadAccountAccess(ctx, db, primaryAccountBareId())
	if err != nil {
		return "", err
	}
	if may, err := e.mayBeErased(ctx, db, team, s, person.ID); err != nil {
		return "", err
	} else if !may {
		return "This person belongs to a client's account, or one is theirs, so their data stays.", nil
	}
	if waits, err := e.ErasingWaits(ctx); err != nil {
		return "", err
	} else if waits != nil {
		return waits.Why, nil
	}
	if not, err := dayHolds(ctx, db, person.ID, row["removedAt"]); err != nil {
		return "", err
	} else if not != nil {
		return "The day of their removal can't be right: something of them was stored after it. Bring them back and remove them again.", nil
	}
	kinds, tables, err := unanswered(ctx, db)
	if err != nil {
		return "", err
	}
	files, err := filesUnanswered(ctx, db, person.ID)
	if err != nil {
		return "", err
	}
	if len(tables) > 0 {
		return fmt.Sprintf("No app says what becomes of the rows in the tables %s, so nobody is erased. Ask whoever runs this instance.", strings.Join(tables, ", ")), nil
	}
	if kinds != nil || files != nil {
		return "An app does not say yet what becomes of the records or files that it keeps. The log of the program names what is missing.", nil
	}
	return "It is tried again every hour. The log of the program says why it was not done.", nil
}

// removedInTheFuture is an error that names whoever has such a day.
func (e *MemQLEngine) removedInTheFuture(ctx context.Context) error {
	db := e.authorityReader(ctx)
	if db == nil {
		return errNoDatabaseForCatalog
	}
	var ids []string
	if err := db.NewRaw(`SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = ? ORDER BY id, "createdAt" DESC) people
		WHERE CASE WHEN `+removalDay+` ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' THEN (`+removalDay+`)::timestamptz > now() + ? * interval '1 second' ELSE false END
		ORDER BY id`, conceptIdentityUser, int64(clockMayDiffer/time.Second)).Scan(ctx, &ids); err != nil {
		return err
	}
	var all error
	for _, id := range ids {
		all = errors.Join(all, fmt.Errorf("erase %s: the day of their removal is in the future", bareSpelling(id)))
	}
	return all
}
