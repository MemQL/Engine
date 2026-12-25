// Package masterkey replaces an instance's master key while the instance goes
// on working: one node at a time goes through everything the instance has
// stored, every old version included, and seals again under the new key
// whatever the old key opens (component/secret, Replacement).
//
// The work can stop at any moment. A pass (runner.go) reads, seals, writes only
// over exactly what it read, and remembers its place. No value says which key it
// is sealed with, and nothing has to know: what the old key does not open is
// not its own, or was sealed again already. While the work goes on every node
// holds both keys, so each value opens, whichever of the two it is sealed with.
//
// Start opens a replacement, and refuses while a node in service does not say
// that it holds both keys. The way back is a start as well, with the two keys
// turned round on every node: it gives up the one that is open.
//
// It ends by itself, when a look through everything the instance keeps rows in
// finds nothing that the old key opens, and nothing of it can be on its way any
// more (look.go, done). What keeps it from ending is named. Status says where it
// stands, and Look can be asked at any time.
package masterkey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/secret"
)

// Options is what the service of a node is made of. DB and OpenSession are
// required.
type Options struct {
	// DB is the node's pool: for the look whether there is work, and for Start.
	DB func() *bun.DB
	// OpenSession opens a maintenance session (memql.PluginContext).
	OpenSession func(context.Context) (*sql.Conn, func(), error)
	// OpenMain opens one at the address of the nodes' pools, for a program that has
	// no pool. Without it that is where OpenSession opens them.
	OpenMain func(context.Context) (*sql.Conn, func(), error)
	// Concepts is every kind of record the instance knows.
	Concepts memorynodes.Registry
	// Invalidate makes the nodes forget what they have read of a kind.
	Invalidate func(concept string)
	// Finished is told of an end, by the marks of the key that has gone and of the one
	// that has taken its place: once, on the node that wrote it, and when it is
	// committed. So if this fails, or the node dies just then, nobody is told, and the
	// replacement has ended all the same. One that a start gives up has not ended.
	Finished func(ctx context.Context, from, to string)
	// SignInOrigin is where the instance's people sign in, and an owner finds the page
	// for this, as an address without a path. It is empty on a node that does not know.
	SignInOrigin func(context.Context) string
	Logger       *slog.Logger
}

// Service is a node's part in replacing its instance's master key.
type Service struct{ Options }

// New makes the service of one node.
func New(o Options) (*Service, error) {
	if o.DB == nil || o.OpenSession == nil {
		return nil, errors.New("replacing the master key: the database and its maintenance session are both required")
	}
	if o.OpenMain == nil {
		o.OpenMain = o.OpenSession
	}
	if o.Invalidate == nil {
		o.Invalidate = func(string) {}
	}
	if o.Finished == nil {
		o.Finished = func(context.Context, string, string) {}
	}
	if o.SignInOrigin == nil {
		o.SignInOrigin = func(context.Context) string { return "" }
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{Options: o}, nil
}

// ErrRunning: a replacement is under way.
var ErrRunning = errors.New("this instance's master key is being replaced already")

// NotReady is who stands in the way of a start. With nobody in it, no node says
// that it holds both keys, and nobody would do the work.
type NotReady struct{ Nodes []NodeKeys }

// NodeKeys is a node and the marks of the keys it holds. Says is false for a
// node whose release does not say them, and for one that has stopped saying
// them.
type NodeKeys struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Seals string `json:"seals"`
	Opens string `json:"opens"`
	Says  bool   `json:"says"`
}

func (e NotReady) Error() string {
	if len(e.Nodes) == 0 {
		return "no node of this instance says that it holds the new master key and the old one"
	}
	who := make([]string, len(e.Nodes))
	for i, n := range e.Nodes {
		who[i] = n.ID + " (" + n.Type + ")"
	}
	return "these nodes do not say that they hold the new master key first and the old one second: " + strings.Join(who, ", ")
}

// inService is every node that was in service at some time from $1 to $2, with
// the keys it said it held then: once for each of its records that was its latest
// in that time. A node is in service when it has not stopped, and was heard of in
// the last thirty minutes, after which the instance itself writes a node off.
//
// When a node says itself that it has stopped, that counts at once, and until it says
// something else itself, whatever another one says after it: a node that starts writes
// down everybody whom its parent still remembers, and takes one for healthy that has
// just stopped. When only another one says that a node has stopped, that does not count
// before two minutes after the node's own last report. For a node that tells the others
// no address is seen by none of them: one of them writes it off after each of its
// reports, with the next one it is back, and it seals all the while. "createdBy" names
// who wrote a record, and a node writes its own under two names, for its reports and for
// its registration when it starts.
//
// Which keys a node holds only its own reports say, once a minute, and when they say it
// (at). A record goes by the last report until then, and one from before the first
// report by that one (told). For whoever hears of a new node writes its record at once,
// without its keys, a moment before its first report or a moment after it, and then the
// node's registration keeps what the other one wrote. A report that says that the node
// has stopped tells nothing of the one that comes back under its name. Nor does one with
// a time of its own (lastSeen) that is not the one of the keys: when a node is put back to
// a release that does not say its keys, its record keeps what was said before, which must
// not be believed. And a node says nothing at a time that is more than three minutes from
// its report, before it or after it, by the server's own clock: then its reports stay
// away, or its clock is wrong.
//
// The times are in the statement, and $3 is an hour before the first of them: so
// the server looks at the chunk of today and waits for no other.
const inService = `
WITH version AS (
	SELECT id, payload, "createdAt" AS begins, payload->>'health' = 'stopped' AS stopped, "createdBy" = 'system:node-self-status-writer' AS report,
	       "createdBy" IN ('system:node-self-status-writer', 'system:automation:registerNode') AS own
	  FROM "MemoryNodes" WHERE concept = 'v1:cluster:node' AND "createdAt" > $3::timestamptz
), said AS (
	SELECT *, lead(begins, 1, 'infinity') OVER so_far AS ends,
	       max(begins) FILTER (WHERE own) OVER so_far AS reported, max(begins) FILTER (WHERE own AND stopped) OVER so_far AS ended,
	       coalesce(max(begins) FILTER (WHERE report) OVER so_far, min(begins) FILTER (WHERE report) OVER (PARTITION BY id)) AS told
	  FROM version WINDOW so_far AS (PARTITION BY id ORDER BY begins)
), latest AS (
	SELECT *, (keys->>'at')::timestamptz AS at, least(greatest(begins, $1::timestamptz), $2::timestamptz) AS first,
	       least(ends, $2::timestamptz, CASE WHEN stopped THEN reported + interval '2 minutes' END) AS last
	  FROM said LEFT JOIN (SELECT id, begins AS told, payload->'keys' AS keys FROM version
	              WHERE report AND NOT stopped AND payload->>'lastSeen' = payload#>>'{keys,at}') its USING (id, told)
	 WHERE ends > $1::timestamptz
)
SELECT regexp_replace(id, '^v1:cluster:node:', '') AS node, coalesce(payload->>'nodeType', ''), coalesce(keys->>'seals', ''), coalesce(keys->>'opens', ''),
       coalesce(greatest(last - at, at - first) <= interval '3 minutes', false)
  FROM latest
 WHERE payload->>'deleted' IS DISTINCT FROM 'true' AND (ended IS NULL OR reported > ended)
   AND CASE WHEN stopped THEN reported > first - interval '2 minutes'
            ELSE coalesce((payload->>'lastSeen')::timestamptz, begins) > first - interval '30 minutes' END
 ORDER BY node, begins`

// nodesInService asks for those from a time on, or without one for those in
// service now. It answers what now is as well, by the server's clock: all times
// of a replacement are the server's, because those of two nodes can differ.
func nodesInService(ctx context.Context, on interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, since time.Time) (nodes []NodeKeys, now time.Time, err error) {
	if err := on.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, now, err
	}
	if since.IsZero() {
		since = now
	}
	rows, err := on.QueryContext(ctx, inService, since, now, since.Add(-time.Hour))
	if err != nil {
		return nil, now, err
	}
	defer rows.Close()
	nodes = []NodeKeys{}
	for rows.Next() {
		var n NodeKeys
		if err := rows.Scan(&n.ID, &n.Type, &n.Seals, &n.Opens, &n.Says); err != nil {
			return nil, now, err
		}
		nodes = append(nodes, n)
	}
	return nodes, now, rows.Err()
}

// holdsNone is a node that says that it holds no key. It is in nobody's way: it
// can neither open nor seal anything.
func (n NodeKeys) holdsNone() bool { return n.Says && n.Seals == "" && n.Opens == "" }

// holdsBoth is a node that says that it holds the two keys of a replacement as it
// needs them. Only such a node does the work.
func (n NodeKeys) holdsBoth(from, to string) bool { return n.Says && n.Seals == to && n.Opens == from }

// ready answers NotReady unless every one of the nodes that holds a key holds
// both, the new one first, and there is one that does.
func ready(nodes []NodeKeys, from, to string) error {
	var notReady NotReady
	is := false
	for _, n := range nodes {
		switch {
		case n.holdsBoth(from, to):
			is = true
		case n.holdsNone():
		case !slices.ContainsFunc(notReady.Nodes, func(named NodeKeys) bool { return named.ID == n.ID }):
			notReady.Nodes = append(notReady.Nodes, n)
		}
	}
	if len(notReady.Nodes) > 0 || !is {
		return notReady
	}
	return nil
}

// startLimit bounds a start, which a person waits for.
const startLimit = 15 * time.Second

// Start opens a replacement of the second key this process holds by the first,
// in the name of by. It answers ErrRunning while one is under way, and NotReady,
// with the nodes, while one of them does not say that it holds both.
//
// The one under way is given up when it goes the other way, from this process's
// first key to its second. By then no node holds the keys as it needs them, so
// none can go on with it. Between any other two keys it has to end first: what it
// has not come to yet opens with neither of these.
//
// The names that others have kept go when a replacement between other keys begins.
// Between the same two they stay, whichever of the two went: an owner who looks again
// after a theft may not be through with the list yet.
func (s *Service) Start(ctx context.Context, by string) error {
	keys, err := secret.NewReplacement()
	if err != nil {
		return err
	}
	db := s.DB()
	if db == nil {
		return errServer
	}
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()
	turned := false
	if err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		var from, to string
		switch err := tx.QueryRowContext(ctx, `SELECT from_mark, to_mark FROM master_key_replacement WHERE finished_at IS NULL`).Scan(&from, &to); {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case from != keys.To() || to != keys.From():
			return ErrRunning
		default:
			turned = true
		}
		nodes, _, err := nodesInService(ctx, tx.Tx, time.Time{})
		if err != nil {
			return err
		}
		if err := ready(nodes, keys.From(), keys.To()); err != nil {
			return err
		}
		if turned {
			if _, err := tx.ExecContext(ctx, `UPDATE master_key_replacement SET finished_at = clock_timestamp(), given_up = true WHERE finished_at IS NULL AND from_mark = ? AND to_mark = ?`, from, to); err != nil {
				return err
			}
		}
		begun, err := tx.ExecContext(ctx, `INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at)
			VALUES (?, ?, ?, clock_timestamp()) ON CONFLICT DO NOTHING`, keys.From(), keys.To(), by)
		if err != nil {
			return err
		}
		if n, err := begun.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrRunning // another start was first
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM master_key_replaced_record WHERE replacement IN
			(SELECT id FROM master_key_replacement WHERE from_mark NOT IN (?0, ?1) OR to_mark NOT IN (?0, ?1))`, keys.From(), keys.To())
		return err
	}); err != nil {
		return ours(err)
	}
	if turned {
		s.Logger.Info("the replacement of the master key that was under way is given up: its two keys are turned round")
	}
	s.Logger.Info("the replacement of the master key has begun", "from", keys.From(), "to", keys.To())
	return nil
}

// work is a pass and the look after it, and this node's lease on them.
//
// Every statement that goes by the lease goes by its generation, which each node
// that takes it raises (mine). So a node that slept through the end of its own,
// and still has rows in its hands, is refused.
type work struct {
	id, generation int64 // 0: a look alone, which has no lease
	pass           int64
	began          time.Time
	place          place
	// What the pass has done so far, also before a stop: how many values it has
	// sealed again, the tables it could not read or change, and those in which it
	// had to leave something for later.
	sealed         int64
	refused, later []string
	// asked is until when this node knows which keys all the others held, nodes are
	// those of them that did not hold both, and untold is whether there was a time
	// of which that could not be told.
	asked  time.Time
	nodes  []string
	untold bool
	// at is the table the work is at, and looked how many parts the look has gone
	// through, without those that it has given up. The keeper reads both.
	at     atomic.Pointer[string]
	looked atomic.Int64
	sessions
}

// place is what a pass is through with: a whole table, or a table of records up
// to a time. The passes of all nodes go through the tables in the same order.
type place struct{ table, until string }

// has is whether the pass is through with a table.
func (p place) has(table string) bool {
	c := order(table, p.table)
	return c < 0 || c == 0 && p.until == ""
}

// leaseEnds: a node works a minute without saying that it still does. After
// that another one takes over. All of them go by the server's clock.
const leaseEnds = `clock_timestamp() + interval '60 seconds'`

// free is a replacement by this node's own two keys that no node is at.
const free = `finished_at IS NULL AND from_mark = $1 AND to_mark = $2 AND lease_until <= clock_timestamp()`

func (w *work) mine() string {
	return fmt.Sprintf("id = %d AND generation = %d AND finished_at IS NULL", w.id, w.generation)
}

// isWork is whether there is something to take. It asks on the node's pool, so
// that a node opens a maintenance session only when there is.
func (r *Runner) isWork(ctx context.Context) (is bool, err error) {
	db := r.s.DB()
	if db == nil {
		return false, nil // not connected yet
	}
	ctx, cancel := context.WithTimeout(ctx, r.smallLimit)
	defer cancel()
	err = db.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM master_key_replacement WHERE `+free+`)`, r.keys.From(), r.keys.To()).Scan(&is)
	return is, ours(err)
}

// atMain has ask read at the address of the nodes' pools, in one transaction, so
// that all of it is said of the same moment. A program that has no pool opens a
// session of its own. That sets nothing, because a pooler can stand in front of
// the address: a setting would stay with the server's process, and that is
// somebody else's next.
func (s *Service) atMain(ctx context.Context, limit time.Duration, ask func(context.Context, *sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	read := func(ctx context.Context, begin func(context.Context, *sql.TxOptions) (*sql.Tx, error)) error {
		tx, err := begin(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		return ask(ctx, tx)
	}
	if db := s.DB(); db != nil {
		return ours(read(ctx, db.DB.BeginTx))
	}
	own, err := openSession(ctx, s.OpenMain, limit, "")
	if err != nil {
		return err
	}
	defer own.done()
	return ours(own.step(ctx, limit, func(ctx context.Context, conn *sql.Conn) error { return read(ctx, conn.BeginTx) }))
}

// isHere makes sure that a maintenance session is at the instance it is to work
// on. Its address can be another one than that of the nodes' pools, and one of
// the two can be wrong, or lead to the server the instance was on before. There
// nothing would be found, or everything be sealed again, and neither says
// anything about this instance.
//
// The last replacement tells the two places apart: which one it is, when it was
// started, and how far it is. Where none was ever started nobody goes by what the
// session finds. When the two are not the same they are asked once more, because
// something can have happened in between.
func (s *Service) isHere(ctx context.Context, on *session, limit time.Duration) error {
	for range 2 {
		var main, here string
		if err := s.atMain(ctx, limit, func(ctx context.Context, tx *sql.Tx) (err error) {
			main, err = lastReplacement(ctx, tx)
			return err
		}); err != nil {
			return err
		}
		if err := on.step(ctx, limit, func(ctx context.Context, conn *sql.Conn) (err error) {
			here, err = lastReplacement(ctx, conn)
			return err
		}); err != nil {
			return ours(err)
		}
		if here == main {
			return nil
		}
	}
	return errElsewhere
}

// lastReplacement is what tells the last replacement at a place from any other.
// It is empty where there is none, and where there is no table for one.
func lastReplacement(ctx context.Context, on interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (is string, err error) {
	err = on.QueryRowContext(ctx, `SELECT concat_ws(' ', id, extract(epoch FROM started_at), generation, extract(epoch FROM finished_at))
		FROM master_key_replacement ORDER BY id DESC LIMIT 1`).Scan(&is)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(said(err), errGone) {
		return "", nil
	}
	return is, err
}

// take takes the lease, and answers false when another node was first. A pass
// that was stopped goes on from its place; when none is under way, one begins.
//
// What the last one had to leave, or the look after it has seen, was there until
// now for all that anybody knows, and could have been read and be on its way. So
// it is found now, and the end is not before the pass after this one.
//
// Which keys the nodes held is asked from two minutes before the pass on, and never
// from before the start: when it began all of them held both.
//
// While the server does not show all the rows there are nobody takes it, and no pass
// begins.
func (r *Runner) take(ctx context.Context, w *work) (bool, error) {
	taking := func(ctx context.Context, conn *sql.Conn) error {
		if err := seesAll(ctx, conn); err != nil {
			return err
		}
		var now, started time.Time
		var refused, later string
		if err := conn.QueryRowContext(ctx, `UPDATE master_key_replacement SET generation = generation + 1, lease_until = `+leaseEnds+`, held_by = nullif(held_by, $3) WHERE `+free+`
			RETURNING id, generation, clock_timestamp(), started_at, pass, coalesce(pass_started_at, clock_timestamp()), coalesce(position_table, ''), coalesce(position_at::text, ''),
			          pass_sealed, coalesce(refused_by, ''), coalesce(left_in, '')`, r.keys.From(), r.keys.To(), setForRestore).
			Scan(&w.id, &w.generation, &now, &started, &w.pass, &w.began, &w.place.table, &w.place.until, &w.sealed, &refused, &later); err != nil {
			return err
		}
		w.refused, w.later = lines(refused), lines(later)
		if w.place.table == "" {
			w.pass, w.began, w.place = w.pass+1, now, place{recordTables[0], "-infinity"}
			w.sealed, w.refused, w.later = 0, nil, nil
			if err := w.change(ctx, conn, `pass = pass + 1, pass_started_at = $1, pass_found = 0, pass_sealed = 0, looked = 0, refused_by = NULL, left_in = NULL,
				position_table = $2, position_at = $3,
				last_found_at = CASE WHEN held_by IS NOT NULL OR pass_found > pass_sealed THEN $1 ELSE last_found_at END`,
				w.began, w.place.table, w.place.until); err != nil {
				return err
			}
		}
		if w.asked = w.began.Add(-settles); w.asked.Before(started) {
			w.asked = started
		}
		return nil
	}
	for try := 1; ; try++ {
		err := w.step(ctx, r.smallLimit, taking)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return false, nil
		case !errors.Is(said(err), errLater):
			return err == nil, ours(err)
		case try == r.lookTries:
			return false, fmt.Errorf("somebody has the replacement's own row in their hands: %w", said(err))
		}
		// Whoever let the lease run out can still be ending a transaction.
		if err := r.pause(ctx); err != nil {
			return false, err
		}
	}
}

// lines is the names in one of the replacement's lists.
func lines(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, "\n")
}

// hold makes sure that this node has the lease, and that nobody takes it before
// the transaction has ended.
func (w *work) hold(ctx context.Context, conn *sql.Conn) error {
	var is bool
	err := conn.QueryRowContext(ctx, `SELECT true FROM master_key_replacement WHERE `+w.mine()+` FOR UPDATE`).Scan(&is)
	if errors.Is(err, sql.ErrNoRows) {
		return errLeaseLost
	}
	return ours(err)
}

// change changes the replacement's row while this node has the lease, and
// renews the lease.
func (w *work) change(ctx context.Context, conn *sql.Conn, set string, values ...any) error {
	if set != "" {
		set = ", " + set
	}
	done, err := conn.ExecContext(ctx, `UPDATE master_key_replacement SET lease_until = `+leaseEnds+set+` WHERE `+w.mine(), values...)
	if err != nil {
		return ours(err)
	}
	if n, err := done.RowsAffected(); err != nil || n == 0 {
		return errors.Join(errLeaseLost, err)
	}
	return nil
}

// renew says that this node is still at work, and how far its look is, and asks
// for the keys of all the others. A look alone has nothing to renew.
//
// While one large table is read no error says why the work does not get on. So the
// log says which table that is.
func (r *Runner) renew(ctx context.Context, w *work) error {
	if w.id == 0 {
		return nil
	}
	var quiet bool
	if err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		all, _, err := r.allHeldBoth(ctx, conn, w)
		if err != nil {
			return ours(err)
		}
		set := `got_on_at = CASE WHEN looked < $1 THEN clock_timestamp() ELSE got_on_at END, looked = greatest(looked, $1)`
		if !all {
			set += `, last_found_at = clock_timestamp()`
		}
		if err := w.change(ctx, conn, set, w.looked.Load()); err != nil {
			return err
		}
		return ours(conn.QueryRowContext(ctx, `SELECT got_on_at < clock_timestamp() - $1 * interval '1 second' FROM master_key_replacement WHERE id = $2`, quietAfter.Seconds(), w.id).Scan(&quiet))
	}); err != nil {
		return err
	}
	if at := w.at.Load(); quiet && at != nil && time.Since(r.toldWhere) >= time.Minute {
		r.toldWhere = time.Now()
		r.s.Logger.Warn("replacing the master key: the work has made no progress for more than ten minutes, and is at this table", "table", *at)
	}
	return nil
}

// nodesAreKnown is how far back it can be told which keys the nodes held. The
// instance keeps for an hour what a node has said before (component/node), and
// one that has said nothing for half an hour is not in service. So of the last
// half hour nothing is missing.
const nodesAreKnown = 30 * time.Minute

// allHeldBoth is whether every node that was in service since this was last asked
// has held both keys, the new one first, all that time. One that did not could
// seal with the old one, and may be gone again by now, so the work remembers its
// name. What cannot be told, or not now because somebody else has the nodes'
// records in their hands, is no. It answers the server's time as well, and an error when
// the server may not have shown every record.
func (r *Runner) allHeldBoth(ctx context.Context, conn *sql.Conn, w *work) (all bool, now time.Time, err error) {
	nodes, now, err := nodesInService(ctx, conn, w.asked)
	if errors.Is(said(err), errLater) {
		nodes, err = nil, nil
	}
	if err == nil {
		err = seesAll(ctx, conn)
	}
	if err != nil {
		return false, now, err
	}
	var notReady NotReady
	all = !errors.As(ready(nodes, r.keys.From(), r.keys.To()), &notReady) && now.Sub(w.asked) <= nodesAreKnown
	for _, n := range notReady.Nodes {
		w.nodes = append(w.nodes, n.ID)
	}
	w.nodes = inOrder(w.nodes)
	w.untold = w.untold || !all && len(notReady.Nodes) == 0
	w.asked = now
	return all, now, nil
}

// inOrder is names in their order, each once.
func inOrder(names []string) []string {
	slices.SortFunc(names, order)
	return slices.Compact(names)
}

// through stores that the pass is through with a part, and what it left in it.
// A table that could not be read or changed is named, and so is one in which
// something was left for later. To give a part up is not to get on: where nothing
// can be read at all, one after the other is.
func (r *Runner) through(ctx context.Context, w *work, p part, left int64, refused bool) error {
	if refused && !slices.Contains(w.refused, p.table) {
		w.refused = append(w.refused, p.table)
	}
	if left > 0 && !refused && !slices.Contains(w.later, p.table) {
		w.later = append(w.later, p.table)
	}
	set := `position_table = $1, position_at = nullif($2, '')::timestamptz, pass_found = pass_found + $3, refused_by = nullif($4, ''), left_in = nullif($5, '')`
	if !refused {
		set += `, got_on_at = clock_timestamp()`
	}
	if left > 0 {
		set += `, last_found_at = clock_timestamp()`
	}
	return w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		return w.change(ctx, conn, set, p.table, p.until, left, strings.Join(w.refused, "\n"), strings.Join(w.later, "\n"))
	})
}

// done ends the pass, and until its rest is over the lease is nobody's. saw is
// what the look after it has seen, nil when there was none.
//
// THE REPLACEMENT ENDS when a pass has found nothing, the look after it has seen
// nothing and could look everywhere, and nothing can be on its way any more. The
// pass began two minutes after the start, and after the last time that a value of
// the old key was there or could have come (last_found_at). And from two minutes
// before it until now every node in service has held both keys.
//
// WHAT HOLDS THE END IS NAMED: a table that could not be read or changed, one that can
// have rows that the server shows to nobody (hidesRows), a table or view in which a value
// stands where no pass can write, and a node that did not hold both keys all that time.
// And when the pass has sealed nothing anywhere, so that there was a look, every table in
// which it had to leave something, whatever the look has seen there: somebody may have it
// in their hands at every pass. One that is gone is not named. It can have another name by
// now, and the next pass finds it under that.
func (r *Runner) done(ctx context.Context, w *work, saw map[string]*sight) error {
	names, seen := slices.Clone(w.refused), int64(0)
	for table, s := range saw {
		seen += s.comes + s.stays
		switch {
		case s.hides:
			names = append(slices.DeleteFunc(names, func(name string) bool { return name == table }), table+hidesRows)
		case s.stays > 0 || s.closed || slices.Contains(w.later, table):
			names = append(names, table)
		}
	}
	names = inOrder(names)
	var pass, found, sealed int64
	var took time.Duration
	var ended bool
	err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		all, now, err := r.allHeldBoth(ctx, conn, w)
		if err != nil {
			return err
		}
		took = now.Sub(w.began)
		rests := rest(took)
		if len(names) > 0 {
			rests = longestRest
		}
		return conn.QueryRowContext(ctx, `UPDATE master_key_replacement SET position_table = NULL, position_at = NULL, held_by = nullif($1, ''), held_by_nodes = nullif($8, ''),
			got_on_at = $4, pass_found = greatest(pass_found, $2),
			last_found_at = CASE WHEN $3 THEN last_found_at ELSE $4 END,
			finished_at = CASE WHEN $3 AND $5 AND $1 = '' AND $2 = 0 AND pass_found = 0
				AND pass_started_at >= greatest(started_at, last_found_at) + $6 * interval '1 second' THEN $4::timestamptz END,
			lease_until = clock_timestamp() + $7 * interval '1 second'
			WHERE `+w.mine()+` RETURNING pass, pass_found, sealed_again, finished_at IS NOT NULL`,
			strings.Join(names, "\n"), seen, all, now, saw != nil, settles.Seconds(), rests.Seconds(), strings.Join(w.nodes, "\n")).Scan(&pass, &found, &sealed, &ended)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return errLeaseLost
	}
	if err != nil {
		return ours(err)
	}
	// sealedSinceStart is of this start alone: 0 when somebody looks again and nothing is
	// left. The status counts all between the two keys, and calls that sealedAgain.
	log := r.s.Logger.With("pass", pass, "found", found, "sealedSinceStart", sealed, "took", took.Round(time.Millisecond).String())
	switch {
	case ended:
		log.Info("replacing the master key: it is done, and the old key opens nothing here any more", "from", r.keys.From(), "to", r.keys.To())
		r.s.Finished(ctx, r.keys.From(), r.keys.To())
	case len(names)+len(w.nodes) > 0:
		log.Warn("replacing the master key: a pass is done, and something still needs the old key", "heldBy", strings.Join(append(names, w.nodes...), ", "))
	case w.untold:
		log.Info("replacing the master key: a pass is done, and it cannot be told of every node which keys it held")
	default:
		log.Info("replacing the master key: a pass is done")
	}
	return nil
}

// setForRestore stands in the list of what holds the end, where a table's name would, while
// the database is set for a restore. No name reads like that: the server puts one with a
// space in it into quotes.
const setForRestore = "the database is set for a restore"

// hidesRows stands there behind the name of a table that holds the end because of rows that
// the server shows to nobody (ownFile). No name ends like that, for the same reason.
const hidesRows = " (it may have rows that the server shows to nobody)"

// waitForRestore notes that this is why nothing goes on, and for a minute nobody asks
// again. What a restore brings back nobody has seen yet, and it can be read and be on its
// way as soon as that is over. So it counts as found now, and a pass that was under way does
// not end the work.
func (r *Runner) waitForRestore(ctx context.Context, w *work) {
	_ = w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE master_key_replacement SET held_by = $3, last_found_at = clock_timestamp(), lease_until = `+leaseEnds+` WHERE `+free,
			r.keys.From(), r.keys.To(), setForRestore)
		return err
	})
}

// giveBack lets another node, or this one, go on at once.
func (r *Runner) giveBack(ctx context.Context, w *work) {
	_ = w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE master_key_replacement SET lease_until = clock_timestamp() WHERE `+w.mine())
		return err
	})
}
