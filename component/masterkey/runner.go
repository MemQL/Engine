package masterkey

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/component"
)

// runner.go -- one node's background work: it looks for an open replacement, and
// when no other node is at it, goes through everything stored once. That is a
// pass. One that has sealed nothing again is followed by a look (look.go), which
// can end the replacement (done). Then the node rests, and it or another one
// makes the next pass.
//
// ONLY WHAT WAS READ IS WRITTEN OVER. A row is read, sealed again in this
// process, and written with the condition that it still reads as it did. In
// between nothing is locked. A row that somebody has changed meanwhile keeps
// their change and counts as found, so that another pass comes for it.
//
// AND NOBODY LOSES WHAT THEY WRITE. Whoever wants to change a row that a
// transaction here has just written waits for its end, and changes the row as it
// is then. In a chunk of a hypertable the server finds no such row any more: it
// drops their change, and tells nobody (TimescaleDB 2.29). So a transaction locks
// the chunk of its rows before it writes the first of them (lockChunk). Then
// they wait for the chunk, and find the row.
//
// NOBODY WAITS LONG FOR IT. A transaction writes a few rows and ends, and one
// that holds a chunk is the shorter: whoever stores anything new in that chunk
// waits for it. So it never holds a second one. What somebody else has in their
// hands, a row, a chunk or a table, is left for the next pass, and the others go
// on without it. Only a chunk is asked for a while first, because everybody may be
// storing their new records there, and nobody waits behind a question
// (transaction). But even a read keeps a compression, or a change of the table,
// from its chunk, and everybody else queues behind those. So a pass lets go of what
// it reads when anybody waits for it: it looks once a second (keep), and while it
// asks for a chunk after each question. Of what it writes it does not let go. They
// wait for the transaction, and that for the row it is at, which in a table with a
// slow trigger can take up to the limit of one statement.
//
// IT CAN STOP ANYWHERE. What is written, what it is called and how much it was
// are one transaction, which holds the lease while it lasts (work). The place is
// stored after each chunk and each table, and what was read since is read again.

const (
	// A transaction writes at most so many rows, or the few more bytes than that
	// which its last row brings, and goes on to its next row for at most so long.
	// A pass has no more than these rows in memory, as they were and as they are to
	// be.
	batchRows  = 50
	batchBytes = 16 << 20
	batchTime  = 2 * time.Second

	// For so long, and so often, a transaction asks for its chunk while others
	// write into that.
	askFor   = 2 * time.Second
	askEvery = 10 * time.Millisecond

	// longestIdle is the most that the server waits for the next statement of a
	// transaction that holds a chunk. More would help no row over a slow line: the
	// driver gives up sending a statement after five seconds. And whoever stores
	// something in the chunk of a node that has frozen has to get their turn before
	// the Engine gives up their statement, after eight.
	longestIdle = 7 * time.Second

	// triesAtOnePlace is how often the work is stopped by trouble at one place
	// before it goes on without it: an odd row must not stop the work for good.
	triesAtOnePlace = 3

	// settles: for so long a value of the old key can still be on its way, in a
	// request or in what a node remembers of a read. It is longer than any request,
	// and than a node remembers one. So it is the least that a pass has to begin
	// after the last such value, for its finding nothing to mean anything.
	settles = 2 * time.Minute
	// longestRest is the most that nobody works after a pass, and how long nobody
	// does while a table or a view holds the end.
	longestRest = 5 * time.Minute
)

// rest is how long nobody works after a pass: as long as it took, at least until
// what was on its way has settled, and at most five minutes.
func rest(took time.Duration) time.Duration {
	return min(max(took, settles), longestRest)
}

// Runner does a node's part of the work.
type Runner struct {
	*component.Component
	s    *Service
	keys *secret.Replacement
	// stops is how often in a row the work stopped at a place, and had got nothing
	// done there, and stopsOf the pass in which it last did: the replacement, and the
	// pass's number.
	stops   map[place]int
	stopsOf [2]int64

	// Seams, not configuration: nothing sets them outside a test. lookEvery is the
	// time between two looks for work, renewEvery that between two renewals of the
	// lease, watchEvery that between two looks whether anybody waits for the read;
	// smallLimit and writeLimit are the most that a small question to the server
	// and a transaction may take. For a transaction that holds a chunk, chunkTime is
	// its batchTime, and chunkIdle how long the server waits for its next statement.
	// lookTries is how often the look tries at a place that is in use, and a node at
	// the replacement's own row, and lookPause how long it waits in between. seen is
	// called at each step of the work: read, write, commit, through, look.
	lookEvery, renewEvery, watchEvery, smallLimit, writeLimit, chunkTime, chunkIdle, lookPause time.Duration

	lookTries int
	seen      func(step, table, until string)

	// toldWhere is when the log last said at which table the work is.
	toldWhere time.Time
}

// NewRunner makes the runner of a node that holds two keys. With one there is
// nothing to do, and it answers an error.
func (s *Service) NewRunner() (*Runner, error) {
	r, err := s.worker()
	if err != nil {
		return nil, err
	}
	if r.Component, err = component.New(common.ComponentName("masterKeyRunner")); err != nil {
		return nil, err
	}
	if err := r.ConfigureLifecycle(component.WithRunHook(r.run)); err != nil {
		return nil, err
	}
	return r, nil
}

// worker is a runner that nobody has started, for the two keys that this process
// holds now.
func (s *Service) worker() (*Runner, error) {
	keys, err := secret.NewReplacement()
	if err != nil {
		return nil, err
	}
	return &Runner{
		s: s, keys: keys, stops: map[place]int{},
		lookEvery: 15 * time.Second, renewEvery: 20 * time.Second, watchEvery: time.Second,
		smallLimit: 10 * time.Second, writeLimit: 2 * time.Minute, chunkTime: 50 * time.Millisecond, chunkIdle: time.Second,
		lookTries: 5, lookPause: time.Second,
		seen: func(string, string, string) {},
	}, nil
}

func (r *Runner) run(ctx context.Context, markStarted func()) error {
	markStarted()
	ticker := time.NewTicker(r.lookEvery)
	defer ticker.Stop()
	var warned time.Time
	for {
		if err := r.look(ctx); err != nil && time.Since(warned) >= time.Minute {
			warned = time.Now()
			r.s.Logger.Warn("replacing the master key: the work stopped, and goes on from its place", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// look looks for work, and does it when nobody else is at it: one pass, or the
// rest of one that was stopped. It answers what stopped it. The end of ctx is
// no trouble.
func (r *Runner) look(ctx context.Context) error {
	err := r.turn(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// turn is one turn at the work.
func (r *Runner) turn(ctx context.Context) (err error) {
	if is, err := r.isWork(ctx); err != nil || !is {
		return err
	}
	writer, err := openSession(ctx, r.s.OpenSession, r.smallLimit, writerSettings)
	if err != nil {
		return err
	}
	w := &work{sessions: sessions{writer: writer}}
	defer w.close()
	defer func() {
		if errors.Is(err, errRestoring) {
			r.waitForRestore(ctx, w)
		}
	}()
	if err := r.s.isHere(ctx, writer, r.smallLimit); err != nil {
		return err
	}
	if taken, err := r.take(ctx, w); err != nil || !taken {
		return err
	}
	if of := [2]int64{w.id, w.pass}; of != r.stopsOf {
		r.stopsOf = of
		for here, n := range r.stops {
			r.stops[here] = min(n, triesAtOnePlace-1) // what was given up is tried once more
		}
	}
	var saw map[string]*sight
	err = r.watched(ctx, w, func(ctx context.Context) error {
		err := r.pass(ctx, w)
		if err == nil && w.sealed == 0 {
			saw, err = r.lookThrough(ctx, w)
		}
		return err
	})
	if err == nil {
		err = r.done(ctx, w, saw)
	}
	if err != nil {
		r.giveBack(ctx, w)
	}
	return err
}

// pause waits a moment, before something that is in somebody's hands is tried
// again.
func (r *Runner) pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(r.lookPause):
		return nil
	}
}

// watched does a piece of the work, with the keeper beside it.
func (r *Runner) watched(ctx context.Context, w *work, do func(context.Context) error) error {
	working, stop := context.WithCancelCause(ctx)
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		r.keep(working, w, stop)
	}()
	err := do(working)
	if ctx.Err() == nil && working.Err() != nil {
		err = context.Cause(working) // the keeper stopped it, and knows why
	}
	stop(nil)
	<-kept
	return err
}

// keep keeps the lease while the work goes on, and lets go of what is being read
// when it finds, now and then, that anybody waits for it.
func (r *Runner) keep(ctx context.Context, w *work, stop context.CancelCauseFunc) {
	watch, renew := time.NewTicker(r.watchEvery), time.NewTicker(r.renewEvery)
	defer watch.Stop()
	defer renew.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-watch.C:
			err = r.giveWay(ctx, w)
		case <-renew.C:
			err = r.renew(ctx, w)
		}
		if err != nil {
			stop(err)
			return
		}
	}
}

// giveWay cuts the reading session when anybody waits for a lock it holds.
func (r *Runner) giveWay(ctx context.Context, w *work) error {
	reader := w.reader.Load()
	if reader == nil || reader.isCut.Load() {
		return nil
	}
	var waited bool
	err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		return conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY (pg_blocking_pids(pid)))`, reader.pid).Scan(&waited)
	})
	if waited {
		reader.gaveWay.Store(true)
		reader.cut()
	}
	return ours(err)
}

// pass goes through every table from the pass's place on.
func (r *Runner) pass(ctx context.Context, w *work) error {
	var tables []table
	if err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) (err error) {
		tables, err = allTables(ctx, conn)
		return err
	}); err != nil {
		return ours(err)
	}
	for _, t := range tables {
		if w.place.has(t.name) {
			continue
		}
		parts := []part{t.whole()}
		if slices.Contains(recordTables, t.name) {
			after := "-infinity"
			if t.name == w.place.table {
				after = w.place.until
			}
			var err error
			if parts, err = r.chunks(ctx, w, t.name, after); err != nil {
				return err
			}
		} else if len(t.texts) == 0 {
			continue
		}
		for _, p := range parts {
			left, refused, err := r.part(ctx, w, p)
			if err != nil {
				return err
			}
			if err := r.through(ctx, w, p, left, refused); err != nil {
				return err
			}
			r.seen("through", p.table, p.until)
		}
	}
	return nil
}

// part goes through one part. It answers how many values it left there, at least
// one when it did not get to see everything, and whether the table refuses to be
// read or changed. An error stops the work.
func (r *Runner) part(ctx context.Context, w *work, p part) (left int64, refused bool, err error) {
	err = r.at(ctx, w, place{p.table, p.until}, func() (err error) {
		left, refused, err = r.goThrough(ctx, w, p)
		return err
	})
	switch {
	case err == nil, errors.Is(err, errGone):
		return left, refused, nil
	case errors.Is(err, errLater):
		return max(left, 1), refused, nil
	case errors.Is(err, errRefused):
		return max(left, 1), true, nil
	}
	return 0, false, err
}

// at does what there is to do at one place. What the server says of the place
// alone is answered as it is. Anything else is trouble, and stops the work; and
// when that has happened there a few times in a row, the place is given up, and
// taken for one that does not allow it.
//
// It is not tried again before the pass and the look after it have ended. A look
// begins anew after each stop. If it tried again each time what it has given up,
// every such place would double the turns it takes, and with some tens of them an
// owner would never read which they are.
func (r *Runner) at(ctx context.Context, w *work, here place, do func() error) error {
	if r.stops[here] >= triesAtOnePlace {
		return errRefused
	}
	w.at.Store(&here.table)
	before := w.sealed
	err := r.guarded(here.table, do)
	if w.sealed > before {
		delete(r.stops, here) // it got on
	}
	if errors.Is(err, errRestoring) {
		return err // it is so at every place
	}
	if err == nil || errors.Is(err, errGone) || errors.Is(err, errLater) || errors.Is(err, errRefused) {
		delete(r.stops, here)
		return err
	}
	if ctx.Err() == nil && !errors.Is(err, errLeaseLost) {
		r.stops[here]++
	}
	return fmt.Errorf("at %s: %w", here.table, err)
}

// guarded does something, and makes a fault of this program an error: at one odd
// row it must not end the node, which serves people, and end it again at every
// start.
func (r *Runner) guarded(table string, do func() error) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			what := fmt.Sprintf("%T", fault) // its words could be a row's
			if e, ok := fault.(runtime.Error); ok {
				what = e.Error()
			}
			err = fmt.Errorf("a fault of this program: %s", what)
			r.s.Logger.Error("replacing the master key: a fault of this program", "fault", what, "table", table, "stack", string(debug.Stack()))
		}
	}()
	return do()
}

// goThrough reads a part and writes back what the old key opened in it. It
// answers how many values it left, whether the table refused a row, and what
// kept it from going through the whole part.
//
// What is written at once is of one chunk, or of a table that has none. When that
// is in use its other rows are left as well, and those of the next chunk go on.
// A table that refuses a row is tried until it has refused fifty in a row: one row
// alone in its chunk says nothing about the others.
func (r *Runner) goThrough(ctx context.Context, w *work, p part) (left int64, refused bool, err error) {
	r.seen("read", p.table, p.until)
	reader, err := r.reader(ctx, w)
	if err != nil {
		return 0, false, err
	}
	var rows []row
	size := 0
	refusals := 0              // how many rows in a row the table has refused
	inUse := map[string]bool{} // the chunks whose other rows are left
	write := func() error {
		if len(rows) == 0 {
			return nil
		}
		r.seen("write", p.table, p.until)
		n, no, err := r.write(ctx, w, p, rows)
		left, refused = left+n, refused || no
		switch {
		case err == nil:
			refusals = 0
		case errors.Is(err, errLater):
			inUse[rows[0].chunk], err = true, nil
		case errors.Is(err, errRefused):
			if refusals += len(rows); refusals < batchRows {
				err = nil
			}
		}
		rows, size = nil, 0
		return err
	}
	// What the server shows to nobody no pass can seal either. The look names the table.
	_, err = reader.each(ctx, r.smallLimit, p.source(), p.read(), func(read []sql.NullString) error {
		row := p.seal(read, r.keys)
		if row.values == 0 {
			return nil
		}
		if len(rows) > 0 && rows[0].chunk != row.chunk {
			if err := write(); err != nil {
				return err
			}
		}
		if inUse[row.chunk] {
			left += row.values
			return nil
		}
		rows, size = append(rows, row), size+row.size
		if len(rows) < batchRows && size < batchBytes {
			return nil
		}
		return write()
	})
	if err == nil || errors.Is(err, errLater) {
		if of := write(); of != nil {
			err = of
		}
	}
	return left, refused, r.whoseTableIsGone(ctx, w, p, err)
}

// reader is the session that reads: the one there is, or a new one after it was
// cut.
func (r *Runner) reader(ctx context.Context, w *work) (*session, error) {
	if s := w.reader.Load(); s != nil {
		if !s.isCut.Load() {
			return s, nil
		}
		w.reader.Store(nil)
		s.done()
	}
	s, err := openSession(ctx, r.s.OpenSession, r.smallLimit, readerSettings)
	if err != nil {
		return nil, err
	}
	w.reader.Store(s)
	return s, nil
}

// write writes rows of one chunk back in short transactions. It answers how many
// values are in the ones it had to leave, whatever the reason, and whether the
// table refused one.
//
// When one row stands in the way of its transaction, each goes alone, so that it
// holds up none of the others. When none of them goes even then, it answers why.
func (r *Runner) write(ctx context.Context, w *work, p part, rows []row) (left int64, refused bool, err error) {
	for len(rows) > 0 && err == nil {
		if ctx.Err() != nil {
			return left, false, ctx.Err()
		}
		var n int
		var changed int64
		if n, changed, err = r.transaction(ctx, w, p, rows); err == nil {
			left, rows = left+changed, rows[n:]
		}
	}
	if err == nil || !ofARow(err) {
		return left + valuesIn(rows), false, err
	}
	went := false
	for i := range rows {
		if ctx.Err() != nil {
			return left, refused, ctx.Err()
		}
		_, changed, alone := r.transaction(ctx, w, p, rows[i:i+1])
		switch {
		case alone == nil:
			went, left = true, left+changed
		case ofARow(alone):
			err, left, refused = alone, left+rows[i].values, refused || errors.Is(alone, errRefused)
		default:
			return left + valuesIn(rows[i:]), refused, alone
		}
	}
	if went {
		err = nil
	}
	return left, refused, err
}

// ofARow is whether an error can be one row's alone.
func ofARow(err error) bool {
	return errors.Is(err, errLater) && !errors.Is(err, errChunk) || errors.Is(err, errRefused)
}

// valuesIn is how many values the old key opens in rows.
func valuesIn(rows []row) (n int64) {
	for _, r := range rows {
		n += r.values
	}
	return n
}

// transaction writes rows of one chunk, all that it takes or none, in one
// transaction with their names and their number. It answers how many rows it took,
// and how many values are in those of them that somebody has changed since they
// were read.
//
// WHILE OTHERS WRITE INTO THE CHUNK it asks again and again, in a transaction of
// its own each time: whoever comes meanwhile does not wait behind it, and a chunk
// that is free for a moment now and then is free for it as well. Where somebody
// always begins before the last one has ended it never is. So in the end it waits
// for its turn, once and shortly, and everybody else behind it.
//
// WHOEVER NEEDS THE CHUNK TO THEMSELVES, as a compression does, waits for what this
// pass reads there, and while they wait every question is refused. So after each
// one the pass looks whether anybody waits for that, and lets go of it.
func (r *Runner) transaction(ctx context.Context, w *work, p part, rows []row) (n int, changed int64, err error) {
	for start := time.Now(); time.Since(start) < askFor; time.Sleep(askEvery) {
		if n, changed, err = r.attempt(ctx, w, p, rows, false); !errors.Is(err, errBusy) {
			return n, changed, err
		}
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		if err := r.giveWay(ctx, w); err != nil {
			return 0, 0, err
		}
	}
	return r.attempt(ctx, w, p, rows, true)
}

// attempt is one transaction. It waits for its turn at the chunk, or only asks
// for it.
func (r *Runner) attempt(ctx context.Context, w *work, p part, rows []row, waits bool) (n int, changed int64, err error) {
	kinds := map[string]bool{}
	err = w.step(ctx, r.writeLimit, func(ctx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
			return ours(err)
		}
		st := statements{conn, map[string]*sql.Stmt{}}
		committed := false
		defer func() {
			if !committed {
				if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
					return // the connection is of no more use, and the statements go with it
				}
			}
			st.close()
		}()
		if err := w.hold(ctx, conn); err != nil {
			return err
		}
		limit := batchTime
		if rows[0].chunk != "" {
			limit = r.chunkTime
			if err := r.lockChunk(ctx, conn, rows, waits); err != nil {
				return err
			}
		}
		var names [][2]string
		sealed, start := int64(0), time.Now()
		for more := true; more; more = n < len(rows) && time.Since(start) < limit {
			row := rows[n]
			n++
			is, err := st.write(ctx, p, row)
			if err != nil {
				return err
			}
			if !is {
				changed += row.values
				continue
			}
			sealed += row.values
			names = append(names, [2]string{kept(row.kind), kept(row.name)})
			if p.records {
				kinds[row.kind] = true
			}
		}
		if sealed > 0 {
			list, err := json.Marshal(names)
			if err != nil {
				return err
			}
			if _, _, err := st.ask(ctx, keepNames, []any{w.id, string(list)}); err != nil {
				return ours(err)
			}
			if err := w.change(ctx, conn, `pass_found = pass_found + $1, pass_sealed = pass_sealed + $1, sealed_again = sealed_again + $1, last_found_at = clock_timestamp(), got_on_at = clock_timestamp()`, sealed); err != nil {
				return err
			}
		}
		r.seen("commit", p.table, p.until)
		_, err := conn.ExecContext(ctx, "COMMIT")
		if committed = err == nil; committed {
			w.sealed += sealed
		}
		return said(err)
	})
	// Also after an error: the answer to a COMMIT can be lost on its way.
	for kind := range kinds {
		r.s.Invalidate(kind)
	}
	return n, changed, r.whoseTableIsGone(ctx, w, p, err)
}

// lockChunk keeps others from writing into the chunk of rows until the
// transaction has ended.
//
// It is the least lock that keeps writers out and that no two can hold at once:
// nobody who holds one like it is in the way when the rows are written. And it
// lets everybody else go on, who reads the chunk, or locks a row in it to change
// that later. The next stronger one would make those wait too, and in a
// compressed chunk they would then find no such row.
//
// Should this node freeze now, or its network be gone, nobody could store
// anything there until the server takes back what the node has begun. So the server
// does not wait long for its next statement (idle).
func (r *Runner) lockChunk(ctx context.Context, conn *sql.Conn, rows []row, waits bool) error {
	how := " NOWAIT"
	if waits {
		how = ""
	}
	var inUse bool
	err := conn.QueryRowContext(ctx, fmt.Sprintf(`SET LOCAL idle_in_transaction_session_timeout = %d; DO $1;
		SELECT coalesce(current_setting('memql.chunk_in_use', true), '') = 'yes'`, r.idle(rows).Milliseconds()), fmt.Sprintf(takeChunk, rows[0].chunk, how)).Scan(&inUse)
	switch err = said(err); {
	case inUse:
		return errBusy
	case errors.Is(err, errGone):
		return errChunk
	}
	return err
}

// takeChunk locks a chunk, or notes for the rest of the transaction that somebody
// else has it in use. The refusal is caught where it is made. As an error of the
// statement the server would write it into its log, and a pass can ask for one
// chunk some hundred times. What the block has locked stays locked after its end,
// until that of the transaction.
const takeChunk = `BEGIN
	LOCK TABLE ONLY %s IN SHARE ROW EXCLUSIVE MODE%s;
EXCEPTION WHEN lock_not_available THEN
	PERFORM set_config('memql.chunk_in_use', 'yes', true);
END`

// idle is how long the server waits for the next statement of a transaction that
// holds a chunk: a second, and for a large row, which can come over a slow line,
// another one for each megabyte, up to longestIdle.
func (r *Runner) idle(rows []row) time.Duration {
	largest := 0
	for _, row := range rows {
		largest = max(largest, row.size)
	}
	return min(r.chunkIdle+time.Duration(largest)*time.Microsecond, longestIdle)
}

// whoseTableIsGone looks into an answer that says a table is not there. If p's
// is, it was another one: something of the table's own has asked for it, as a
// trigger, a rule or a cast can, or the read has, for the list of chunks. Then the
// table refuses it. Nobody has seen what is in there.
func (r *Runner) whoseTableIsGone(ctx context.Context, w *work, p part, err error) error {
	var a answer
	if !errors.As(err, &a) || a.kind != errGone {
		return err
	}
	there := false
	if err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		return conn.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, p.table).Scan(&there)
	}); err != nil {
		return ours(err)
	}
	if there {
		a.kind = errRefused
	}
	return a
}

// keepNames keeps what the rows are called, until a replacement between other keys
// begins.
const keepNames = `INSERT INTO master_key_replaced_record (replacement, concept, record)
	SELECT $1, name->>0, name->>1 FROM json_array_elements($2::json) AS name ON CONFLICT DO NOTHING RETURNING true`

// kept is what is kept of a name. One that is longer than an index can take is
// cut, and what could be a sealed value is taken out of it before that: nobody
// would know a part of one for what it is.
func kept(name string) string {
	if utf8.RuneCountInString(name) <= 300 {
		return name
	}
	cut := []rune(withoutSealed(name))
	return string(cut[:min(300, len(cut))])
}

// statements are those prepared for one transaction. What stood in a row, and
// what is to stand there, goes to the server beside a statement and never in it:
// a statement is in the server's list of what is running, and in its log when it
// fails.
//
// They are closed when the transaction is over, and not before. The server's limit
// for one that stands still (idle) runs from an answer that says it is ready for
// the next statement. The driver closes a statement without asking for that. A
// node that froze right then would keep what it has in its hands without a limit.
type statements struct {
	conn *sql.Conn
	made map[string]*sql.Stmt
}

func (st statements) close() {
	for _, s := range st.made {
		_ = s.Close()
	}
}

// ask runs a statement that answers true or false for each of its rows: how many
// there are, and whether all of them say true.
func (st statements) ask(ctx context.Context, statement string, values []any) (n int, all bool, err error) {
	prepared := st.made[statement]
	if prepared == nil {
		if prepared, err = st.conn.PrepareContext(ctx, statement); err != nil {
			return 0, false, err
		}
		st.made[statement] = prepared
	}
	rows, err := prepared.QueryContext(ctx, values...)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	for all = true; rows.Next(); n++ {
		var is bool
		if err := rows.Scan(&is); err != nil {
			return 0, false, err
		}
		all = all && is
	}
	return n, all, rows.Err()
}

// write writes one row over what was read of it. It answers false when that is
// not there any more.
func (st statements) write(ctx context.Context, p part, r row) (bool, error) {
	statement, values := p.update(r)
	written, asMeant, err := st.ask(ctx, statement, values)
	if err != nil {
		return false, said(err)
	}
	if written > 0 {
		if !asMeant {
			return false, errRefused // something of the table's own put something else there
		}
		return true, nil
	}
	statement, values = p.stillThere(r)
	there, _, err := st.ask(ctx, statement, values)
	if err != nil {
		return false, said(err)
	}
	if there > 0 {
		return false, errRefused // something of the table's own threw the write away
	}
	return false, nil
}
