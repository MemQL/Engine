package masterkey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// session.go -- the two maintenance sessions of a pass or a look, how one of
// them reads, and what the server answers.
//
// A maintenance session has none of the limits of a node's pools
// (component/database/maintenance_session.go), so every wait on it gets its
// limit here. One session reads and the other writes, and both are open only
// while a node has the lease. That is two connections for the whole instance,
// and one more for a moment when two nodes reach for the lease at once.

const (
	// Both: a statement whose client is gone ends within a second and lets go of
	// what it holds (step). A table that would hide rows from this role answers
	// with an error, where it would leave them out without a word and the pass
	// would believe it. A time that one session reads as text is the same time to
	// the other. And whatever the database's own default is, each statement sees what
	// is there when it begins to read. Otherwise it would see what was there before it
	// waited for somebody, and before the statements ahead of it in its transaction
	// (declare).
	//
	// No limit runs while the server waits for the rest of a question that it has begun
	// to answer. A node whose network died just then would keep what it holds for some
	// two hours. So the server asks after a node that has said nothing for half a minute,
	// and gives its connection up when no answer comes for another half. These settings
	// stand in a block of their own: a server that does not take them does the work
	// without them, and an error would take back all the others.
	//
	// TimescaleDB packs the rows of old chunks, and the last two settings can be such that
	// the server leaves all of those out of what it answers, without a word. So each session
	// sets them back, whatever they are for the database or the role. A third one is not a
	// node's to set back (showsAll).
	bothSettings = `SET client_connection_check_interval = '1s'; SET row_security = off; SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'; SET default_transaction_isolation = 'read committed'; ` +
		`DO $$ BEGIN SET tcp_keepalives_idle = '30s'; SET tcp_keepalives_interval = '10s'; SET tcp_keepalives_count = 3; EXCEPTION WHEN OTHERS THEN NULL; END $$; ` +
		`DO $$ BEGIN SET timescaledb.disable_load = off; EXCEPTION WHEN OTHERS THEN NULL; END $$; ` +
		`DO $$ BEGIN SET timescaledb.enable_columnarscan = on; EXCEPTION WHEN OTHERS THEN NULL; END $$; `

	// The reading one changes nothing, takes no lock but the one every reader takes,
	// and always reads its cursor to the end. Its transaction stands still while the
	// other session writes, and may do so for as long as any transaction of the
	// Engine's. A table so slow to write that this is not enough is done in several
	// turns. And bytes that are a text come as that text, where the look asks for
	// them.
	//
	// None of these limits runs while the server sends an answer that nobody takes. A
	// node that froze in the middle of a large one would keep its lock for as long as it
	// is frozen, for its system still answers when the server asks after it. So the server
	// gives up a connection when nothing gets through it for a minute. That setting stands
	// in a block of its own too.
	readerSettings = bothSettings + `SET default_transaction_read_only = on; SET lock_timeout = '1s'; SET statement_timeout = '30min'; SET cursor_tuple_fraction = 1; SET bytea_output = 'escape'; ` +
		`DO $$ BEGIN SET tcp_user_timeout = '60s'; EXCEPTION WHEN OTHERS THEN NULL; END $$`

	// The writing one holds rows that others may want while it waits for the next,
	// so it does not wait: a row in somebody's hands is left for later. Should its
	// node be gone without a word, the server ends its transaction within seconds, and
	// sooner while it has a chunk (lockChunk). And each statement is planned for the
	// row it is about: from its sixth on the server would take one plan for all of
	// them, which locks every chunk there is.
	writerSettings = bothSettings + `SET lock_timeout = '100ms'; SET statement_timeout = '30s'; SET idle_in_transaction_session_timeout = '10s'; SET plan_cache_mode = force_custom_plan`

	// readLimit is how long one FETCH may take: a chunk in which nothing is found
	// is read by a single one.
	readLimit = 30*time.Minute + 10*time.Second

	// A FETCH asks for at most so many rows, and for fewer when the last ones were
	// large: the server lays them all aside, on its disk if need be, before it
	// sends the first. So the first one asks for few.
	fetchRows  = 100
	fetchFirst = 10
)

// session is one maintenance session.
type session struct {
	mu    sync.Mutex // one step at a time: the work's, and those of its keeper
	conn  *sql.Conn
	done  func()
	wire  net.Conn
	pid   int64
	isCut atomic.Bool
	// gaveWay: it was cut because somebody waited for what it held.
	gaveWay atomic.Bool
}

// sessions is the two of a pass. The one that reads is replaced after it gave
// way.
type sessions struct {
	writer *session
	reader atomic.Pointer[session]
}

func (s *sessions) close() {
	s.writer.done()
	if reader := s.reader.Load(); reader != nil {
		reader.done()
	}
}

// opener opens a connection for a session of its own, and answers what closes it.
type opener = func(context.Context) (*sql.Conn, func(), error)

// openSession opens a session with settings, which last as long as it does.
func openSession(ctx context.Context, open opener, limit time.Duration, settings string) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, done, err := open(ctx)
	if errors.Is(err, database.ErrUnreadableDSN) {
		err = errAddress
	}
	if err != nil {
		return nil, ours(err)
	}
	s := &session{conn: conn, done: done}
	err = conn.Raw(func(driver any) error {
		c, ok := driver.(interface{ Conn() net.Conn })
		if !ok {
			return errors.New("the driver of the maintenance session does not show its connection")
		}
		s.wire = c.Conn()
		return nil
	})
	if err == nil {
		err = s.step(ctx, limit, func(ctx context.Context, conn *sql.Conn) error {
			if settings != "" {
				if _, err := conn.ExecContext(ctx, settings); err != nil {
					return err
				}
			}
			return conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&s.pid)
		})
	}
	if err != nil {
		done()
		return nil, ours(err)
	}
	return s, nil
}

// step runs do, and cuts the connection when it takes longer than limit or when
// ctx ends.
//
// Nothing less ends a wait. The driver looks at a context's deadline when it
// begins to read an answer and not again, reads rows without any, and never
// learns that a context was cancelled. The server notices the cut within a
// second, also in the middle of a statement, and takes back what was not
// committed.
func (s *session) step(ctx context.Context, limit time.Duration, do func(context.Context, *sql.Conn) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isCut.Load() {
		return errCut
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	defer context.AfterFunc(ctx, s.cut)()
	err := do(ctx, s.conn)
	switch {
	case err == nil:
		return nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("the database did not answer within %v", limit)
	case ctx.Err() != nil:
		return ctx.Err()
	case s.isCut.Load():
		return errCut
	}
	return err
}

// step is a step on the session that writes. The end of ctx does not cut it: it
// is short, has its own limit, and may be the one that gives the lease back.
func (s *sessions) step(ctx context.Context, limit time.Duration, do func(context.Context, *sql.Conn) error) error {
	return s.writer.step(context.WithoutCancel(ctx), limit, do)
}

// each asks a question about a table through a cursor, one whose answers are all texts,
// and hands take every row of them. It answers whether the table can have more rows, which
// the server shows to nobody (ownFile). An error of take's is answered as it is. When the
// read gave way, or could not be sure to see everything (declare), the answer is
// errLater.
func (s *session) each(ctx context.Context, limit time.Duration, table, question string, take func([]sql.NullString) error) (hides bool, err error) {
	defer func() {
		// The cursor goes with its transaction, and so does what it locks.
		if err := s.step(context.WithoutCancel(ctx), limit, func(ctx context.Context, conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx, "ROLLBACK")
			return err
		}); err != nil {
			s.cut()
		}
	}()
	hides, err = s.declare(ctx, limit, table, question)
	for count := fetchFirst; err == nil; {
		n, size := 0, 0
		var taking error // what went wrong with the rows, and not with their read
		err = s.step(ctx, readLimit, func(ctx context.Context, conn *sql.Conn) error {
			rows, err := conn.QueryContext(ctx, fmt.Sprintf("FETCH %d FROM part", count))
			if err != nil {
				return err
			}
			defer rows.Close()
			columns, err := rows.Columns()
			if err != nil {
				return err
			}
			for rows.Next() {
				texts, into := make([]sql.NullString, len(columns)), make([]any, len(columns))
				for i := range texts {
					into[i] = &texts[i]
				}
				if err := rows.Scan(into...); err != nil {
					return err
				}
				n++
				for _, text := range texts {
					size += len(text.String)
				}
				if s.isCut.Load() {
					return errCut
				}
				if taking = take(texts); taking != nil {
					return taking
				}
			}
			return rows.Err()
		})
		if taking != nil {
			return hides, taking
		}
		if err == nil && n < count {
			return hides, nil
		}
		count = min(fetchRows, max(1, batchBytes/(size/max(n, 1)+1)))
	}
	if s.gaveWay.Load() && ctx.Err() == nil {
		return hides, errLater
	}
	return hides, said(err)
}

// declare begins a transaction, and in it the cursor for a question about a table.
//
// WHAT A CURSOR SEES IS FIXED BEFORE THE SERVER PLANS ITS READ, and only while it plans
// does it ask for the locks on the table's chunks. If it has to wait there for somebody
// who unpacks a chunk, or empties one and puts its rows back, their rows are newer than
// what the cursor sees. It would find none of them, and say nothing. So EXPLAIN plans
// the same question first. That takes every lock there is to take, and the transaction
// keeps them: the cursor waits for nobody.
//
// TWO THINGS WAIT FOR NO LOCK OF A READER'S. Somebody packs the rows of a chunk that were
// open beside its packed ones: the cursor sees them where they were, and the plan looks
// for them where they are now. And somebody stores a row for which there was no chunk: the
// new one has no lock on it, and there the cursor could have to wait after all. So when a
// table's chunks are not what they were before all this, its read is left for later. The
// cursor asks for them as well, with what it sees itself (unlessNew). For a new one can be
// gone again when it has waited, and its rows be in an older one.
//
// AND THE SERVER HAS TO SHOW EVERYTHING (showsAll) while it plans the cursor. How it is set
// can change between two messages, and never within one. So that is asked in one with the
// cursor. What it is after that takes nothing from a cursor that is planned. Whether the table
// hides anything (ownFile) is asked there too: the transaction has its lock on the table by
// then, and waits for nobody.
func (s *session) declare(ctx context.Context, limit time.Duration, table, question string) (hides bool, err error) {
	ask := func(statement string, answer ...any) error {
		return s.step(ctx, limit, func(ctx context.Context, conn *sql.Conn) error {
			if len(answer) > 0 {
				return conn.QueryRowContext(ctx, statement).Scan(answer...)
			}
			_, err := conn.ExecContext(ctx, statement)
			return err
		})
	}
	var before, after string
	var restoring sql.NullString
	of := func(question string) string { return strings.ReplaceAll(question, "$1", literal(table)) }
	chunks := of(chunksOf)
	if err := ask("BEGIN READ ONLY; "+chunks, &before); err != nil {
		return false, err
	}
	question = unlessNew(question, chunks, before)
	if err := ask("EXPLAIN " + question); err != nil {
		return false, err
	}
	if err := ask("DECLARE part NO SCROLL CURSOR FOR "+question+"; SELECT "+isRestoring+", ("+chunks+"), "+of(ownFile), &restoring, &after, &hides); err != nil {
		return false, err
	}
	if err := showsAll(restoring); err != nil {
		return false, err
	}
	if before != after {
		return false, errLater
	}
	return hides, nil
}

// unlessNew is a question that is answered only while a table's chunks are these. The
// server asks for them once, before the first row, and sees there what it sees of the
// rows. It has no other way to refuse than an error of its own: here that there is no type
// of such a name. That one is taken for a table that has just been changed (meaning).
func unlessNew(question, chunks, are string) string {
	return `SELECT q.* FROM (` + question + `) AS q WHERE (
		SELECT CASE WHEN are = ` + literal(are) + ` THEN true ELSE ('"it has other chunks now: ' || are || '"')::regtype IS NULL END FROM (` + chunks + `) AS now (are))`
}

// literal is a text as it stands in a statement.
func literal(text string) string { return "'" + strings.ReplaceAll(text, "'", "''") + "'" }

// chunksOf is the chunks of a table as they are now, and nothing for one that has none.
// Whoever changes how a chunk is to be read writes its row in this list anew, and xmin
// says who has written it last.
const chunksOf = `
SELECT coalesce(string_agg(c.id || ' ' || c.xmin, ',' ORDER BY c.id), '')
  FROM _timescaledb_catalog.chunk c JOIN _timescaledb_catalog.hypertable h ON h.id = c.hypertable_id
 WHERE ` + isTheTable

// ownFile is whether a hypertable has anything in a file of its own. Its rows belong into its
// chunks. But a session that begins while the database is set for a restore stores them in that
// file, for as long as it lasts, and a read of any other one passes over them without a word.
// Only how large the file is tells that there can be some. It stays that large when they are
// deleted, until the next VACUUM.
const ownFile = `EXISTS (SELECT FROM _timescaledb_catalog.hypertable h WHERE ` + isTheTable + ` AND pg_relation_size($1::regclass) > 0)`

const isTheTable = `(h.schema_name, h.table_name) = (SELECT n.nspname, t.relname FROM pg_class t JOIN pg_namespace n ON n.oid = t.relnamespace WHERE t.oid = $1::regclass)`

// isRestoring is how the database is set: "on" while it is being restored, and nothing
// where nobody knows the setting. Whoever begins a restore has it set for the database, and
// the server tells only the sessions that come after that. One that is open sees every row,
// but not what the restore is still to bring back. So the question is also what the database
// has for everybody. The end of a restore takes back that, and no more.
const isRestoring = `CASE WHEN EXISTS (
	SELECT FROM pg_db_role_setting
	 WHERE setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()) AND setrole = 0 AND 'timescaledb.restoring=on' = ANY (setconfig)
) THEN 'on' ELSE current_setting('timescaledb.restoring', true) END`

// showsAll is whether a server that answers so shows all the rows there are. While a
// database is set for a restore TimescaleDB leaves the packed ones out, and says nothing.
// That lasts until whoever restores it says that it is over, which can be forgotten. No node
// says it for them: there may be more to come. A server that has not loaded TimescaleDB does
// not know the setting, and leaves the packed rows out as well.
func showsAll(restoring sql.NullString) error {
	switch restoring.String {
	case "off":
		return nil
	case "on":
		return errRestoring
	}
	return errNotLoaded
}

// seesAll asks whether the server shows a session all the rows there are.
func seesAll(ctx context.Context, conn *sql.Conn) error {
	var restoring sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT `+isRestoring).Scan(&restoring); err != nil {
		return err
	}
	return showsAll(restoring)
}

// cut ends the connection, and with it whatever anybody waits for on it.
func (s *session) cut() {
	s.isCut.Store(true)
	_ = s.wire.Close()
}

// What an answer means for the work.
var (
	// errLater: not now. Somebody else has it in their hands, or has just changed
	// the table. It is left for the next pass.
	errLater = errors.New("it cannot be done now")
	// errChunk: the same for all the rows in one chunk, and none of them is tried
	// alone. It is not there any more, or somebody else is writing into it (errBusy).
	errChunk = fmt.Errorf("%w, nor anything else in its chunk", errLater)
	errBusy  = fmt.Errorf("%w: somebody else is writing into that", errChunk)
	// errRefused: the table does not allow it, now or later.
	errRefused = errors.New("the table does not allow it")
	// errGone: the table is not there any more.
	errGone = errors.New("the table is not there any more")
	// errServer, errCut: the server is in trouble, or the connection to it. The
	// work stops, and goes on later from its place.
	errServer = errors.New("the database could not do it")
	errCut    = errors.New("the connection is gone")
	// errRestoring, errNotLoaded: the server does not show all the rows there are, and says
	// so of none (showsAll). The work stops before it reads any.
	errRestoring = errors.New("the database is still set for a restore, and does not show all of its rows: SELECT timescaledb_post_restore() there ends that, and after it the nodes have to be restarted")
	errNotLoaded = errors.New("the database does not show all of its rows: its server has not loaded TimescaleDB")
	// errLeaseLost: another node has taken over.
	errLeaseLost = errors.New("another node has taken over the work")
	// errAddress, errNoInstance, errElsewhere: with the settings there are a session
	// cannot be opened, or it is not at the instance. An address is in no error.
	errAddress    = errors.New("an address cannot be read: the one in " + memorynodes.EnvDSN + ", or the one in " + memorynodes.EnvDirectDSN)
	errNoInstance = errors.New("no instance is at the address in " + memorynodes.EnvDSN + ", or in " + memorynodes.EnvDirectDSN + " when that is set")
	errElsewhere  = errors.New(memorynodes.EnvDSN + " and " + memorynodes.EnvDirectDSN + " lead to two different places: the last replacement of the master key is not the same in both")
)

// answer is what the server said, by its code alone. Its words are in no error
// of this package, because they can quote the row they are about.
type answer struct {
	code string
	kind error
}

func (a answer) Error() string { return a.kind.Error() + " (SQLSTATE " + a.code + ")" }
func (a answer) Unwrap() error { return a.kind }

// said is err without the server's words, by what it means for the work.
func said(err error) error {
	var server pgdriver.Error
	if !errors.As(err, &server) {
		return err
	}
	code := server.Field('C')
	return answer{code, meaning(code)}
}

func meaning(code string) error {
	switch code {
	case "55P03", "55006", // a lock not gotten in time, an object in use
		"40001", "40P01", // two transactions in each other's way
		"42703", "42704", "42804": // the table has just been changed
		return errLater
	case "42P01":
		return errGone
	case "53400": // more than the server's settings allow one statement
		return errRefused
	}
	// The connection, the transaction, the server's resources, somebody who ends
	// it, its disk, and what it cannot explain itself.
	if len(code) < 2 || slices.Contains([]string{"08", "25", "53", "57", "58", "XX"}, code[:2]) {
		return errServer
	}
	return errRefused
}

// ours is said for what has to do with no table a pass is at: a session that is
// opened, a statement on the replacement's own rows.
func ours(err error) error {
	var a answer
	if errors.As(said(err), &a) {
		return answer{a.code, errServer}
	}
	return err
}
