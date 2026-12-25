package masterkey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/secret"
)

// look.go -- the look through everything, which has to find nothing before a
// replacement ends.
//
// A pass reads what it can write: the texts of tables. THE LOOK READS WHATEVER
// KEEPS ROWS, and each row whole, as the server shows it as JSON. So it also sees
// a value in a column of any other type, in a part of a record that nobody
// rewrites, and in a view that keeps rows of its own. No pass can do anything
// about one of those. It keeps the old key in use, and its place is named.
//
// It changes nothing, and what it cannot read is named too, so that nobody takes
// it for a place where nothing is. So is a table that can have rows which the server
// shows to nobody (ownFile). What it does not see: a large object, what a file outside
// the tables holds, the rows of a foreign table, which stand at another server, and a
// value in a form other than the one it is sealed in, such as its bytes without their
// base64. Nor does it see what is not there yet. A transaction that began before the
// start and is still open after the end can bring a value back, and only a look after
// that one finds it.

// Place is a table, or a view that keeps rows of its own, and how many values in
// it the second key opens.
type Place struct {
	Table  string
	Values int64
}

// Look reads through everything the instance keeps rows in, and answers where
// this process's second key opens anything. None: the key is not needed here any
// more. It answers what it has seen also with an error that names what it could
// not look at. Where its sessions are not at this instance it does not look.
//
// It needs a connection of its own and no more than the right to read. It takes
// no lease, so it may run beside a node's work.
func (s *Service) Look(ctx context.Context) ([]Place, error) {
	r, err := s.worker()
	if err != nil {
		return nil, err
	}
	watcher, err := openSession(ctx, s.OpenSession, r.smallLimit, readerSettings)
	if err != nil {
		return nil, err
	}
	w := &work{sessions: sessions{writer: watcher}}
	defer w.close()
	if err := s.isHere(ctx, watcher, r.smallLimit); err != nil {
		return nil, err
	}
	var saw map[string]*sight
	if err := r.watched(ctx, w, func(ctx context.Context) (err error) {
		saw, err = r.lookThrough(ctx, w)
		return err
	}); err != nil {
		return nil, err
	}
	var places []Place
	var closed, hiding []string
	for _, table := range slices.SortedFunc(maps.Keys(saw), order) {
		s := saw[table]
		if n := s.comes + s.stays; n > 0 {
			places = append(places, Place{table, n})
		}
		if s.closed {
			closed = append(closed, table)
		}
		if s.hides {
			hiding = append(hiding, table)
		}
	}
	if len(closed) == 0 {
		return places, nil
	}
	says := "the look for what the second master key opens could not read everything, and has to be made again: " + strings.Join(closed, ", ")
	if len(hiding) > 0 {
		says += ". " + mayHideRows(hiding)
	}
	return places, errors.New(says)
}

// sight is what a look has seen in one table or view.
type sight struct {
	// comes is how many values of the old key stand where a pass comes for them,
	// and stays how many stand anywhere else.
	comes, stays int64
	// closed: it could not be read, or not to its end. hides: it can have rows that the
	// server shows to nobody (ownFile), and so it was not read to its end either.
	closed, hides bool
}

// orBefore is for a table that was read again: what was seen in it before counts as
// well, but no value twice. One that is gone from it can be in another table by now, and
// the look have been through that.
func (s *sight) orBefore(was sight) {
	if was.comes+was.stays > s.comes+s.stays {
		s.comes, s.stays = was.comes, was.stays
	}
	s.closed = s.closed || was.closed
}

// lookThrough is the look. It answers what it has seen in each table and view that
// is there, and that is nothing in most of them. An error stopped it, and the next
// look begins anew, but for what this one has given up (at).
func (r *Runner) lookThrough(ctx context.Context, w *work) (map[string]*sight, error) {
	saw := map[string]*sight{}
	for looked := map[string]bool{}; ; {
		var all []table
		// Where not even what the list is made of can be found, it is empty.
		if err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) (err error) {
			all, err = list(ctx, conn, true)
			return err
		}); err != nil && !errors.Is(said(err), errGone) {
			return nil, ours(err)
		}
		for _, name := range recordTables {
			if !slices.ContainsFunc(all, func(t table) bool { return t.name == name }) {
				return nil, fmt.Errorf("%w: there is no %s", errNoInstance, name)
			}
		}
		// Whatever is new, or has another name than it had when the look came to it,
		// is still to be read. And so is a table that was made a hypertable since: its
		// rows are not where the look has asked for them.
		is := func(t table) string { return fmt.Sprint(t.oid, " ", t.name, " ", t.whole().from) }
		all = slices.DeleteFunc(all, func(t table) bool { return looked[is(t)] })
		if len(all) == 0 {
			return saw, nil
		}
		for _, t := range all {
			looked[is(t)] = true
			before := saw[t.name]
			saw[t.name] = &sight{}
			parts := []part{t.whole()}
			if slices.Contains(recordTables, t.name) {
				var err error
				if parts, err = r.chunks(ctx, w, t.name, "-infinity"); err != nil {
					return nil, err
				}
				if len(parts) == 0 {
					parts = []part{t.whole()} // it has no chunk, and can hide rows all the same
				}
			}
			for _, p := range parts {
				if err := r.lookAt(ctx, w, p, saw); err != nil {
					return nil, err
				}
			}
			if before != nil {
				saw[t.name].orBefore(*before)
			}
		}
	}
}

// lookAt reads one part, and notes what it has seen. It begins again after it
// gave way to somebody, and when somebody else has the table in their hands, a
// few times.
func (r *Runner) lookAt(ctx context.Context, w *work, p part, saw map[string]*sight) error {
	for try := 1; ; try++ {
		var s sight
		err := r.at(ctx, w, place{p.table, "look " + p.until}, func() error {
			r.seen("look", p.table, p.until)
			reader, err := r.reader(ctx, w)
			if err != nil {
				return err
			}
			hides, err := reader.each(ctx, r.smallLimit, p.source(), p.look(), func(read []sql.NullString) error {
				row, comes := int64(r.keys.Holds(read[0].String)), int64(r.keys.Holds(read[1].String))
				s.comes += comes
				s.stays += max(0, row-comes)
				return nil
			})
			if hides {
				saw[p.table].closed, saw[p.table].hides = true, true
			}
			return r.whoseTableIsGone(ctx, w, p, err)
		})
		if errors.Is(err, errLater) && try < r.lookTries {
			if err := r.pause(ctx); err != nil {
				return err
			}
			continue
		}
		s.closed = errors.Is(err, errLater) || errors.Is(err, errRefused)
		if err != nil && !s.closed && !errors.Is(err, errGone) {
			return err
		}
		saw[p.table].comes += s.comes
		saw[p.table].stays += s.stays
		saw[p.table].closed = saw[p.table].closed || s.closed
		if !errors.Is(err, errRefused) {
			w.looked.Add(1)
		}
		return nil
	}
}

// look is the look's read of the part. Of every row in which anything could be a
// sealed value it answers the row, and beside it the texts that a pass reads of
// it.
//
// A record's reference to its schema is left out when it is one: it ends in a
// digest, which is long enough to be taken for a sealed value in every record
// there is. Of nothing but hexadecimal digits, it is none.
func (p part) look() string {
	whole, texts := "to_jsonb(r.*)", "''"
	if p.records {
		whole = `(to_jsonb(r.*) #- CASE WHEN r.schema->>'$ref' ~ '^memql-schema:[0-9a-f]+$' THEN '{schema,$ref}'::text[] ELSE '{}' END)`
	}
	if len(p.texts) > 0 {
		var all []string
		for _, c := range p.texts {
			all = append(all, c.Name+"::text")
		}
		texts = "concat_ws(chr(10), " + strings.Join(all, ", ") + ")"
	}
	return "SELECT " + whole + "::text, " + texts + " FROM " + p.from + " AS r WHERE " + p.where + whole + `::text COLLATE "C" ~ '` + secret.SealedPattern + "'"
}
