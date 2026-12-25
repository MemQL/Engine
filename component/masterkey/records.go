package masterkey

import (
	"context"
	"database/sql"
)

// records.go -- the two tables of records, and how a pass and the look read
// them.
//
// Both are hypertables: their rows are in chunks, each a range of time, and all
// but the newest are compressed after a while. They are read chunk by chunk, so
// that a pass holds each only as long as it reads it, has a place to go on from
// inside a table that can be most of what the instance stores, and unpacks no
// batch of a compressed chunk twice.

// recordTables are the two, as the whole Engine calls them.
var recordTables = []string{`"MemoryNodes"`, `"SecretMemoryNodes"`}

// recordPart is the rows of a table of records from one time on, and before
// another unless that is "".
//
// A sealed value can stand in payload, metadata and provenance. All three have
// to read as they did for any of them to be written: a record is changed as a
// whole.
func recordPart(table, from, until string) part {
	where := `"createdAt" >= '` + from + `' AND `
	if until != "" {
		where += `"createdAt" < '` + until + `' AND `
	}
	return part{
		table: table, until: until, from: table, where: where,
		row: "id", chunk: ofChunk, address: []column{{"concept", "text"}, {"id", "text"}, {`"createdAt"`, "timestamptz"}},
		texts:   []column{{"payload", "jsonb"}, {"metadata", "jsonb"}, {"provenance", "jsonb"}},
		records: true,
	}
}

// listChunks is where the time ranges of a table's chunks end, after a time.
const listChunks = `
SELECT range_end::text AS ends FROM timescaledb_information.chunks
 WHERE (hypertable_schema, hypertable_name) = (SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = $1::regclass)
   AND range_end > $2::timestamptz
 GROUP BY range_end ORDER BY range_end`

// chunks is a table of records after a time, in a part for each of its chunks.
//
// A part begins where the one before it ends, so that no time between two chunks
// is left out, should a record come there meanwhile. The last one has no end of
// its own: the time of a record can be infinity, which is before no time at all.
func (r *Runner) chunks(ctx context.Context, w *work, table, after string) (parts []part, err error) {
	var ends []string
	if err := w.step(ctx, r.smallLimit, func(ctx context.Context, conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx, listChunks, table, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var end string
			if err := rows.Scan(&end); err != nil {
				return err
			}
			ends = append(ends, end)
		}
		return rows.Err()
	}); err != nil {
		return nil, ours(err)
	}
	for n, end := range ends {
		p := recordPart(table, after, end)
		if n == len(ends)-1 {
			p = recordPart(table, after, "")
			p.until = end
		}
		parts, after = append(parts, p), end
	}
	return parts, nil
}
