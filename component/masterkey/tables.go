package masterkey

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/MemQL/Engine/component/secret"
)

// tables.go -- which tables a pass goes through, how a row is read, and how it
// is written back.
//
// The Engine knows no app's tables and does not have to: the list comes from
// the server's own catalogue, in every pass and every look, and the old key says
// what in them is a value of its own.

// table is one ordinary table of the instance, or for the look a view that keeps
// rows of its own. Its name, and those of its columns and types, are as the
// server writes them in a statement: it is the one that quotes them.
type table struct {
	name string
	// oid is the server's number for it, which it keeps under another name.
	oid int64
	// kept is where the rows of a view of TimescaleDB's are, "" for all others.
	kept string
	// texts are the columns that can hold a sealed value.
	texts []column
	// key is the columns of its primary key.
	key []string
	// time is the column that a hypertable is divided by, nil for any other table.
	time *column
}

type column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// listTables is every ordinary table outside the server's own schemas and
// TimescaleDB's, and with $1 also every view there that keeps rows of its own:
// the materialized ones, and those that TimescaleDB keeps up to date by itself.
//
// A column can hold a sealed value when its type is one for text, json or
// jsonb, an array of one, or a domain over any of these (made_of). One that the
// server computes is left out: it follows those it is computed from.
const listTables = `
WITH RECURSIVE made_of (type, of) AS (
	SELECT oid, oid FROM pg_type
	UNION
	SELECT m.type, CASE t.typtype WHEN 'd' THEN t.typbasetype ELSE t.typelem END
	  FROM made_of m JOIN pg_type t ON t.oid = m.of
	 WHERE t.typtype = 'd' OR (t.typcategory = 'A' AND t.typelem <> 0)
), columns AS (
	SELECT attrelid, attname, attnum, json_build_object('name', quote_ident(attname), 'type', format_type(atttypid, atttypmod)) AS col,
	       attgenerated = '' AND atttypid IN (
		SELECT m.type FROM made_of m JOIN pg_type t ON t.oid = m.of
		 WHERE t.typcategory = 'S' OR t.oid IN ('json'::regtype, 'jsonb'::regtype)) AS holds_text
	  FROM pg_attribute WHERE attnum > 0 AND NOT attisdropped
)
SELECT c.oid::bigint, c.oid::regclass::text,
       coalesce(quote_ident(v.materialization_hypertable_schema) || '.' || quote_ident(v.materialization_hypertable_name), ''),
       (SELECT coalesce(json_agg(a.col ORDER BY a.attnum), '[]') FROM columns a WHERE a.attrelid = c.oid AND a.holds_text AND c.relkind = 'r')::text,
       (SELECT coalesce(json_agg(a.col->'name' ORDER BY k.place), '[]')
          FROM pg_index i CROSS JOIN unnest(i.indkey) WITH ORDINALITY AS k (attnum, place)
          JOIN columns a ON a.attrelid = c.oid AND a.attnum = k.attnum
         WHERE i.indrelid = c.oid AND i.indisprimary)::text,
       coalesce((SELECT a.col FROM timescaledb_information.dimensions d JOIN columns a ON a.attrelid = c.oid AND a.attname = d.column_name
         WHERE d.hypertable_schema = n.nspname AND d.hypertable_name = c.relname AND d.dimension_number = 1)::text, 'null')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN timescaledb_information.continuous_aggregates v ON v.view_schema = n.nspname AND v.view_name = c.relname
 WHERE (c.relkind = 'r' OR $1 AND (c.relkind = 'm' AND c.relispopulated OR v.view_name IS NOT NULL))
   AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'
   AND NOT EXISTS (
	SELECT FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
	 WHERE d.classid = 'pg_namespace'::regclass AND d.objid = n.oid AND d.refclassid = 'pg_extension'::regclass
	   AND d.deptype = 'e' AND e.extname = 'timescaledb')`

// allTables is every table a pass goes through, in its order.
func allTables(ctx context.Context, conn *sql.Conn) ([]table, error) {
	return list(ctx, conn, false)
}

func list(ctx context.Context, conn *sql.Conn, views bool) ([]table, error) {
	rows, err := conn.QueryContext(ctx, listTables, views)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tables []table
	for rows.Next() {
		var t table
		var texts, key, time string
		if err := rows.Scan(&t.oid, &t.name, &t.kept, &texts, &key, &time); err != nil {
			return nil, err
		}
		if err := cmp.Or(json.Unmarshal([]byte(texts), &t.texts), json.Unmarshal([]byte(key), &t.key), json.Unmarshal([]byte(time), &t.time)); err != nil {
			return nil, err
		}
		tables = append(tables, t)
	}
	slices.SortFunc(tables, func(a, b table) int { return order(a.name, b.name) })
	return tables, rows.Err()
}

// order is the order of a pass: the tables of records, then the others by name.
func order(a, b string) int {
	rank := func(name string) int {
		if i := slices.Index(recordTables, name); i >= 0 {
			return i
		}
		return len(recordTables)
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a, b))
}

// part is what one cursor reads: a table, or a time range of a table of records.
type part struct {
	table string
	until string // the end of its time range, "" for a whole table
	// from and where limit the read.
	from, where string
	// row is what a row is called among the names that a replacement keeps, and
	// chunk, in a hypertable, the chunk it is in.
	row, chunk string
	// address finds a row again, texts is what can hold a value in it.
	address, texts []column
	records        bool
}

// whole is the table read by one cursor.
//
// A row is found again by its place, ctid, which it loses when anybody changes
// it. The rows of a hypertable are in its chunks, and a place there says nothing
// (a compressed one has none): they are found by their chunk and by the time they
// are divided by. Together with the text that was read that is enough, because one
// old value always becomes the same new one, in whichever row of the chunk it
// stands. The chunk belongs to it because only that is locked: an equal row in
// another one is written in its own turn.
func (t table) whole() part {
	p := part{table: t.name, from: "ONLY " + t.name, row: "ctid::text", address: []column{{"ctid", "tid"}}, texts: t.texts}
	if t.time != nil {
		p.from, p.row, p.address, p.chunk = t.name, t.time.Name+"::text", []column{{"tableoid", "oid"}, *t.time}, ofChunk
	}
	if t.kept != "" {
		p.from = t.kept
	}
	if len(t.key) > 0 {
		p.row = "concat_ws('/', " + strings.Join(t.key, "::text, ") + "::text)"
	}
	return p
}

// source is the table that the part's rows are read from: its own, or the one in
// which a view keeps them.
func (p part) source() string { return strings.TrimPrefix(p.from, "ONLY ") }

// ofChunk is the chunk that a row of a hypertable is in, as the server writes it
// in a statement.
const ofChunk = "tableoid::regclass::text"

// text is a column as text, compared byte by byte whatever its collation.
func (c column) text() string { return c.Name + `::text COLLATE "C"` }

// read is the one read of the part. Of every row with a text that could be, or
// hold, a sealed value it answers the row's name, its chunk, its address and its
// texts.
func (p part) read() string {
	what := []string{p.row, cmp.Or(p.chunk, "''")}
	for _, c := range p.address {
		what = append(what, c.Name+"::text")
	}
	var could []string
	for _, c := range p.texts {
		what = append(what, c.Name+"::text")
		could = append(could, c.text()+" ~ '"+secret.SealedPattern+"'")
	}
	return "SELECT " + strings.Join(what, ", ") + " FROM " + p.from + " WHERE " + p.where + "(" + strings.Join(could, " OR ") + ")"
}

// row is a row as it was read, and what is to stand in it.
type row struct {
	kind, name, chunk string
	address           []any
	old, new          []sql.NullString
	// changed is which texts are written, compared which have to read as they did.
	changed, compared []int
	// values is how many the old key opens in it, size the length of its texts.
	values int64
	size   int
}

// seal is one row of the read, with what the old key opens in it sealed again.
func (p part) seal(read []sql.NullString, keys *secret.Replacement) row {
	r := row{kind: p.table, name: read[0].String, chunk: read[1].String}
	read = read[2:]
	for _, a := range read[:len(p.address)] {
		r.address = append(r.address, a.String)
	}
	r.old, r.new = read[len(p.address):], make([]sql.NullString, len(p.texts))
	for i, old := range r.old {
		text, values := keys.Text(old.String)
		if values > 0 {
			r.changed = append(r.changed, i)
			r.new[i] = sql.NullString{String: text, Valid: true}
		}
		if values > 0 || p.records {
			r.compared = append(r.compared, i)
		}
		r.values += int64(values)
		r.size += len(old.String)
	}
	if p.records {
		r.kind = read[0].String
	}
	// A primary key can be, or hold, a sealed value.
	r.name, _ = keys.Text(r.name)
	return r
}

// asRead is the condition that a row still is what was read, with its values.
func (p part) asRead(r row) (condition string, values []any) {
	values = slices.Clone(r.address)
	var is []string
	for i, c := range p.address {
		is = append(is, c.Name+" = $"+strconv.Itoa(i+1)+"::"+c.Type)
	}
	for _, i := range r.compared {
		values = append(values, r.old[i])
		is = append(is, p.texts[i].text()+" IS NOT DISTINCT FROM $"+strconv.Itoa(len(values))+"::text")
	}
	return strings.Join(is, " AND "), values
}

// update writes a row over what was read of it, and over nothing else. Of the
// row it wrote it answers whether it holds what was written: something of the
// table's own can have put something else there.
func (p part) update(r row) (statement string, values []any) {
	condition, values := p.asRead(r)
	var set, holds []string
	for _, i := range r.changed {
		values = append(values, r.new[i])
		value := "$" + strconv.Itoa(len(values)) + "::text"
		set = append(set, p.texts[i].Name+" = "+value+"::"+p.texts[i].Type)
		holds = append(holds, p.texts[i].text()+" IS NOT DISTINCT FROM "+value)
	}
	return "UPDATE " + p.from + " SET " + strings.Join(set, ", ") + " WHERE " + condition + " RETURNING " + strings.Join(holds, " AND "), values
}

// stillThere asks whether a row still is what was read.
func (p part) stillThere(r row) (question string, values []any) {
	condition, values := p.asRead(r)
	return "SELECT true FROM " + p.from + " WHERE " + condition, values
}
