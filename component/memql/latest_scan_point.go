package memql

import (
	"strings"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/uptrace/bun"
)

// latestPointScan builds the scan of a read whose filter pins ONE row id: the
// row's latest version through public.memql_latest_node, or nil when the
// filter pins no row.
//
// WHY. For a read of one row the cost is planning, not execution. The
// latest-key form names the hypertable twice (the key enumeration and the
// payload probe), and the engine sends each statement with its values
// inlined, so PostgreSQL plans every one from nothing: every chunk, times
// every index of every chunk. A statement that names no table has nothing to
// plan per chunk. Inside the function the key read keeps one generic plan on
// the connection, made again only when the hypertable changes under it (a new
// chunk, an ANALYZE, an index), and the payload read is planned with the row's
// own instant, so TimescaleDB plans the one chunk that holds it.
//
// THE KEY READ SORTS BY THE ID FIRST. This scan is also how a caller asks
// whether a row exists, so the function answers for ids nothing was written
// under and for rows last written long ago. A key read of ORDER BY
// "createdAt" DESC LIMIT 1 is the shape TimescaleDB plans as an ordered walk
// of the chunks costed by its first chunk alone, and for a row about to be
// created that walk reads whole chunks through their createdAt index. With
// the id matched by = ANY and sorted first, ordered append is ruled out and
// every chunk is probed through an index the id leads, whatever the statistics
// say. That costs one probe per chunk on every call.
//
// WHEN IT IS TAKEN. The filter must REQUIRE a concept and one row id: a
// top-level AND conjunct `concept == C` beside a top-level AND conjunct
// `id == X`, the terms latestScanTerms reads for the key enumeration. Nothing
// else pins a row. An equality under OR or NOT leaves other rows in the
// result, and so does `!=`; an id inside a spec body is not the read's own; a
// membership (`id in [...]`) and a read of several ids keep the latest-key
// enumeration; two equalities naming different ids are left there too (such a
// read returns nothing either way); and a read with no mandatory concept
// keeps the collapse. Every one of those reads builds the statement it would
// build without this scan, byte for byte.
//
// IT RETURNS THE SAME ROWS. A row this read can return is row X at its latest
// version, when that version satisfies the whole filter. The function yields
// exactly that version (at or before asOf when the read has one). The whole
// compiled filter then runs on it in SQL: the concept, every payload term and
// the row-authorization terms. A row whose latest version stopped matching
// (renamed, archived, moved to another concept, another owner's) is refused
// by that WHERE clause, and
// latestMatchingNodes' recheck still runs on what the scan returns. The
// declared order, the keyset predicate and the limit are applied above the
// scan, over at most one row. A read that pins a row and also requires a
// payload term is still one row, so it is read here and the term is judged on
// that row.
//
// ACROSS REPLICAS. The function is STABLE: its two reads share the calling
// statement's snapshot, so a version committed between them cannot be half
// seen. What a connection keeps between calls is PLANS, never row values, and
// nothing is kept in this process: a read made after another replica's write
// committed returns that write, a write into a chunk created after the plan
// was made included (creating a chunk invalidates the plans that name the
// hypertable). The result cache sits above this scan, and so does
// ContextWithFreshRead, which bypasses it.
//
// Tests (latest_scan_point_db_test.go, latest_scan_point_test.go): what pins a
// read and what must not, the scan's statement, and the plan of the
// function's key read.
func (e *MemQLEngine) latestPointScan(db *bun.DB, rows *[]memorynodes.MemoryNode, expr ExpressionNode, timestamp *time.Time) *bun.SelectQuery {
	id, pinned := latestPointID(expr, e.specBody)
	if !pinned {
		return nil
	}
	// NULL is the function's "no cutoff".
	var asOf any
	if timestamp != nil {
		asOf = timestamp.UTC()
	}
	return db.NewSelect().Model(rows).
		ModelTableExpr("public.memql_latest_node(?::text, ?::timestamptz) AS mn", id, asOf)
}

// latestPointID is the one row id expr requires, as the stored id the filter
// compares against, when it requires exactly one (see latestPointScan).
func latestPointID(expr ExpressionNode, specBody func(name string) ExpressionNode) (string, bool) {
	concept, _, ids := latestScanTerms(expr, specBody)
	if concept == "" {
		return "", false
	}
	pinned := ""
	for _, term := range ids {
		if term.Operator != OpEq || term.TextConcat != nil {
			continue
		}
		value, isString := term.Value.(string)
		if !isString {
			// An id compared with another field pins nothing. The filter
			// still judges it on the row.
			continue
		}
		// The filter's own resolution of the same term (compileIdComparison),
		// so the function is asked for exactly the id the WHERE clause
		// compares. An id this cannot resolve under the read's concept pins
		// nothing, and the read keeps the latest-key enumeration.
		id, err := resolveFullId(strings.TrimSpace(value), concept)
		if err != nil {
			return "", false
		}
		if pinned != "" && pinned != id {
			return "", false
		}
		pinned = id
	}
	return pinned, pinned != ""
}
