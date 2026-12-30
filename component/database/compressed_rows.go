package database

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// compressed_rows.go -- changing rows that are compressed (memory_nodes_compression.go).
//
// A statement that updates or deletes a row in a compressed chunk first unpacks it, and with it
// every batch of its kind that the statement's own conditions do not rule out. Two conditions
// rule batches out: the kind, and a range of "createdAt" written into the statement. A list of
// ids or of times rules none out, and neither does a time that comes from a join.
//
// TimescaleDB stops a transaction that unpacks more than 100,000 versions. That guards what an
// instance is asked for, so it holds everywhere but in the few transactions that are meant to
// change old rows, which lift it for themselves alone (LiftUnpackingLimit). Those that change
// many rows name the time that each statement is for (PortionsByAge). What is unpacked stays so
// until the compression policy runs again, twelve hours later at most.

// memoryNodesYoungFor is less than the age at which a row can be compressed
// (memoryNodesCompressAfter), so rows younger than this need no portions.
const memoryNodesYoungFor = 80 * 24 * time.Hour

const liftUnpackingLimit = `SET LOCAL ` + migrationDecompressionCapParam + ` = 0`

// LiftUnpackingLimit lets one transaction change compressed rows however many have to be
// unpacked for it. It ends with the transaction. The cost is time and disk.
func LiftUnpackingLimit(ctx context.Context, tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}) error {
	if _, err := tx.ExecContext(ctx, liftUnpackingLimit); err != nil {
		return fmt.Errorf("lifting the limit on unpacked rows: %w", err)
	}
	return nil
}

// ChangeOldRows runs one statement over rows of any age, in a transaction of its own without the
// limit, and answers how many it changed. It is for kinds that never have many rows: the
// statement unpacks all the old ones of its kind.
func ChangeOldRows(ctx context.Context, db *sql.DB, statement string, args ...any) (changed int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := LiftUnpackingLimit(ctx, tx); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return 0, err
	}
	if changed, err = result.RowsAffected(); err != nil {
		return 0, err
	}
	return changed, tx.Commit()
}

// AgePortion is rows of one stretch of time, and the first and last time among them.
type AgePortion[T any] struct {
	From, To time.Time
	Rows     []T
}

// PortionsByAge splits rows by the time of each, oldest first: one portion for each day of those
// that may be compressed, and one for all that are younger.
func PortionsByAge[T any](rows []T, at func(T) time.Time) []AgePortion[T] {
	sorted := slices.Clone(rows)
	slices.SortStableFunc(sorted, func(a, b T) int { return at(a).Compare(at(b)) })
	young := time.Now().Add(-memoryNodesYoungFor)
	var out []AgePortion[T]
	last := ""
	for _, row := range sorted {
		when, day := at(row).UTC(), "young"
		if when.Before(young) {
			day = when.Format(time.DateOnly)
		}
		if day != last {
			out, last = append(out, AgePortion[T]{From: when}), day
		}
		portion := &out[len(out)-1]
		portion.To, portion.Rows = when, append(portion.Rows, row)
	}
	return out
}

// MemoryNodesChunk is one chunk of the table: rows from From on, and before To.
type MemoryNodesChunk struct {
	From, To   time.Time
	Compressed bool
}

// MemoryNodesChunks is the chunks of "MemoryNodes", oldest first. Where the table has none it is
// one, which holds everything.
func MemoryNodesChunks(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}) ([]MemoryNodesChunk, error) {
	whole := []MemoryNodesChunk{{From: time.Unix(0, 0).UTC(), To: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}}
	var timescale bool
	if err := q.QueryRowContext(ctx, `SELECT to_regclass('timescaledb_information.chunks') IS NOT NULL`).Scan(&timescale); err != nil || !timescale {
		return whole, err
	}
	rows, err := q.QueryContext(ctx, `
		SELECT h.range_start, h.range_end, h.is_compressed
		  FROM timescaledb_information.chunks AS h
		  JOIN pg_class AS c ON c.oid = to_regclass('"MemoryNodes"')
		  JOIN pg_namespace AS n ON n.oid = c.relnamespace
		 WHERE h.hypertable_schema = n.nspname AND h.hypertable_name = c.relname
		 ORDER BY h.range_start`)
	if err != nil {
		return nil, fmt.Errorf("reading the chunks of the table: %w", err)
	}
	defer rows.Close()
	var out []MemoryNodesChunk
	for rows.Next() {
		var one MemoryNodesChunk
		if err := rows.Scan(&one.From, &one.To, &one.Compressed); err != nil {
			return nil, err
		}
		out = append(out, one)
	}
	if len(out) == 0 {
		out = whole
	}
	return out, rows.Err()
}
