package memql

// account_rows.go -- the one reader that answers "which rows are this
// account's". The move act and every list or count of an account's rows read
// through it.
//
// # The rule
//
// A row is one id with many versions, one physical row per version. It is an
// account's when its NEWEST version names the account in `accountId`, in
// either spelling (bare `acme` or canonical `v1:accounts:account:acme`); an
// absent field and "" are no account. A row whose newest version names none is
// in no account, whatever an older version named, and is counted nowhere.
// Every version of an account's row travels with it, whatever account each
// names. Nothing writes an account-scoped concept to "SecretMemoryNodes"; a
// change that does extends this reader in the same change.
//
// # Deciding it without reading payloads
//
// A version's payload is often a few kilobytes and stored out of line, so
// evaluating payload->>'accountId' on a heap tuple fetches and unpacks the
// whole payload. The decision (accountDecisionSQL) therefore reads narrow
// columns only: per row its newest createdAt and version count from the
// (concept, id, "createdAt" DESC) index, and the newest createdAt among its
// versions that name the account, found through idx_memorynodes_account's own
// condition so the account is matched by the index, not by evaluating the
// expression. The row is the account's when the two are equal. Payloads are
// then read once, and only for the account's rows.
//
// # What each function costs
//
//   - AccountKindRowIDs: the decision for one kind; the account's versions
//     through the account index and its candidate rows' version counts. Holds
//     the kind's ids in memory.
//   - AccountKindVersions: those ids, then every version of them in batches of
//     AccountKindVersionBatch ids; no statement sorts more than a batch. A
//     whole kind's read, on one snapshot.
//   - AccountCensus: the exact count of an account's rows and versions, plus
//     the rows in no account; reads every row of the given kinds through narrow
//     columns. Not for a request.
//   - AccountRowCounts: the census's Rows and Versions from the account's rows
//     only; for requests.
//   - AccountRowHeadByID: the move act's resolution of one canonical/bare id,
//     followed by that stored row's newest version. A validated canonical/bare
//     id needs at most two id probes, then one head; never a walk of the kind.
//   - AccountRowIDs and AccountRowVersions: a page of a list, a probe per row
//     (newestAccountSQL) and an id lookup in every chunk; not for a whole kind.
//   - UnplacedRowIDs: a page of the rows in no account, decided as the census
//     decides it, from narrow columns; reads every named version's id and time
//     past the page's start through the account index.
//
// A compressed chunk has neither the account index nor an id index; every
// statement here decompresses the kind's segment of it.
//
// # Who may call
//
// These functions read rows directly and apply no per-row admission. Every
// caller sits behind a capability, and a read of one account's rows also
// behind that account's word that the caller may handle them in bulk
// (AccountBulkAccess, client_boundary.go), asked before anything is read.
// Those two are the wall, and the second is the primary account's for the rows
// in no account.
// AccountQuerier is the only handle taken, so a read runs on the request pool,
// on a snapshot session, or in a test's transaction alike.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// accountCanonicalPrefix is the account concept's id prefix.
const accountCanonicalPrefix = "v1:accounts:account:"

// AccountCensusLine is one kind's exact count: its rows whose newest version
// names the account and every version of those rows, and the kind's rows whose
// newest version names no account.
type AccountCensusLine struct {
	Concept        string
	Rows, Versions int64
	InNoAccount    int64
}

// AccountKindCount is one kind's rows whose newest version names the account,
// and every version of those rows.
type AccountKindCount struct {
	Concept  string
	Rows     int64
	Versions int64
}

// AccountKinds is the sorted names of the account-scoped concepts; travelOnly
// drops kinds that stay.
func AccountKinds(concepts []*memorynodes.Concept, travelOnly bool) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range concepts {
		if !c.AccountScoped() || (travelOnly && !c.Travels()) || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

// BareAccountID accepts either spelling and refuses an id of another concept.
func BareAccountID(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("accountId is empty")
	}
	if strings.Contains(raw, ":") && !strings.HasPrefix(raw, accountCanonicalPrefix) {
		return "", fmt.Errorf("%q is not an account id", raw)
	}
	bare := BareShortId(strings.TrimPrefix(raw, accountCanonicalPrefix))
	if bare == "" || strings.Contains(bare, ":") {
		return "", fmt.Errorf("%q is not an account id", raw)
	}
	return bare, nil
}

// accountNamedSQL is idx_memorynodes_account's predicate, repeated in every
// statement that reads through the index so the planner can match it.
const accountNamedSQL = `(payload->>'accountId') IS NOT NULL AND (payload->>'accountId') <> ''`

// newestAccountSQL is the account the newest version of the row c.id of
// concept c.concept names: a probe of one row, for a page of a list, never for
// a whole kind.
//
// The id is matched with = ANY and the sort leads with the id, the shape
// versionsOfOneID (executor.go) gives the engine's own newest-version read:
// "createdAt" alone in the ORDER BY of a LIMIT lets TimescaleDB's ordered
// append walk the chunks newest first, costed by the first chunk alone, which
// can read a whole chunk for one id. With the id leading the sort every chunk
// is read through an index the id leads.
const newestAccountSQL = `(SELECT n.payload->>'accountId'
             FROM "MemoryNodes" n WHERE n.concept = c.concept AND n.id = ANY(ARRAY[c.id])
            ORDER BY n.id, n."createdAt" DESC LIMIT 1)`

// accountRowIDsSQL pages one concept's rows of one account. The candidates are
// sorted in a subquery and decided after, so a page decides only as many
// candidates as it needs to fill its limit.
const accountRowIDsSQL = `SELECT c.id FROM (
  SELECT $3::text AS concept, id FROM (
    SELECT DISTINCT id FROM "MemoryNodes"
     WHERE ` + accountNamedSQL + `
       AND (payload->>'accountId') IN ($1, $2) AND concept = $3 AND id > $4
  ) k ORDER BY id
) c
 WHERE ` + newestAccountSQL + ` IN ($1, $2)
 ORDER BY c.id
 LIMIT $5`

// AccountRowIDs is the ids of `concept` whose NEWEST version names `account`,
// ascending, after afterID: the rule, for one page of a list.
//
// It finds candidates through the account index and decides each by a probe of
// its newest version (newestAccountSQL), so a page costs a probe per row it
// decides, and every page re-reads the kind's remaining candidates, because the
// index holds no id. That is fine for a page of a list and wrong for a whole
// kind, which is read with AccountKindVersions.
func AccountRowIDs(ctx context.Context, q AccountQuerier, account, concept, afterID string, limit int) ([]string, error) {
	bare, err := BareAccountID(account)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, fmt.Errorf("account rows: limit %d must be positive", limit)
	}
	return scanIDs(ctx, q, accountRowIDsSQL, bare, accountCanonicalPrefix+bare, concept, afterID, limit)
}

// unplacedRowIDsSQL is a page of the concept's rows in no account, after $2,
// decided from narrow columns with the census's own test (accountCensusSQL's
// "nobody"), never by reading a versioned row's payload:
//
//   - latest: per row past $2, its newest createdAt, from the (concept, id,
//     "createdAt" DESC) index;
//   - anyNamed: per row past $2, the newest createdAt among its versions that
//     name ANY account, through idx_memorynodes_account (the "greater than the
//     empty string" range on its leading column, as in the census), so the
//     account is matched by the index and never evaluated on a heap tuple.
//
// A row is in no account when its newest version is not one that names an
// account.
//
// The cost of a page is about the size of the kind, not of the page: anyNamed
// reads the (id, createdAt) of every version of the kind past $2 that names an
// account, whatever the limit (the account index's entries for the kind, and
// one heap fetch of narrow columns per named version), and that set is sorted
// once to be merged with latest. No payload is fetched. The limit bounds what
// latest walks and what is returned. The statement must run under
// unplacedPlans: left to itself the planner rescans anyNamed for every row
// latest walks.
const unplacedRowIDsSQL = `WITH anyNamed AS MATERIALIZED (
    SELECT id, max("createdAt") AS at FROM "MemoryNodes"
     WHERE ` + accountNamedSQL + ` AND (payload->>'accountId') > '' AND concept = $1 AND id > $2
     GROUP BY id
), latest AS (
    SELECT id, max("createdAt") AS at FROM "MemoryNodes"
     WHERE concept = $1 AND id > $2
     GROUP BY id
)
SELECT l.id FROM latest l
  LEFT JOIN anyNamed a ON a.id = l.id
 WHERE a.at IS DISTINCT FROM l.at
 ORDER BY l.id
 LIMIT $3`

// UnplacedRowIDs is the ids of `concept` whose newest version names no
// account, ascending, after afterID: a page of a list (see unplacedRowIDsSQL
// for its cost); count with AccountCensus's InNoAccount instead.
//
// On a pool it opens a short read-only transaction of its own, so
// withIndexPlans' transaction-local settings hold for its statement (on a pool
// each statement would otherwise be its own transaction, and the settings
// would do nothing). Handed a transaction or a connection, it reads in it.
func UnplacedRowIDs(ctx context.Context, q AccountQuerier, concept, afterID string, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("account rows: limit %d must be positive", limit)
	}
	read := func(q AccountQuerier) ([]string, error) {
		var ids []string
		err := unplacedPlans(ctx, q, func() error {
			var err error
			ids, err = scanIDs(ctx, q, unplacedRowIDsSQL, concept, afterID, limit)
			return err
		})
		return ids, err
	}
	pool, ok := q.(*sql.DB)
	if !ok {
		return read(q)
	}
	tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("account rows: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	ids, err := read(tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("account rows: %w", err)
	}
	return ids, nil
}

func scanIDs(ctx context.Context, q AccountQuerier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("account rows: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("account rows: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("account rows: %w", err)
	}
	return out, nil
}

// versionColumnsSQL is the columns every version read returns, in the order
// scanVersions reads them.
const versionColumnsSQL = `id, "createdAt", "createdBy", concept, type, schema, payload, metadata, provenance`

// accountRowVersionsSQL is every version of the given ids.
const accountRowVersionsSQL = `SELECT ` + versionColumnsSQL + `
  FROM "MemoryNodes" WHERE concept = $1 AND id = ANY($2::text[])
 ORDER BY 1, 2`

// AccountRowVersions calls each for every version of the given ids, ordered by
// id, then createdAt. It is for a handful of ids (a page of a list): every id
// is looked up in every chunk, and a compressed chunk has no id index. A whole
// kind is read with AccountKindVersions. The rows stream from one open
// statement, so each must not issue a statement on q itself; an error from
// each stops the read and is returned as it is.
func AccountRowVersions(ctx context.Context, q AccountQuerier, concept string, ids []string, each func(n memorynodes.MemoryNode) error) error {
	if len(ids) == 0 {
		return nil
	}
	return scanVersions(ctx, q, "account row versions", each, accountRowVersionsSQL, concept, pq.Array(ids))
}

// accountKindBatchSQL is AccountRowVersions' statement bounded by the batch's
// first and last id ($3, $4). Without the bound the planner read each batch by
// scanning the kind's concept index and filtering on the ids, the whole kind
// once per batch (64 s for a 212,500-row kind, measured); with it each batch
// is a range of the (concept, id, "createdAt" DESC) index, and a kind is read
// about once (21 s, nearly all of it the payloads themselves). The bounds are
// the batch's own ends in the order the database returned the ids, so they
// compare in the database's collation.
const accountKindBatchSQL = `SELECT ` + versionColumnsSQL + `
  FROM "MemoryNodes" WHERE concept = $1 AND id >= $3 AND id <= $4 AND id = ANY($2::text[])
 ORDER BY 1, 2`

// AccountKindVersionBatch is how many ids AccountKindVersions reads the
// versions of in one statement. A variable so a test can cross a batch
// boundary with a small fixture. Chosen on a test table: one batch's statement
// sorts only that batch's versions.
var AccountKindVersionBatch = 5000

// AccountKindVersions calls each for every version of every row of `concept`
// whose NEWEST version names `account`, ordered by id then createdAt: a whole
// kind's read.
//
// The rows are AccountKindRowIDs' (decided from narrow columns, the kind's ids
// held in memory); their versions are then read AccountKindVersionBatch ids at
// a time, so payloads are read once and only for the account's rows, and no
// statement sorts more than a batch (see accountKindBatchSQL). Because each
// batch's statement is closed before the next is opened, the read is
// consistent across the id read and the batches only inside one REPEATABLE
// READ transaction: under READ COMMITTED each statement has its own snapshot,
// and a row that gained or lost a version between them would be read that way.
// each must not issue a statement on q itself; an error from each stops the
// read and is returned as it is.
func AccountKindVersions(ctx context.Context, q AccountQuerier, account, concept string, each func(n memorynodes.MemoryNode) error) error {
	ids, err := AccountKindRowIDs(ctx, q, account, concept)
	if err != nil {
		return fmt.Errorf("account kind versions: %w", err)
	}
	batch := AccountKindVersionBatch
	if batch <= 0 {
		batch = 1
	}
	for start := 0; start < len(ids); start += batch {
		end := min(start+batch, len(ids))
		if err := scanVersions(ctx, q, "account kind versions", each, accountKindBatchSQL, concept, pq.Array(ids[start:end]), ids[start], ids[end-1]); err != nil {
			return err
		}
	}
	return nil
}

func scanVersions(ctx context.Context, q AccountQuerier, what string, each func(memorynodes.MemoryNode) error, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer rows.Close()
	for rows.Next() {
		var n memorynodes.MemoryNode
		var schema, payload, metadata, provenance []byte
		if err := rows.Scan(&n.ID, &n.CreatedAt, &n.CreatedBy, &n.Concept, &n.Type, &schema, &payload, &metadata, &provenance); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		n.Schema, n.Payload = json.RawMessage(schema), json.RawMessage(payload)
		n.Metadata, n.Provenance = json.RawMessage(metadata), json.RawMessage(provenance)
		if err := each(n); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// accountCensusSQL counts the decision per kind, plus the rows in no account.
// It is built from the decision's own fragments (accountNamedCTE,
// accountLatestCTE, accountRowIsMineSQL), with latest not restricted to
// candidates, and one more source: anyNamed, each row's newest createdAt among
// its versions that name ANY account, through idx_memorynodes_account. Its
// "greater than the empty string" condition is that index's leading column
// read as a range (every non-empty text is greater than the empty one), so the
// planner reads the account index; without it the planner filtered another
// index's heap tuples on the expression. A row is in no account when that is
// not its newest version.
//
// What a comparison of a whole kind's read with this count proves: that the
// batches read every version of every decided row once and that nothing was
// lost or added. What it does not prove: the decision itself, which the census
// and AccountKindRowIDs share by construction. AccountRowIDs, whose
// newestAccountSQL is built differently, is the independent check of the
// decision.
var accountCensusSQL = `WITH ` + accountNamedCTE + `, anyNamed AS MATERIALIZED (
    SELECT concept, id, max("createdAt") AS at FROM "MemoryNodes"
     WHERE ` + accountNamedSQL + ` AND (payload->>'accountId') > '' AND concept = ANY($3::text[])
     GROUP BY concept, id
), ` + accountLatestCTE(false) + `
SELECT concept,
       count(*) FILTER (WHERE mine),
       COALESCE(sum(versions) FILTER (WHERE mine), 0)::bigint,
       count(*) FILTER (WHERE nobody)
  FROM (
    SELECT l.concept, ` + accountRowVersionCountSQL + ` AS versions,
           ` + accountRowIsMineSQL + ` AS mine,
           a.at IS DISTINCT FROM l.at AS nobody
      ` + accountRowJoinsSQL + `
      LEFT JOIN anyNamed a ON a.concept = l.concept AND a.id = l.id
  ) x
 GROUP BY concept`

// AccountCensus is the exact count of the account's rows, per kind: Rows and
// Versions by the rule, and InNoAccount, the kind's rows whose newest version
// names no account. Sorted by concept. A kind with neither rows of the account
// nor rows in no account has no line.
//
// It reads every row of the given kinds through narrow columns (no payload of
// a versioned row), the cold compressed tail decompressed, and is for a
// snapshot read, not for a request: a request counts with AccountRowCounts,
// which reads the account's rows only.
func AccountCensus(ctx context.Context, q AccountQuerier, account string, concepts []string) ([]AccountCensusLine, error) {
	bare, err := BareAccountID(account)
	if err != nil {
		return nil, err
	}
	out := []AccountCensusLine{}
	if len(concepts) == 0 {
		return out, nil
	}
	err = withIndexPlans(ctx, q, func() error {
		rows, err := q.QueryContext(ctx, accountCensusSQL, bare, accountCanonicalPrefix+bare, pq.Array(concepts))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l AccountCensusLine
			if err := rows.Scan(&l.Concept, &l.Rows, &l.Versions, &l.InNoAccount); err != nil {
				return err
			}
			if l.Rows > 0 || l.InNoAccount > 0 {
				out = append(out, l)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("account census: %w", err)
	}
	// Sorted here, byte-wise, rather than by the database's collation.
	sort.Slice(out, func(a, b int) bool { return out[a].Concept < out[b].Concept })
	return out, nil
}

// AccountRowCounts is, per kind, the rows whose newest version names the
// account and every version of them: the census's Rows and Versions, without
// its rows in no account, read from the account's rows only (accountDecisionSQL)
// so a request can afford it. Sorted by concept; a kind with no rows has no
// line.
func AccountRowCounts(ctx context.Context, q AccountQuerier, account string, concepts []string) ([]AccountKindCount, error) {
	bare, err := BareAccountID(account)
	if err != nil {
		return nil, err
	}
	out := []AccountKindCount{}
	if len(concepts) == 0 {
		return out, nil
	}
	err = withIndexPlans(ctx, q, func() error {
		few, err := accountDecisionShape(ctx, q, bare, concepts)
		if err != nil {
			return err
		}
		query := accountRowCountsManySQL
		if few {
			query = accountRowCountsFewSQL
		}
		rows, err := q.QueryContext(ctx, query, bare, accountCanonicalPrefix+bare, pq.Array(concepts))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c AccountKindCount
			if err := rows.Scan(&c.Concept, &c.Rows, &c.Versions); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("account row counts: %w", err)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Concept < out[b].Concept })
	return out, nil
}

// accountDecisionSQL is the rule decided from narrow columns, for the kinds in
// $3 and the account spelled $1 (bare) or $2 (canonical): one row per row of
// those kinds whose newest version names the account, with every version of
// it counted. No payload of a versioned row is read:
//
//   - named: per row, the newest createdAt among its versions that name the
//     account, read through idx_memorynodes_account's own condition (its
//     predicate repeated), so the account is matched by the index and the
//     expression is never evaluated on a heap tuple; only id and createdAt
//     come from the heap.
//   - latest: per row, its newest createdAt and version count, from the
//     (concept, id, "createdAt" DESC) index.
//
// A row is the account's when its newest version is one of those that name the
// account: named.at = latest.at.
//
// It comes in two shapes, because no one plan serves a small account and a big
// one. FEW restricts latest to the account's candidate rows, which the planner
// answers with a probe of the id index per candidate per chunk: a few
// milliseconds for a small account, 40 s for one holding 85% of a test table of
// 2 million versions. MANY reads latest for the whole kind in one pass of the
// index and joins: the right plan for a large account and wasteful for a small
// one. accountDecisionShape chooses with a bounded count of the account's
// index entries; the planner's own estimate of the account's share was
// measured off by a factor of thirty, so it is not trusted to choose.
func accountDecisionSQL(few bool) string {
	return `WITH ` + accountNamedCTE + `, ` + accountLatestCTE(few) + `
SELECT l.concept, l.id, ` + accountRowVersionCountSQL + ` AS versions
  ` + accountRowJoinsSQL + `
 WHERE ` + accountRowIsMineSQL
}

// accountNamedCTE is, per row of the kinds $3, the newest createdAt among its
// versions that name the account ($1 bare, $2 canonical), read through
// idx_memorynodes_account's own condition with its predicate repeated: the
// account is matched by the index and the expression is never evaluated on a
// heap tuple. Only id and createdAt come from the heap.
const accountNamedCTE = `named AS MATERIALIZED (
    SELECT concept, id, max("createdAt") AS at FROM "MemoryNodes"
     WHERE ` + accountNamedSQL + ` AND (payload->>'accountId') IN ($1, $2) AND concept = ANY($3::text[])
     GROUP BY concept, id
)`

// accountLatestCTE is, per row, its newest createdAt and its count of
// versioned rows, from the (concept, id, "createdAt" DESC) index. few
// restricts it to the account's candidate rows (see accountDecisionSQL).
func accountLatestCTE(few bool) string {
	restrict := ""
	if few {
		restrict = `
       AND (concept, id) IN (SELECT concept, id FROM named)`
	}
	return `latest AS (
    SELECT concept, id, max("createdAt") AS at, count(*) AS versions FROM "MemoryNodes"
     WHERE concept = ANY($3::text[])` + restrict + `
     GROUP BY concept, id
)`
}

// accountRowJoinsSQL joins each row of latest to its named row.
const accountRowJoinsSQL = `FROM latest l
  LEFT JOIN named n ON n.concept = l.concept AND n.id = l.id`

// accountRowIsMineSQL is the rule over that join: the row is the account's when
// its newest version is one that names the account.
const accountRowIsMineSQL = `n.at IS NOT DISTINCT FROM l.at`

// accountRowVersionCountSQL is a row's versions.
const accountRowVersionCountSQL = `l.versions`

// accountDecisionFewLimit is the count of the account's versions in the
// given kinds at and above which the MANY shape is read. Measured with
// payloads of a few kilobytes and 26 chunks, a candidate cost about 0.7 ms
// in the FEW shape (a probe of each chunk) and the MANY shape about one second
// for a kind of 250,000 rows, so they cross near 1,500 candidates, about 3,000
// versions; the limit stays below that, and the count stops at it. A variable
// so a test can send every account down either shape and require one answer.
var accountDecisionFewLimit = 2000

// accountDecisionProbeSQL counts the account's versions in the kinds, up to
// $4, through the account index's condition.
const accountDecisionProbeSQL = `SELECT count(*) FROM (
    SELECT 1 FROM "MemoryNodes"
     WHERE ` + accountNamedSQL + ` AND (payload->>'accountId') IN ($1, $2) AND concept = ANY($3::text[])
     LIMIT $4) k`

// accountDecisionShape is true when the account has few enough versions in the
// kinds for the FEW shape.
func accountDecisionShape(ctx context.Context, q AccountQuerier, bare string, kinds []string) (bool, error) {
	rows, err := q.QueryContext(ctx, accountDecisionProbeSQL, bare, accountCanonicalPrefix+bare, pq.Array(kinds), accountDecisionFewLimit)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var n int
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return false, err
		}
	}
	return n < accountDecisionFewLimit, rows.Err()
}

var (
	accountKindRowIDsFewSQL  = `SELECT d.id FROM (` + accountDecisionSQL(true) + `) d ORDER BY d.id`
	accountKindRowIDsManySQL = `SELECT d.id FROM (` + accountDecisionSQL(false) + `) d ORDER BY d.id`
	accountRowCountsFewSQL   = `SELECT d.concept, count(*), sum(d.versions)::bigint FROM (` + accountDecisionSQL(true) + `) d GROUP BY d.concept`
	accountRowCountsManySQL  = `SELECT d.concept, count(*), sum(d.versions)::bigint FROM (` + accountDecisionSQL(false) + `) d GROUP BY d.concept`
)

// unplacedPlans runs read under the settings the rows-in-no-account statement
// needs: withIndexPlans', and nested loops turned off. Under its LIMIT the
// planner joins the rows it walks to the materialized set of rows naming an
// account with a nested loop, expecting to stop early, and rescans the set for
// every row it walks: the product of the two, which on a kind of 300,000 rows
// did not finish in minutes. With nested loops off the set is sorted or hashed
// once and merged (0.65 s a page on the same kind). Transaction-local, as
// withIndexPlans' settings are, and put back afterwards.
func unplacedPlans(ctx context.Context, q AccountQuerier, read func() error) error {
	return withIndexPlans(ctx, q, func() error {
		var loops, ignore string
		if err := queryOne(ctx, q, `SELECT current_setting('enable_nestloop')`, nil, &loops); err != nil {
			return err
		}
		if err := queryOne(ctx, q, `SELECT set_config('enable_nestloop', 'off', true)`, nil, &ignore); err != nil {
			return err
		}
		readErr := read()
		if err := queryOne(ctx, q, `SELECT set_config('enable_nestloop', $1, true)`, []any{loops}, &ignore); err != nil && readErr == nil {
			readErr = err
		}
		return readErr
	})
}

// withIndexPlans runs read with sequential and bitmap scans turned off for its
// statements, then puts both settings back. A sequential scan of a kind that
// matches the account's versions by evaluating payload->>'accountId' unpacks
// every payload it passes; a bitmap scan rechecks the expression on a lossy
// page. The planner prefers both for an account that holds most of a kind,
// because it does not price the unpacking. The settings are transaction-local
// (set_config(..., true)): inside a transaction, which is how the whole-kind
// reads and the counts run, they hold for read's statements alone. On a pool
// or a connection outside a transaction each statement is its own transaction
// and the settings do nothing, and the statements run as the planner chooses.
func withIndexPlans(ctx context.Context, q AccountQuerier, read func() error) error {
	var seq, bitmap string
	if err := queryOne(ctx, q, `SELECT current_setting('enable_seqscan'), current_setting('enable_bitmapscan')`, nil, &seq, &bitmap); err != nil {
		return err
	}
	var ignore1, ignore2 string
	if err := queryOne(ctx, q, `SELECT set_config('enable_seqscan', 'off', true), set_config('enable_bitmapscan', 'off', true)`, nil, &ignore1, &ignore2); err != nil {
		return err
	}
	readErr := read()
	if err := queryOne(ctx, q, `SELECT set_config('enable_seqscan', $1, true), set_config('enable_bitmapscan', $2, true)`, []any{seq, bitmap}, &ignore1, &ignore2); err != nil && readErr == nil {
		readErr = err
	}
	return readErr
}

// queryOne scans the one row a statement answers into dest.
func queryOne(ctx context.Context, q AccountQuerier, query string, args []any, dest ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return errors.New("account rows: no row")
	}
	if err := rows.Scan(dest...); err != nil {
		return err
	}
	return rows.Err()
}

// AccountKindRowIDs is the ids of every row of `concept` whose newest version
// names `account`, ascending in the database's order. Exact, decided from
// narrow columns (accountDecisionSQL), and the whole kind's ids are held in
// memory: AccountKindVersions reads a kind's ids with it and then its versions
// in batches.
func AccountKindRowIDs(ctx context.Context, q AccountQuerier, account, concept string) ([]string, error) {
	bare, err := BareAccountID(account)
	if err != nil {
		return nil, err
	}
	kinds := []string{concept}
	var ids []string
	err = withIndexPlans(ctx, q, func() error {
		few, err := accountDecisionShape(ctx, q, bare, kinds)
		if err != nil {
			return err
		}
		query := accountKindRowIDsManySQL
		if few {
			query = accountKindRowIDsFewSQL
		}
		ids, err = scanIDs(ctx, q, query, bare, accountCanonicalPrefix+bare, pq.Array(kinds))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("account kind row ids: %w", err)
	}
	return ids, nil
}

// accountRowHeadsLimit is the most ids AccountRowHeads takes: a page of a list.
const accountRowHeadsLimit = 500

// accountRowHeadsSQL is, per id of $2, its newest version and its oldest
// createdAt. The span (oldest and newest createdAt) comes from narrow columns
// grouped by id, the id matched with = ANY, so no older version's payload is
// read and no LIMIT over "createdAt" invites an ordered walk of the chunks
// (versionsOfOneID in executor.go says why). The newest version is then read
// by its key, with the ids matched again by = ANY: the planner misjudged the
// span's size and, joining on the key alone, hashed the whole kind (4 s and
// 2 GB of temporary files for 50 ids, measured).
const accountRowHeadsSQL = `WITH span AS MATERIALIZED (
    SELECT id, min("createdAt") AS first, max("createdAt") AS last FROM "MemoryNodes"
     WHERE concept = $1 AND id = ANY($2::text[])
     GROUP BY id
)
SELECT n.id, n."createdAt", n."createdBy", n.concept, n.type, n.schema, n.payload, n.metadata, n.provenance, s.first
  FROM span s
  JOIN "MemoryNodes" n ON n.concept = $1 AND n.id = ANY($2::text[]) AND n.id = s.id AND n."createdAt" = s.last
 ORDER BY 1`

// AccountRowHeads calls each once per id of `concept` that exists, in the
// ids' database order, with the row's newest version and its oldest
// createdAt. It is for a page of a list and refuses more than 500 ids; it reads
// one payload per row (the newest), never the older versions'.
func AccountRowHeads(ctx context.Context, q AccountQuerier, concept string, ids []string, each func(newest memorynodes.MemoryNode, firstCreatedAt time.Time) error) error {
	if len(ids) > accountRowHeadsLimit {
		return fmt.Errorf("account row heads: %d ids is more than a page (%d)", len(ids), accountRowHeadsLimit)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.QueryContext(ctx, accountRowHeadsSQL, concept, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("account row heads: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var n memorynodes.MemoryNode
		var first time.Time
		var schema, payload, metadata, provenance []byte
		if err := rows.Scan(&n.ID, &n.CreatedAt, &n.CreatedBy, &n.Concept, &n.Type, &schema, &payload, &metadata, &provenance, &first); err != nil {
			return fmt.Errorf("account row heads: %w", err)
		}
		n.Schema, n.Payload = json.RawMessage(schema), json.RawMessage(payload)
		n.Metadata, n.Provenance = json.RawMessage(metadata), json.RawMessage(provenance)
		if err := each(n, first); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("account row heads: %w", err)
	}
	return nil
}

// AccountRowHeadByID resolves one row exactly as MoveAccountRows does, then
// reads that stored row's newest version. The caller must check the head's
// account before returning any of it. This is a bounded operator read, not a
// general row-query surface: the caller keeps the account kind and capability
// gates of AccountRowHeads.
func AccountRowHeadByID(ctx context.Context, q AccountQuerier, concept, id string, each func(newest memorynodes.MemoryNode, firstCreatedAt time.Time) error) error {
	row, found, err := newestRowOf(ctx, q, concept, id)
	if err != nil || !found {
		return err
	}
	return AccountRowHeads(ctx, q, concept, []string{row.ID}, each)
}
