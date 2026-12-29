package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// relationship_versioned_ids_db_test.go covers executeFilterQuery's collapse
// of versioned rows to latest-per-id, on the read path the RELATIONSHIP
// lookups resolve ids through.
//
// It is the sibling of executeCombinedFilterQuery, and the two are reached
// differently:
//
//   - executeCombinedFilterQuery is the FILTER path -- concept==, payload
//     predicates, paginated concept reads. The keyset cursor lives there.
//   - executeFilterQuery is what the RELATIONSHIP path resolves ids through.
//     fetchNodesByIds / fetchNodesByJSONFieldValues / fetchNodesByNodeFieldValues
//     (executor_mutation.go) each hand it a bounded `id IN (...)` or
//     `<field> IN (...)` lookup on behalf of parentOf / childOf / contains /
//     owns / references / createdBy. No cursor ever reaches it.
//
// Its SQL collapses to latest-per-id before the LIMIT, so the LIMIT bounds
// distinct ids. A LIMIT over RAW rows, collapsed afterwards, would make a
// window whose consecutive rows share an id yield fewer rows than were asked
// for.
//
// A short page is bad; a short ID LOOKUP is worse, because the caller does not
// merely under-report a count. fetchNodesByIds walks the ids it asked for,
// finds the ones the scan never reached absent from the result, and treats
// each as a dangling reference -- "memql reference missing; skipping node", a
// Warn log and a silently smaller graph bundle. The traversal then answers
// "this row has no parent" about a parent that exists.
//
// CLUSTERED SEEDING, and why it matters: every version of an id is written in
// a contiguous createdAt run, so consecutive raw rows share an id. That is the
// shape a repeatedly-updated row actually has. Interleaving instead (id0.v0,
// id1.v0, ... id0.v1) hands consecutive raw rows to DIFFERENT ids, lets a raw
// window collapse to a full result by luck, and hides a short window
// completely.
//
// Postgres-gated: skips when no DB is reachable.

// relParentConcept is the concept the fixture rows are seeded under, and
// relChildConcept the concept whose rows name one of them as their parent.
// Both are the cluster owner's, and every read here is the cluster owner's, so
// a row that does not come back was
// DROPPED by the scan rather than withheld from the actor, which is the only
// reading that makes the assertions below mean what they say.
const (
	relParentConcept = "v1:test:record"
	relChildConcept  = "v1:test:entry"
)

// relVersionsDomain mounts the parent/child pair parentOf walks, for the test
// that walks it. The child declares exactly one parent edge, to the record,
// and follows the record's account.
const relVersionsDomain = "test"

const relVersionsConcepts = `/// A parent row.
@rowAuthz(clusterOwner)
@belongsTo(account)
concept record {
  label      string
  accountId  string
}

/// A child row naming one record as its parent.
@rowAuthz(clusterOwner)
@belongsTo(account, via="recordId")
concept entry {
  recordId   string!
  accountId  string

  @relationship(type="parent", field="recordId", target=record, direction="outgoing")
}
`

// seedRawRow inserts ONE append-only row at a fixed createdAt, bypassing the
// mutation validators. The relationship resolvers read `concept`, `id` and the
// payload field naming the related row, so a minimal payload is enough and a
// validator-shaped one would only obscure the fixture.
func seedRawRow(
	t *testing.T,
	ctx context.Context,
	db *bun.DB,
	conceptName string,
	id string,
	createdAt time.Time,
	owner string,
	payload map[string]any,
) {
	t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	node := &memorynodes.MemoryNode{
		ID:         id,
		Concept:    conceptName,
		CreatedBy:  owner,
		CreatedAt:  createdAt.UTC(),
		Payload:    raw,
		Provenance: json.RawMessage(`{"kind":"direct","name":"relationship-versioned-ids-test"}`),
	}
	_, err = db.NewInsert().Model(node).
		On(`CONFLICT (id, "createdAt") DO NOTHING`).
		Exec(ctx)
	require.NoError(t, err, "seed %s row %s", conceptName, id)
}

// TestRelationshipParentOf_ClusteredVersionsReachesEveryParent pins the
// collapse end to end through Execute.
//
// 10 entry rows, each naming a DISTINCT record as its parent, each record
// carrying 10 clustered versions. `parentOf(...)` must return all 10 parents.
//
// resolveParentOf collects the 10 parent ids and asks fetchNodesByIds for
// them. A scan that took `10 * 2 = 20` RAW rows ordered `createdAt DESC` over
// `id IN (<the 10>)` would get the 20 newest versions, all belonging to the two
// most recently written records, and the other 8 would be logged as missing
// references and dropped.
func TestRelationshipParentOf_ClusteredVersionsReachesEveryParent(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	before := memorynodes.All()
	memqldsl.RegisterTree(relVersionsDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql": {Data: []byte(relVersionsConcepts)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(relVersionsDomain)
		memorynodes.ReplaceAll(before)
	})
	eng, db, _ := readMergeTestEngine(t)
	ctx := clusterOwnerCtx("u-rel-versions-parent")
	sfx := uniqueSuffix("rel-versions-parent")
	owner := "fixture:" + sfx

	const (
		parents  = 10
		versions = 10
	)

	base := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	wantParents := make([]string, 0, parents)
	tick := 0
	for i := 0; i < parents; i++ {
		recordID := fmt.Sprintf("%s:%s-%02d", relParentConcept, sfx, i)
		wantParents = append(wantParents, recordID)
		for v := 0; v < versions; v++ {
			// Clustered: every version of record i occupies a contiguous
			// createdAt run.
			seedRawRow(t, ctx, db, relParentConcept, recordID,
				base.Add(time.Duration(tick)*time.Second), owner,
				map[string]any{"label": fmt.Sprintf("p-%02d-v%d", i, v)})
			tick++
		}
		// One entry row per record, single version, pointing at it.
		seedRawRow(t, ctx, db, relChildConcept,
			fmt.Sprintf("%s:%s-%02d", relChildConcept, sfx, i),
			base.Add(time.Duration(tick)*time.Second), owner,
			map[string]any{"recordId": recordID})
		tick++
	}

	res, err := eng.Execute(ctx, fmt.Sprintf(
		`parentOf(concept==%s&&createdBy==%q)`, relChildConcept, owner))
	require.NoError(t, err)

	require.ElementsMatch(t, wantParents, pageIDs(t, res),
		"parentOf must resolve every parent; a raw-row window of target*2 collapses onto the "+
			"most-recently-written ids and the rest are dropped as dangling references")
}

// TestExecuteFilterQuery_ClusteredVersionsFillsTheTarget pins the seam itself,
// at the exact call shape fetchNodesByIds uses: a nil comparison, an
// `id IN (...)` filter, `target` = the number of ids asked about, no sorter.
//
// It localises a short lookup to executeFilterQuery, so a failure names the
// function instead of sending the next reader through the relationship
// resolvers to find it.
func TestExecuteFilterQuery_ClusteredVersionsFillsTheTarget(t *testing.T) {
	eng, db, _ := sharedReadMergeEngine(t)
	registerProbeConcept(t, relParentConcept, &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner})
	ctx := clusterOwnerCtx("u-rel-versions-seam")
	sfx := uniqueSuffix("rel-versions-seam")
	owner := "kb:" + sfx

	const (
		distinct = 8
		versions = 12
	)

	base := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	ids := make([]string, 0, distinct)
	tick := 0
	for i := 0; i < distinct; i++ {
		id := fmt.Sprintf("%s:%s-%02d", relParentConcept, sfx, i)
		ids = append(ids, id)
		for v := 0; v < versions; v++ {
			seedRawRow(t, ctx, db, relParentConcept, id,
				base.Add(time.Duration(tick)*time.Second), owner,
				map[string]any{"goal": fmt.Sprintf("s-%02d-v%d", i, v)})
			tick++
		}
	}

	filter := compiledExpression{sql: "(id IN (?))", args: []any{bun.In(ids)}}
	nodes, err := eng.executeFilterQuery(ctx, nil, filter, nil, len(ids), nil)
	require.NoError(t, err)

	got := make([]string, 0, len(nodes))
	for _, n := range nodes {
		got = append(got, n.ID)
	}
	require.ElementsMatch(t, ids, got,
		"a lookup of %d ids must return all %d; the raw window collapsed to %d",
		len(ids), len(ids), len(got))
}

// TestExecuteFilterQuery_LatestVersionWinsUnderAsOf guards the two semantics
// the SQL collapse has to preserve.
//
// The row returned for an id must be its LATEST version, and under an asOf
// timestamp the latest version AS OF that instant -- so the collapse has to
// ride INSIDE the asOf predicate, not outside it. Seeded with clustered
// versions so the DISTINCT ON subquery is what is under test, not a
// single-version happy path.
func TestExecuteFilterQuery_LatestVersionWinsUnderAsOf(t *testing.T) {
	eng, db, _ := sharedReadMergeEngine(t)
	registerProbeConcept(t, relParentConcept, &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner})
	ctx := clusterOwnerCtx("u-rel-versions-asof")
	sfx := uniqueSuffix("rel-versions-asof")
	owner := "kb:" + sfx

	const (
		distinct = 4
		versions = 5
	)

	base := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	ids := make([]string, 0, distinct)
	tick := 0
	for i := 0; i < distinct; i++ {
		id := fmt.Sprintf("%s:%s-%02d", relParentConcept, sfx, i)
		ids = append(ids, id)
		for v := 0; v < versions; v++ {
			seedRawRow(t, ctx, db, relParentConcept, id,
				base.Add(time.Duration(tick)*time.Second), owner,
				map[string]any{"goal": fmt.Sprintf("%s-v%d", id, v)})
			tick++
		}
	}

	filter := compiledExpression{sql: "(id IN (?))", args: []any{bun.In(ids)}}

	// No asOf: every id resolves to its final version.
	nodes, err := eng.executeFilterQuery(ctx, nil, filter, nil, len(ids), nil)
	require.NoError(t, err)
	require.Len(t, nodes, distinct)
	for _, n := range nodes {
		var payload map[string]any
		require.NoError(t, json.Unmarshal(n.Payload, &payload))
		require.Equal(t, fmt.Sprintf("%s-v%d", n.ID, versions-1), payload["goal"],
			"without asOf, %s must resolve to its latest version", n.ID)
	}

	// asOf pinned to the instant id 0 wrote its v2: id 0 must read back v2,
	// and the ids seeded after it must not appear at all.
	asOf := base.Add(2 * time.Second)
	nodes, err = eng.executeFilterQuery(ctx, nil, filter, &asOf, len(ids), nil)
	require.NoError(t, err)
	require.Len(t, nodes, 1, "only the id written before the asOf instant exists yet")

	var payload map[string]any
	require.NoError(t, json.Unmarshal(nodes[0].Payload, &payload))
	require.Equal(t, ids[0], nodes[0].ID)
	require.Equal(t, fmt.Sprintf("%s-v2", ids[0]), payload["goal"],
		"under asOf, the collapse must pick the latest version AS OF that instant")
}
