package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// The rule for rows with no account, read by every path a read takes: the
// bound read, the raw read of a whole kind and the row gate, the SQL half and
// the row half, the cache, a page, a one-row read and an expansion. The kinds
// are the catalog kinds and the rule's test domain (mountUnplacedKinds),
// mounted before the engines boot.

// binAt plants one bin owned by owner whose only version was written at `at`.
// account "" records none; extra is merged last, so a test can state an empty,
// null or blank account.
func binAt(t *testing.T, e *MemQLEngine, id, owner, account string, at time.Time, extra map[string]any) {
	t.Helper()
	payload := map[string]any{"name": id}
	for key, value := range extra {
		payload[key] = value
	}
	seedRowAt(t, e, catalogBin, id, "ownerUserId", userRef(owner), account, at, payload)
}

// searchPage is one page of the builtin conceptRowsSearch, the generic browse
// of a kind's rows: a BOUND read of any kind (a request-local query with a
// declared binding, so the plan carries the tier and the rule's node), newest
// first, ten rows a page, under the caller's ordinary row authorization. The
// bin read of the rule's test domain (ownBins) pins the owner to the caller, so
// this is the bound read of somebody else's bin that the cluster-owner arm
// answers whole.
func searchPage(t *testing.T, e *MemQLEngine, ctx context.Context, concept, needle, cursor string) ([]string, string) {
	t.Helper()
	call := fmt.Sprintf(`builtin conceptRowsSearch(conceptId: %s, search: %s`, langparser.QuoteString(concept), langparser.QuoteString(needle))
	if cursor != "" {
		call += ", cursor: " + langparser.QuoteString(cursor)
	}
	res, err := e.Execute(ctx, call+")")
	require.NoError(t, err, "%s", call)
	rows := MaterializeRows(res)
	require.Len(t, rows, 1, "the search answers one page")
	page := rows[0]
	if payload, ok := page["payload"].(map[string]any); ok {
		page = payload
	}
	ids := []string{}
	list, _ := page["rows"].([]any)
	for _, item := range list {
		row, _ := item.(map[string]any)
		if id, _ := row["id"].(string); id != "" {
			ids = append(ids, BareShortId(id))
		}
	}
	next, _ := page["nextCursor"].(string)
	return ids, next
}

// searchFinds reports whether the first page of a search for needle holds id.
func searchFinds(t *testing.T, e *MemQLEngine, ctx context.Context, concept, needle, id string) bool {
	t.Helper()
	ids, _ := searchPage(t, e, ctx, concept, needle, "")
	for _, found := range ids {
		if found == id {
			return true
		}
	}
	return false
}

// readsByEveryPath is what each of the three reads of a row answers the caller:
// the bound search, the raw read of the whole kind and the row gate over the
// row as stored.
type readsByEveryPath struct{ bound, raw, gate bool }

func readEveryWay(t *testing.T, e *MemQLEngine, ctx func() context.Context, concept, needle, id string) readsByEveryPath {
	t.Helper()
	return readsByEveryPath{
		bound: searchFinds(t, e, ctx(), concept, needle, id),
		raw:   rootsVisibleTo(t, e, ctx(), rawRead(concept))[id],
		gate:  gateAdmitsStored(t, e, ctx(), concept, id),
	}
}

var (
	readByAll  = readsByEveryPath{true, true, true}
	readByNone = readsByEveryPath{false, false, false}
	member     = func(t *testing.T, e *MemQLEngine) func() context.Context {
		return session(t, e, "member", clientOwnerRole)
	}
	stranger = func(t *testing.T, e *MemQLEngine) func() context.Context {
		return session(t, e, "stranger", clientOwnerRole)
	}
	primaryOwner = func(t *testing.T, e *MemQLEngine) func() context.Context {
		return session(t, e, "primary-owner", auth.RoleOwner)
	}
	ownerTwo = func(t *testing.T, e *MemQLEngine) func() context.Context {
		return session(t, e, "own2", auth.RoleOwner)
	}
	developer = func(t *testing.T, e *MemQLEngine) func() context.Context {
		return session(t, e, "dev", auth.RoleDeveloper)
	}
)

// session is a fresh own-session request of user on e each time it is called.
func session(t *testing.T, e *MemQLEngine, user string, role auth.Role) func() context.Context {
	return func() context.Context { return ownSession(t, e, user, role) }
}

// theCluster is the cluster acting for itself, in the two forms the tests use:
// the fixtures' seeder and a named system actor.
func theCluster() map[string]func() context.Context {
	return map[string]func() context.Context{
		"the seeder":       groupSeedCtx,
		"the system actor": func() context.Context { return auth.ContextWithSystemActor(context.Background(), "unplaced-reads") },
	}
}

// unplacedRowAdmits asks the rule's row half alone about one row as stored, on
// a request of its own. For a reader whose tier would refuse the row whatever
// the rule says (a borrow carries no cluster-owner role), this is the rule's
// answer.
func unplacedRowAdmits(t *testing.T, e *MemQLEngine, ctx context.Context, concept, id string) bool {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), concept, id)
	require.NoError(t, err)
	require.True(t, found, "%s %s was not stored", concept, id)
	return unplacedRowAllowed(contextWithAccountScopeMemo(ctx, e), row)
}

// unplacedRowsSelectedBySQL compiles the caller's rule for concept the way a
// read does and returns the bare ids, among stored, the compiled filter
// selects. The rule must compile: a page cut after the scan comes back short.
func unplacedRowsSelectedBySQL(t *testing.T, e *MemQLEngine, ctx context.Context, concept string, stored []string) map[string]bool {
	t.Helper()
	filter, ok := e.tryCompileCombinedFilter(ctx, e.scopedUnplacedPredicate(ctx, concept), concept)
	require.True(t, ok, "the rule for %s must compile to one SQL filter", concept)
	ids := make([]string, 0, len(stored))
	for _, id := range stored {
		ids = append(ids, concept+":"+id)
	}
	var rows []memorynodes.MemoryNode
	q := e.database().NewSelect().Model(&rows).Where("concept = ?", concept).Where("id IN (?)", bun.In(ids))
	if filter.sql != "" {
		q = q.Where(filter.sql, filter.args...)
	}
	require.NoError(t, q.Scan(ctx))
	out := map[string]bool{}
	for _, row := range rows {
		out[BareShortId(row.ID)] = true
	}
	return out
}

// unplacedRowsAdmittedByTheGate is the bare ids, among stored, the rule's row
// half admits over each row as stored.
func unplacedRowsAdmittedByTheGate(t *testing.T, e *MemQLEngine, ctx context.Context, concept string, stored []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, id := range stored {
		row, found, err := authorityRow(context.Background(), e.database(), concept, id)
		require.NoError(t, err)
		require.True(t, found, "%s %s was not stored", concept, id)
		if unplacedRowAllowed(ctx, row) {
			out[id] = true
		}
	}
	return out
}

func mergeExtra(first, second map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range second {
		out[key] = value
	}
	for key, value := range first {
		out[key] = value
	}
	return out
}

// binScans is how many statements a read on ctx issues that scan the bin
// kind: none when the result cache answers it.
func binScans(t *testing.T, e *MemQLEngine, ctx context.Context, call string) (map[string]bool, int) {
	t.Helper()
	logStatements(e.database())
	log := &statementLog{}
	res, err := e.Execute(context.WithValue(ctx, statementLogKey{}, log), call)
	require.NoError(t, err, "%s", call)
	out := map[string]bool{}
	for _, id := range res.Bundle.GetRootIds() {
		out[BareShortId(id)] = true
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	scans := 0
	for _, statement := range log.statements {
		if strings.Contains(statement, "'"+catalogBin+"'") {
			scans++
		}
	}
	return out, scans
}

// judgeKinds writes a finished pass of each kind at an hour ago, which e then
// reads. It returns the pass's verified time.
func judgeKinds(t *testing.T, e *MemQLEngine, kinds ...string) time.Time {
	t.Helper()
	vt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	for _, kind := range kinds {
		seedVerifiedThrough(t, e, kind, vt)
	}
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	return vt
}

// applyNoRule takes back every finished pass e has read, as in a cluster whose
// job has finished none, and has e read the state again: e then applies the
// rule to no kind, which is what a control compares a read with.
func applyNoRule(t *testing.T, e *MemQLEngine) {
	t.Helper()
	if state := e.unplacedRows.Load(); state != nil {
		for kind := range state.verifiedThrough {
			seedVerifiedThrough(t, e, kind, time.Time{})
		}
	}
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	require.Empty(t, e.unplacedRows.Load().verifiedThrough, "fixture: a kind is still in force")
}

// leftoverCast is boundaryCast on engines booted after the rule's test domain
// is mounted, with a finished pass of the bin, sheet and attachment kinds. It
// returns the pass's time.
func leftoverCast(t *testing.T) (*MemQLEngine, time.Time) {
	t.Helper()
	mountUnplacedKinds(t)
	e := boundaryCast(t)
	return e, judgeKinds(t, e, catalogBin, catalogSheet, catalogAttachment)
}

// TestALeftoverRowIsReadOnlyByItsOwnerThePrimaryOwnerAndTheCluster: a row of a
// ruled kind that the job has judged and left with no account is read by the
// person it names as its owner, the primary owner and the cluster acting for
// itself, and by nobody else, however their tier would admit them.
func TestALeftoverRowIsReadOnlyByItsOwnerThePrimaryOwnerAndTheCluster(t *testing.T) {
	e, vt := leftoverCast(t)
	binAt(t, e, "bin-leftover", "member", "", vt.Add(-time.Hour), map[string]any{"name": "Leftover"})
	// The control beside it: the same kind, owner and account, written after
	// the job's last look. Whatever refuses the leftover below and admits
	// this is the rule, not the reader's tier.
	binAt(t, e, "bin-fresh", "member", "", vt.Add(time.Minute), map[string]any{"name": "Leftover too"})

	// Its owner, through the read pinned to the owner and the gate, in their
	// own session and in work borrowed in their name.
	require.True(t, rootsVisibleTo(t, e, member(t, e)(), `query ownBins()`)["bin-leftover"], "the owner lists their own leftover")
	require.True(t, gateAdmitsStored(t, e, member(t, e)(), catalogBin, "bin-leftover"), "the gate admits the owner")
	require.True(t, unplacedRowAdmits(t, e, auth.ContextWithUserActor(context.Background(), "member"), catalogBin, "bin-leftover"),
		"work borrowed in the owner's name is the owner's")

	// The primary owner, by every read, and work borrowed in their name.
	require.Equal(t, readByAll, readEveryWay(t, e, primaryOwner(t, e), catalogBin, "Leftover", "bin-leftover"), "the primary owner")
	require.True(t, unplacedRowAdmits(t, e, auth.ContextWithUserActor(context.Background(), "primary-owner"), catalogBin, "bin-leftover"),
		"work borrowed in the primary owner's name is theirs")

	// The cluster acting for itself.
	for name, ctx := range theCluster() {
		require.True(t, rootsVisibleTo(t, e, ctx(), rawRead(catalogBin))["bin-leftover"], "%s reads the leftover", name)
		require.True(t, gateAdmitsStored(t, e, ctx(), catalogBin, "bin-leftover"), "the gate admits %s", name)
	}

	// Everybody else. own2 holds the owner role, so the cluster-owner arm
	// admits them to every bin: the refusal is the rule's, as the fresh
	// control shows. A developer is refused a bin by its tier as well; the
	// undeclared kind below is where a developer's refusal is the rule's
	// alone (TestAnUndeclaredKindsLeftoverIsThePrimaryOwnersOnly).
	require.Equal(t, readByNone, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Leftover", "bin-leftover"), "own2 reads the leftover")
	require.Equal(t, readByAll, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Leftover", "bin-fresh"), "control: own2 reads the fresh bin")
	require.False(t, unplacedRowAdmits(t, e, auth.ContextWithUserActor(context.Background(), "own2"), catalogBin, "bin-leftover"),
		"work borrowed in another person's name is that person's, and the rule binds them")
	require.Equal(t, readByNone, readEveryWay(t, e, developer(t, e), catalogBin, "Leftover", "bin-leftover"), "a developer reads the leftover")

	// AdmitSourceRow, the gate integrations ask of rows they read directly
	// (and a top-level builtin's rows, through the same wrapper).
	row, found, err := authorityRow(context.Background(), e.database(), catalogBin, "bin-leftover")
	require.NoError(t, err)
	require.True(t, found)
	source := func(ctx context.Context) bool {
		return AdmitSourceRow(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), row)
	}
	require.True(t, source(member(t, e)()), "AdmitSourceRow admits the owner")
	require.True(t, source(primaryOwner(t, e)()), "AdmitSourceRow admits the primary owner")
	require.False(t, source(ownerTwo(t, e)()), "AdmitSourceRow refuses own2 the leftover")
}

// TestARowTheJobHasNotJudgedReadsAsWithNoRule is the other half: a row with no
// account written after the job's last look may still be assigned (the
// cluster's own write, a parent with no account yet), and reads as it does
// with no rule until the job's next pass judges it. So does a row its writer
// stamped a moment before the pass began and committed after the pass read
// past it: the job reads such a row again on its next pass
// (assignmentLateCommitSlack), so it has not been judged yet either.
func TestARowTheJobHasNotJudgedReadsAsWithNoRule(t *testing.T) {
	e, vt := leftoverCast(t)
	binAt(t, e, "bin-fresh", "member", "", vt.Add(time.Minute), map[string]any{"name": "Fresh"})
	binAt(t, e, "bin-late", "member", "", vt.Add(-assignmentLateCommitSlack/2), map[string]any{"name": "Fresh too"})
	binAt(t, e, "bin-judged", "member", "", vt.Add(-2*assignmentLateCommitSlack), map[string]any{"name": "Fresh not"})

	require.Equal(t, readByAll, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Fresh", "bin-fresh"), "a row written after the job's last look")
	require.Equal(t, readByAll, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Fresh", "bin-late"),
		"a row stamped within the slack the job reads again on its next pass")
	require.Equal(t, readByNone, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Fresh", "bin-judged"),
		"control: a row stamped before that slack is judged")
}

// TestTheRuleWaitsForTheKindsFirstPass: the rule follows the one-way state that
// exists. A kind the job has not finished a pass of reads every row as with no
// rule.
func TestTheRuleWaitsForTheKindsFirstPass(t *testing.T) {
	e, vt := leftoverCast(t)
	old := vt.Add(-time.Hour)
	seedRowAt(t, e, catalogItem, "item-old", "ownerUserId", userRef("member"), "", old, map[string]any{"title": "Old item", "status": "open"})
	require.True(t, unplacedRuleConcept(catalogItem), "precondition: the item kind is one the rule covers")

	// No progress row for items.
	require.True(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), rawRead(catalogItem))["item-old"], "a kind with no finished pass reads as with no rule")
	require.True(t, gateAdmitsStored(t, e, ownerTwo(t, e)(), catalogItem, "item-old"))
	// A first pass begun and not finished (verified_through NULL).
	seedVerifiedThrough(t, e, catalogItem, time.Time{})
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	require.True(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), rawRead(catalogItem))["item-old"], "a pass that has not finished judges nothing")
	// Finished: the same row is now a leftover.
	seedVerifiedThrough(t, e, catalogItem, vt)
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	require.False(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), rawRead(catalogItem))["item-old"], "control: once the pass finishes the row is cut")
}

// TestRowsWithAnAccountAreUntouched: the rule decides only rows that record no
// account. A row the job assigned, in either spelling of the account, is left
// to every other rule.
func TestRowsWithAnAccountAreUntouched(t *testing.T) {
	e, vt := leftoverCast(t)
	old := vt.Add(-time.Hour)
	binAt(t, e, "bin-self", "member", "self", old, map[string]any{"name": "Placed"})
	binAt(t, e, "bin-self-canonical", "member", conceptAccountsAccount+":self", old, map[string]any{"name": "Placed too"})
	for _, id := range []string{"bin-self", "bin-self-canonical"} {
		require.Equal(t, readByAll, readEveryWay(t, e, ownerTwo(t, e), catalogBin, "Placed", id), "own2 reads %s", id)
	}
}

// TestTheSqlAndTheRowGateAgreeOnUnplacedRows holds the two halves of the rule
// to one answer over every shape a row's account takes, its age and its owner.
// A blank account, whitespace only, is no account in both: were the SQL arm to
// call it an account while the gate and the job do not, a page of leftovers
// would come back short.
func TestTheSqlAndTheRowGateAgreeOnUnplacedRows(t *testing.T) {
	e, vt := leftoverCast(t)
	accounts := []struct {
		name  string
		extra map[string]any
		tied  bool
	}{
		{"absent", nil, false},
		{"empty", map[string]any{"accountId": ""}, false},
		{"null", map[string]any{"accountId": nil}, false},
		{"blank", map[string]any{"accountId": "  \t"}, false},
		{"unicodeblank", map[string]any{"accountId": "\u00a0\u2003"}, false},
		{"self", map[string]any{"accountId": "self"}, true},
		{"paddedself", map[string]any{"accountId": " self "}, true},
	}
	ages := []struct {
		name  string
		at    time.Time
		fresh bool
	}{{"old", vt.Add(-time.Hour), false}, {"fresh", vt.Add(time.Minute), true}}
	owners := []string{"member", "client-owner"}

	var stored []string
	wantOwn2, wantMember := map[string]bool{}, map[string]bool{}
	for _, account := range accounts {
		for _, age := range ages {
			for _, owner := range owners {
				id := fmt.Sprintf("b-%s-%s-%s", account.name, age.name, owner)
				binAt(t, e, id, owner, "", age.at, account.extra)
				stored = append(stored, id)
				if account.tied || age.fresh {
					wantOwn2[id] = true
					wantMember[id] = true
				} else if owner == "member" {
					wantMember[id] = true
				}
			}
		}
	}
	for _, reader := range []struct {
		name string
		ctx  func() context.Context
		want map[string]bool
	}{{"own2", ownerTwo(t, e), wantOwn2}, {"member", member(t, e), wantMember}} {
		sql := unplacedRowsSelectedBySQL(t, e, reader.ctx(), catalogBin, stored)
		gate := unplacedRowsAdmittedByTheGate(t, e, reader.ctx(), catalogBin, stored)
		require.Equal(t, sortedIDs(reader.want), sortedIDs(gate), "%s: the row half's verdicts", reader.name)
		require.Equal(t, sortedIDs(gate), sortedIDs(sql), "%s: the SQL selects exactly the rows the row half admits", reader.name)
	}
}

// TestAPageOfAKindWithLeftoverRowsComesBackFull holds the SQL half to the row
// gate on a page. Were the rule only in the gate, the newest ten rows would be
// mostly leftovers, the gate would drop them after the window was cut, and the
// short page would read as exhaustion. A fifth of the leftovers record a blank
// account. own2 is primary staff, so the client boundary leaves those out as
// well, as an account that is not one of theirs; a blank account is the rule's
// alone for a reader the boundary does not judge
// (TestAPageOfAnUndeclaredKindWithLeftoversComesBackFull).
//
// The read is the builtin search (searchPage): the domain's bin read pins the
// owner to the caller.
func TestAPageOfAKindWithLeftoverRowsComesBackFull(t *testing.T) {
	e, vt := leftoverCast(t)
	self := map[string]bool{}
	leftovers := 0
	for i := 0; i < 40; i++ {
		at := vt.Add(-time.Hour - time.Duration(i)*time.Minute)
		if i%8 == 0 || i%8 == 3 || i%8 == 5 {
			id := fmt.Sprintf("page-self-%02d", i)
			self[id] = true
			binAt(t, e, id, "member", "self", at, map[string]any{"name": fmt.Sprintf("Page %02d", i)})
			continue
		}
		var extra map[string]any
		if leftovers%5 == 0 {
			extra = map[string]any{"accountId": "   "}
		}
		leftovers++
		binAt(t, e, fmt.Sprintf("page-leftover-%02d", i), "member", "", at, mergeExtra(extra, map[string]any{"name": fmt.Sprintf("Page %02d", i)}))
	}
	require.Len(t, self, 15)
	require.Equal(t, 25, leftovers)

	first, next := searchPage(t, e, ownerTwo(t, e)(), catalogBin, "Page", "")
	require.Len(t, first, 10, "a full first page: the leftovers were cut in SQL, before the window")
	require.NotEmpty(t, next, "a full page continues")
	second, after := searchPage(t, e, ownerTwo(t, e)(), catalogBin, "Page", next)
	require.Len(t, second, 5, "the rest of the rows under the primary account")
	require.Empty(t, after, "and then the read is exhausted")
	for _, id := range append(first, second...) {
		require.True(t, self[id], "%s is not a row under the primary account", id)
		delete(self, id)
	}
	require.Empty(t, self, "every row under the primary account once")
}

// TestAnUndeclaredKindsLeftoverIsThePrimaryOwnersOnly: a kind that declares no
// tier has no owner arm, so its leftovers are the primary owner's and the
// cluster's alone. Without the rule everybody reads every attachment, so each
// refusal below is the rule's.
//
// And the cache: an undeclared kind folds no caller into its key, so two
// readers the rule binds share an entry, as with no rule, and a reader it
// exempts never shares one with them. The domain binds no read to
// attachments, so that half is measured on another ruled kind that declares no
// tier, the catalog's comment, read through commentsByText.
func TestAnUndeclaredKindsLeftoverIsThePrimaryOwnersOnly(t *testing.T) {
	e, vt := leftoverCast(t)
	require.Nil(t, rowAuthzDeclFor(catalogAttachment), "the attachment kind declares no tier")
	attachment := func(id, name string, at time.Time) {
		seedRowAt(t, e, catalogAttachment, id, "uploadedBy", "member", "", at, map[string]any{
			"fileName": name, "blobUrl": "https://example.test/" + id, "mimeType": "text/plain", "status": "ready",
		})
	}
	attachment("att-leftover", "Attached old", vt.Add(-time.Hour))
	attachment("att-fresh", "Attached new", vt.Add(time.Minute))

	require.Equal(t, readByAll, readEveryWay(t, e, primaryOwner(t, e), catalogAttachment, "Attached", "att-leftover"), "the primary owner")
	for name, ctx := range theCluster() {
		require.True(t, rootsVisibleTo(t, e, ctx(), rawRead(catalogAttachment))["att-leftover"], "%s reads the leftover", name)
		require.True(t, gateAdmitsStored(t, e, ctx(), catalogAttachment, "att-leftover"), "the gate admits %s", name)
	}
	for name, ctx := range map[string]func() context.Context{"member": member(t, e), "own2": ownerTwo(t, e), "a developer": developer(t, e),
		// No terminal lends an owner's role, so whoever wears the badge is nobody's owner there.
		"the primary owner's badge": func() context.Context { return badgeAt(t, e, "primary-owner", "developer") },
	} {
		require.Equal(t, readByNone, readEveryWay(t, e, ctx, catalogAttachment, "Attached", "att-leftover"), "%s reads the leftover", name)
		require.Equal(t, readByAll, readEveryWay(t, e, ctx, catalogAttachment, "Attached", "att-fresh"), "%s reads the fresh attachment", name)
	}

	// The cache, over comments.
	seedVerifiedThrough(t, e, catalogComment, vt)
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	require.Nil(t, rowAuthzDeclFor(catalogComment), "the comment kind declares no tier")
	comment := func(id string, at time.Time) {
		seedRowAt(t, e, catalogComment, id, "", "", "", at, map[string]any{"itemId": catalogItem + ":unplaced", "text": id})
	}
	comment("comment-leftover", vt.Add(-time.Hour))
	comment("comment-fresh", vt.Add(time.Minute))
	const call = `query commentsByText()`
	hits := func() float64 { return metrics.ResultCacheQueryReadValue("commentsByText", true) }

	system := rootsVisibleTo(t, e, auth.ContextWithSystemActor(context.Background(), "unplaced-reads"), call)
	require.True(t, system["comment-leftover"] && system["comment-fresh"], "precondition: the cluster reads both, and its read fills an entry")
	e.cache.cache.Wait() // the cache takes an entry in asynchronously
	before := hits()
	memberRead := rootsVisibleTo(t, e, member(t, e)(), call)
	require.False(t, memberRead["comment-leftover"], "the cluster's answer is not served to a reader the rule binds")
	require.True(t, memberRead["comment-fresh"])
	require.Equal(t, before, hits(), "the member's read is a miss: its key is not the cluster's")
	e.cache.cache.Wait()
	strangerRead := rootsVisibleTo(t, e, stranger(t, e)(), call)
	require.False(t, strangerRead["comment-leftover"])
	require.True(t, strangerRead["comment-fresh"])
	require.Equal(t, before+1, hits(), "the member's and the stranger's reads share one cache entry, as with no rule")
}

// TestTheCacheKeyMovesWithTheJobsProgress: a result read before the job's pass
// judged a row is not the answer after it, on the node that read the pass.
//
//   - a bound read keys its kind's cut (planCacheSignature's `unplaced:` term),
//     so the read after the pass misses;
//   - a raw read names no node to key, and an expansion reaches kinds its plan
//     does not name, so this node evicts what it cached of a kind whose cut it
//     has just seen move (refreshUnplacedRowState).
func TestTheCacheKeyMovesWithTheJobsProgress(t *testing.T) {
	e, vt := leftoverCast(t)
	written := vt.Add(time.Minute)

	t.Run("a raw read", func(t *testing.T) {
		binAt(t, e, "bin-cached", "member", "", written, map[string]any{"name": "Cached"})
		ids, scans := binScans(t, e, ownerTwo(t, e)(), rawRead(catalogBin))
		require.True(t, ids["bin-cached"], "own2 reads the fresh bin")
		require.NotZero(t, scans, "the first read scans")
		e.cache.cache.Wait() // the cache takes an entry in asynchronously
		ids, scans = binScans(t, e, ownerTwo(t, e)(), rawRead(catalogBin))
		require.True(t, ids["bin-cached"])
		require.Zero(t, scans, "precondition: the second read is answered from the cache")

		seedVerifiedThrough(t, e, catalogBin, written.Add(time.Hour))
		require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
		ids, scans = binScans(t, e, ownerTwo(t, e)(), rawRead(catalogBin))
		require.NotZero(t, scans, "the read after the pass misses the cache")
		require.False(t, ids["bin-cached"], "and returns nothing of the row the pass judged")
	})

	t.Run("a bound read", func(t *testing.T) {
		seedVerifiedThrough(t, e, catalogEntry, vt)
		require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
		seedRowAt(t, e, catalogEntry, "entry-cached", "ownerUserId", userRef("member"), "", written, map[string]any{
			"itemId": catalogItem + ":item-cached", "status": "running",
		})
		const call = `query allEntries()`
		hits := func() float64 { return metrics.ResultCacheQueryReadValue("allEntries", true) }
		require.True(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), call)["entry-cached"], "own2 reads the fresh entry")
		e.cache.cache.Wait()
		before := hits()
		require.True(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), call)["entry-cached"])
		require.Equal(t, before+1, hits(), "precondition: the second read is answered from the cache")

		seedVerifiedThrough(t, e, catalogEntry, written.Add(time.Hour))
		require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
		before = hits()
		require.False(t, rootsVisibleTo(t, e, ownerTwo(t, e)(), call)["entry-cached"], "the read after the pass returns nothing of the row")
		require.Equal(t, before, hits(), "and was not answered from the cache")
	})
}

// TestTheBoundReadsKeyNamesItsKindsCut is the key itself, apart from what the
// node evicts: the signature of one bound read by one reader changes when the
// cut of its kind moves, and carries no term for a reader the rule exempts.
func TestTheBoundReadsKeyNamesItsKindsCut(t *testing.T) {
	e, vt := leftoverCast(t)
	plan, err := e.parseWithFunctions(`query ownBins()`, e.functions)
	require.NoError(t, err)
	require.True(t, treeHasUnplacedRule(plan.Root), "precondition: the read carries the rule's node")

	key := func(ctx context.Context) string {
		return e.planCacheSignature(contextWithAccountScopeMemo(ctx, e), plan)
	}
	reader := ownSessionContext(t, context.Background(), "own2", auth.RoleOwner)
	before := key(reader)
	require.Contains(t, before, "unplaced:", "a reader the rule binds")
	require.Contains(t, before, catalogBin+"="+unplacedCut(vt).Format(time.RFC3339Nano), "the key names the cut the SQL compares")
	require.NotContains(t, key(ownSessionContext(t, context.Background(), "primary-owner", auth.RoleOwner)), "unplaced:", "the primary owner gets no term")
	require.NotContains(t, key(auth.ContextWithSystemActor(context.Background(), "unplaced-reads")), "unplaced:", "nor does the cluster")

	seedVerifiedThrough(t, e, catalogBin, vt.Add(time.Minute))
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	require.NotEqual(t, before, key(reader), "the key moves with the job's progress")

	applyNoRule(t, e)
	require.NotContains(t, key(reader), "unplaced:", "a node that applies the rule to no kind keys every read as with no rule")
}

// TestAReadDecidedOnAnOlderStateIsNotCached: a request takes the rule's state
// once, at its first use. When the node reads a newer pass while the request
// is still running, the rows the request decided on the older state are not
// cached for the requests after it, which would be served them under the same
// key (a raw read names no kind's cut).
func TestAReadDecidedOnAnOlderStateIsNotCached(t *testing.T) {
	e, vt := leftoverCast(t)
	written := vt.Add(time.Minute)
	binAt(t, e, "bin-racing", "member", "", written, map[string]any{"name": "Racing"})

	late := ownSession(t, e, "own2", auth.RoleOwner)
	e.unplacedStateFor(late) // the request's first use: it decides on this state
	seedVerifiedThrough(t, e, catalogBin, written.Add(time.Hour))
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))

	ids, _ := binScans(t, e, late, rawRead(catalogBin))
	require.True(t, ids["bin-racing"], "precondition: the request decides on the state it took first")
	e.cache.cache.Wait() // an entry the cache is still taking in would go unseen
	ids, scans := binScans(t, e, ownerTwo(t, e)(), rawRead(catalogBin))
	require.NotZero(t, scans, "the next request is not answered from what the older one decided")
	require.False(t, ids["bin-racing"])
}

// TestAReadPinnedToTheCallerKeepsItsShape: a read that requires the owner field
// to be the caller returns only the caller's own rows, which the rule's owner
// arm admits, so the node lowers to true for that read (the fold). Without it
// the owner-scoped scan shapes would see a disjunction they cannot decide.
func TestAReadPinnedToTheCallerKeepsItsShape(t *testing.T) {
	e, vt := leftoverCast(t)
	seedRowAt(t, e, catalogSheet, "sheet-leftover", "ownerUserId", userRef("member"), "", vt.Add(-time.Hour), map[string]any{"title": "Mine", "body": "Old"})
	sheets := func() ([]string, map[string]bool) {
		t.Helper()
		logStatements(e.database())
		log := &statementLog{}
		res, err := e.Execute(context.WithValue(ContextWithFreshRead(member(t, e)()), statementLogKey{}, log), `query ownSheets()`)
		require.NoError(t, err)
		ids := map[string]bool{}
		for _, id := range res.Bundle.GetRootIds() {
			ids[BareShortId(id)] = true
		}
		log.mu.Lock()
		defer log.mu.Unlock()
		var scans []string
		for _, statement := range log.statements {
			if strings.Contains(statement, "'"+catalogSheet+"'") {
				scans = append(scans, statement)
			}
		}
		return scans, ids
	}
	_, inForce := e.unplacedRuleApplies(member(t, e)(), catalogSheet)
	require.True(t, inForce, "precondition: the rule is in force for sheets")
	require.IsType(t, &LogicalExpression{}, e.scopedUnplacedPredicate(member(t, e)(), catalogSheet), "precondition: the rule binds the member")

	on, ids := sheets()
	require.True(t, ids["sheet-leftover"], "the member reads their own leftover sheet")
	require.NotEmpty(t, on)
	applyNoRule(t, e)
	off, _ := sheets()
	require.Equal(t, off, on, "the owner's own read compiles to the SQL it compiles to with the rule applied to no kind")
}

// TestAnotherReplicaCutsAfterItsRefresh: each node decides on its own copy of
// the job's progress. A replica that has not read a pass answers as the
// cluster did before it, never more strictly, and cuts the row at its next
// refresh, with nothing cached from before standing in the way.
func TestAnotherReplicaCutsAfterItsRefresh(t *testing.T) {
	a, b := unplacedReplicas(t)
	seedHierarchy(t, a)
	seedBoundaryCast(t, a)
	vt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	binAt(t, a, "bin-replica", "member", "", vt.Add(-time.Hour), map[string]any{"name": "Replica"})
	seedVerifiedThrough(t, a, catalogBin, vt)
	require.NoError(t, a.refreshUnplacedRowState(context.Background(), a.database()))

	require.Equal(t, readByNone, readEveryWay(t, a, ownerTwo(t, a), catalogBin, "Replica", "bin-replica"), "A has read the pass")
	require.Equal(t, readByAll, readEveryWay(t, b, ownerTwo(t, b), catalogBin, "Replica", "bin-replica"), "B has not, and answers as the cluster did before the pass")
	require.NoError(t, b.refreshUnplacedRowState(context.Background(), b.database()))
	require.Equal(t, readByNone, readEveryWay(t, b, ownerTwo(t, b), catalogBin, "Replica", "bin-replica"), "B cuts the row at its next refresh")
}

// TestSharedStatedAndClusterKindsReadAsWithNoRule: the kinds the rule leaves alone
// read every row as with no rule, even with the job's progress for them in the
// table. A shared kind's rows with no account are the cluster's for everybody,
// a stated kind's absent account keeps its own meaning, and a cluster-wide
// kind has no account at all. Each read is compared with the same read on a
// node that applies the rule to no kind (applyNoRule).
func TestSharedStatedAndClusterKindsReadAsWithNoRule(t *testing.T) {
	e, vt := leftoverCast(t)
	old := vt.Add(-time.Hour)
	const node = "v1:cluster:node"
	for _, kind := range []string{catalogPreset, catalogBoard, node} {
		require.False(t, unplacedRuleConcept(kind), "precondition: the rule does not cover %s", kind)
		seedVerifiedThrough(t, e, kind, vt)
	}
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	seedRowAt(t, e, catalogPreset, "preset-seeded", "", "", "", old, map[string]any{"name": "Seeded", "slug": "seeded"})
	seedRowAt(t, e, catalogBoard, "board-untied", "ownerUserId", "member", "", old, map[string]any{"title": "Untied", "status": "live"})
	seedRowAt(t, e, node, "node-old", "", "", "", old, map[string]any{"nodeType": "bff", "address": "node-old:50051", "health": "healthy"})

	type read struct {
		name    string
		ctx     func() context.Context
		concept string
		id      string
	}
	reads := []read{
		{"a viewer reads a seeded preset", member(t, e), catalogPreset, "preset-seeded"},
		{"own2 reads a seeded preset", ownerTwo(t, e), catalogPreset, "preset-seeded"},
		{"the board's owner reads it", member(t, e), catalogBoard, "board-untied"},
		{"own2 reads the board", ownerTwo(t, e), catalogBoard, "board-untied"},
		{"the primary owner reads a node", primaryOwner(t, e), node, "node-old"},
		{"own2 reads a node", ownerTwo(t, e), node, "node-old"},
	}
	answer := func(r read) [2]bool {
		return [2]bool{rootsVisibleTo(t, e, r.ctx(), rawRead(r.concept))[r.id], gateAdmitsStored(t, e, r.ctx(), r.concept, r.id)}
	}
	inForce := map[string][2]bool{}
	for _, r := range reads {
		inForce[r.name] = answer(r)
	}
	require.Equal(t, [2]bool{true, true}, inForce["a viewer reads a seeded preset"], "control: the reads measure something")
	require.Equal(t, [2]bool{true, true}, inForce["own2 reads the board"], "control: the reads measure something")
	applyNoRule(t, e)
	for _, r := range reads {
		require.Equal(t, answer(r), inForce[r.name], "%s, as on a node that applies the rule to no kind", r.name)
	}
}

// TestAnAccountOfWhitespaceIsNoAccountInSqlAsInGo: the everyAccount arm, the
// account grant's test of a tied row and the rule's first arm, asked of every
// rune strings.TrimSpace removes, one at a time and together, and of an
// account padded with them. SQL and Go answer each alike.
func TestAnAccountOfWhitespaceIsNoAccountInSqlAsInGo(t *testing.T) {
	mountCatalogKinds(t)
	e := boundaryCast(t)
	tied := &accountScopeMatch{field: accountField, everyAccount: true}
	values := map[string]string{"all": accountBlankRunes, "padded": accountBlankRunes + "self" + accountBlankRunes}
	for _, r := range accountBlankRunes {
		values[fmt.Sprintf("u%04x", r)] = string(r)
	}
	var stored []string
	want := map[string]bool{}
	for name, value := range values {
		id := "blank-" + name
		binAt(t, e, id, "member", "", time.Now(), map[string]any{"accountId": value})
		stored = append(stored, id)
		want[id] = accountValueIsTied(value)
	}
	require.True(t, want["blank-padded"], "control: an account padded with blanks is an account")
	require.False(t, want["blank-all"])

	ctx := context.Background()
	filter, ok := e.tryCompileCombinedFilter(ctx, tied, catalogBin)
	require.True(t, ok)
	ids := make([]string, 0, len(stored))
	for _, id := range stored {
		ids = append(ids, catalogBin+":"+id)
	}
	var rows []memorynodes.MemoryNode
	require.NoError(t, e.database().NewSelect().Model(&rows).Where("concept = ?", catalogBin).Where("id IN (?)", bun.In(ids)).Where(filter.sql, filter.args...).Scan(ctx))
	selected := map[string]bool{}
	for _, row := range rows {
		selected[BareShortId(row.ID)] = true
	}
	for _, id := range stored {
		row, found, err := authorityRow(ctx, e.database(), catalogBin, id)
		require.NoError(t, err)
		require.True(t, found)
		var payload map[string]any
		require.NoError(t, json.Unmarshal(row.Payload, &payload))
		require.Equal(t, want[id], accountScopeMatchesNode(row, tied, map[string]map[string]any{}), "%s: the Go twin", id)
		require.Equal(t, want[id], selected[id], "%s (%q): the SQL arm answers what Go answers", id, payload[accountField])
	}
	keys := make([]string, 0, len(values))
	for name := range values {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	t.Logf("checked %d values: %v", len(keys), keys)
}

// TestAOneRowReadOfALeftoverIsCutByItsOwnScan: a read that pins one row id is
// scanned through memql_latest_node, which applies the whole compiled filter to
// what it finds, so the rule's node holds there as on a scan of the whole kind.
// The read is @serverOnly, so the reader carries internal origin, which lifts
// nothing of the rule for a person.
func TestAOneRowReadOfALeftoverIsCutByItsOwnScan(t *testing.T) {
	e, vt := leftoverCast(t)
	const offer = catalogOffer
	require.True(t, unplacedRuleConcept(offer), "precondition: a ruled kind on the cluster-owner tier")
	seedVerifiedThrough(t, e, offer, vt)
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	for id, at := range map[string]time.Time{"offer-leftover": vt.Add(-time.Hour), "offer-fresh": vt.Add(time.Minute)} {
		seedRowAt(t, e, offer, id, "", "", "", at, map[string]any{"supplierId": catalogSupplier + ":unplaced", "number": id, "status": "draft"})
	}
	logStatements(e.database())
	read := func(ctx context.Context, id string) ([]string, []string) {
		t.Helper()
		full := offer + ":" + id
		res, statements := readNaming(t, e, auth.ContextWithInternalOrigin(ctx), full,
			fmt.Sprintf(`query offerById(rowId: %s)`, langparser.QuoteString(id)))
		requireFunctionScan(t, statements, full, "")
		return res.Bundle.GetRootIds(), statements
	}

	roots, statements := read(ownerTwo(t, e)(), "offer-leftover")
	require.Empty(t, roots, "own2 reads no leftover through the one-row path")
	require.Len(t, statements, 1, "the refusal is the scan's own WHERE clause: no candidate came back to be rechecked")
	roots, _ = read(ownerTwo(t, e)(), "offer-fresh")
	require.Equal(t, []string{offer + ":offer-fresh"}, roots, "control: own2 reads a fresh row through the same path")
	roots, _ = read(primaryOwner(t, e)(), "offer-leftover")
	require.Equal(t, []string{offer + ":offer-leftover"}, roots, "the primary owner reads the leftover through the same path")
	applyNoRule(t, e)
	roots, _ = read(ownerTwo(t, e)(), "offer-leftover")
	require.Equal(t, []string{offer + ":offer-leftover"}, roots, "control: with the rule applied to no kind, own2 reads it through the same path")
}

// TestAnExpansionReachesNoLeftover: graph expansion has no filter, so the rule
// is the traversal gate's (admitRowAuthzTraversal). A fresh shelf own2 reads
// expands to the shelf it names as its parent, a leftover, which the bundle
// does not hold, nor an edge naming it. The kind is the rule's test domain's:
// an expansion follows a references relationship, and no catalog kind
// references a kind the rule covers.
func TestAnExpansionReachesNoLeftover(t *testing.T) {
	e, vt := leftoverCast(t)
	seedVerifiedThrough(t, e, unplacedShelf, vt)
	require.NoError(t, e.refreshUnplacedRowState(context.Background(), e.database()))
	seedRowAt(t, e, unplacedShelf, "shelf-parent", "ownerUserId", userRef("member"), "", vt.Add(-time.Hour), map[string]any{"name": "Parent"})
	seedRowAt(t, e, unplacedShelf, "shelf-child", "ownerUserId", userRef("member"), "", vt.Add(time.Minute), map[string]any{
		"name": "Child", "parentShelfId": unplacedShelf + ":shelf-parent",
	})
	call := fmt.Sprintf(`concept==%s && payload.name==%s`, langparser.QuoteString(unplacedShelf), langparser.QuoteString("Child"))
	read := func() (nodes, edges map[string]bool) {
		t.Helper()
		res, err := e.Execute(ownerTwo(t, e)(), call)
		require.NoError(t, err)
		nodes, edges = map[string]bool{}, map[string]bool{}
		for _, n := range res.Bundle.GetNodes() {
			nodes[BareShortId(n.GetId())] = true
		}
		for _, edge := range res.Bundle.GetEdges() {
			edges[BareShortId(edge.GetFromId())] = true
			edges[BareShortId(edge.GetToId())] = true
		}
		return nodes, edges
	}
	nodes, edges := read()
	require.True(t, nodes["shelf-child"], "own2 reads the fresh child")
	require.False(t, nodes["shelf-parent"], "the expansion does not reach the leftover parent")
	require.False(t, edges["shelf-parent"], "nor does an edge name it")

	applyNoRule(t, e)
	nodes, _ = read()
	require.True(t, nodes["shelf-parent"], "control: with the rule applied to no kind the expansion reaches the parent, so the cut above is the rule's")
}

// TestAPageOfAnUndeclaredKindWithLeftoversComesBackFull is the page test for a
// kind that declares no tier, whose plan carries the rule's node on its root
// alone (enforceRowAuthzOnPlan). A client's own member reads comments, newest
// first, in pages of ten.
//
// It is also the blank account on a page. Every third leftover records a blank
// account, whitespace only, which is no account to the rule, and the client
// boundary does not judge the member, so the rule alone decides those rows.
// The scan's window is held to the page: a scan widens its window until the
// post-filter fills the page (executeCombinedFilterQuery), so with the default
// ceiling rows the SQL selected and the post-filter dropped would cost only
// scanning. At ten, a blank account the SQL called an account while Go called
// it none comes back as a short page.
func TestAPageOfAnUndeclaredKindWithLeftoversComesBackFull(t *testing.T) {
	mountUnplacedKinds(t)
	e := boundaryCast(t)
	vt := judgeKinds(t, e, catalogComment)
	placed := map[string]bool{}
	leftovers := 0
	for i := 0; i < 40; i++ {
		at := vt.Add(-time.Hour - time.Duration(i)*time.Minute)
		id, account := fmt.Sprintf("comment-leftover-%02d", i), ""
		payload := map[string]any{"itemId": catalogItem + ":unplaced", "text": "unplaced-pages"}
		if i%8 == 0 || i%8 == 3 || i%8 == 5 {
			id, account = fmt.Sprintf("comment-placed-%02d", i), "self"
			placed[id] = true
		} else {
			if leftovers%3 == 0 {
				payload["accountId"] = " \u00a0\t"
			}
			leftovers++
		}
		seedRowAt(t, e, catalogComment, id, "", "", account, at, payload)
	}
	require.Equal(t, 25, leftovers)
	e.config.MaxWindow = 10
	page := func(cursor string) ([]string, string) {
		t.Helper()
		res, err := e.Execute(ContextWithCursor(member(t, e)(), cursor), `query commentsByText(text: "unplaced-pages")`)
		require.NoError(t, err)
		ids := []string{}
		for _, id := range res.Bundle.GetRootIds() {
			ids = append(ids, BareShortId(id))
		}
		return ids, res.GetMeta().Cursor
	}
	first, next := page("")
	require.Len(t, first, 10, "a full first page: the leftovers were cut in SQL, before the window")
	require.NotEmpty(t, next)
	second, after := page(next)
	require.Len(t, second, 5)
	require.Empty(t, after)
	for _, id := range append(first, second...) {
		require.True(t, placed[id], "%s is not a placed comment", id)
		delete(placed, id)
	}
	require.Empty(t, placed, "every placed comment once")
}
