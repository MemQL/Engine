package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// GATED QUERIES. A kind that declares gatedQueries is read two ways: through a
// query that states who may call it, which returns the rows it selects, and in
// every other way, which is held to the rest of the tier. The kinds here are
// one of each form: a key, which nobody is answered for who they are, and a
// visit, which its person reads.
const gatedQueriesDomain = "frontdesk"

const gatedQueriesConcepts = `use identity.concepts.{ user }

/// A key the server finds by its hash.
@serverWritten
@rowAuthz(gatedQueries)
@belongsTo(cluster)
concept key {
  hash       string!
  visitorId  string!

  @relationship(type="parent", field="visitorId", target=user, direction="outgoing")
}

/// A receipt of one person. It leaves nothing to a query's gate.
@rowAuthz(owner="visitorId")
@belongsTo(cluster)
concept receipt {
  visitorId  string! @serverSet
  total   string!

  @relationship(type="parent", field="visitorId", target=user, direction="outgoing")
}

/// A visit of one person. The oldest ones name nobody.
@serverWritten
@rowAuthz(owner="visitorId", gatedQueries)
@belongsTo(cluster)
concept visit {
  visitorId  string
  place      string!
  remark     string
  keyId      string
  receiptId  string
  followsId  string

  @relationship(type="parent", field="visitorId", target=user, direction="outgoing")
  @relationship(type="references", as="openedWith", field="keyId", target=key, direction="outgoing")
  @relationship(type="references", as="paidWith", field="receiptId", target=receipt, direction="outgoing")
  @relationship(type="references", as="follows", field="followsId", target=visit, direction="outgoing")
}

/// A line everybody reads, about a visit.
@serverWritten
@rowAuthz(public, reason="It says that there is a visit, and nothing about it.")
@belongsTo(cluster)
concept line {
  visitId  string!

  @relationship(type="references", as="about", field="visitId", target=visit, direction="outgoing")
}
`

const gatedQueriesQueries = `use frontdesk.concepts.{ key, receipt, visit }

/// One key by its hash.
@serverOnly
query key keyByHash {
  args {
    hash  string!
  }
  filter  row => row.hash == args.hash
}

/// The keys of one person. States nothing about who may ask.
query key keysOf {
  args {
    visitorId  string!
  }
  filter  row => row.visitorId == args.visitorId
}

/// One visit by its id.
@serverOnly
query visit visitById {
  args {
    visitId  string!
  }
  filter  row => row.id == args.visitId
}

/// The visits of one person, for whoever manages people.
@requiresCapability("update", "principal")
query visit visitsOf {
  args {
    visitorId  string!
  }
  filter    row => row.visitorId == args.visitorId
  sort      "row.createdAt", "desc"
  paginate  50
}

/// The visits to one place, from the admin rank up.
@requiresRank("admin")
query visit visitsAt {
  args {
    place  string!
  }
  filter  row => row.place == args.place
}

/// The visits to one place. States nothing about who may ask.
query visit visitsHere {
  args {
    place  string!
  }
  filter  row => row.place == args.place
}

/// Everybody's receipts, from the admin rank up, the oldest first.
@requiresRank("admin")
query receipt receiptsOfAll {
  filter  row => row.total != ""
  sort    "row.createdAt", "asc"
}

/// The caller's own visits.
@actor
query visit myVisits {
  filter  row => row.visitorId == actor.userId
}
`

const gatedQueriesBuiltins = `/// The visits on the desk's screen.
@executor("integration.frontdesk.screen")
builtin screen {}
`

const (
	gatedKey   = "v1:" + gatedQueriesDomain + ":key"
	gatedVisit = "v1:" + gatedQueriesDomain + ":visit"
)

// gatedQueriesEngine is an engine with the kinds above and their rows: a visit
// of the guest, then one of the host, and one that names nobody, all to the
// hall, and each person's key and receipt.
func gatedQueriesEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	mountFixtureDomain(t, gatedQueriesDomain, fstest.MapFS{
		"concepts.memql": {Data: []byte(gatedQueriesConcepts)},
		"queries.memql":  {Data: []byte(gatedQueriesQueries)},
		"builtins.memql": {Data: []byte(gatedQueriesBuiltins)},
	})
	e, _, _ := readMergeTestEngine(t)
	kind := func(name string) string { return "v1:" + gatedQueriesDomain + ":" + name }
	for person, role := range map[string]auth.Role{"guest": auth.RoleReader, "host": auth.RoleAdmin, "chief": auth.RoleOwner} {
		seedPrincipal(t, e, person, role)
	}
	for _, person := range []string{"guest", "host"} { // in this order, which a page of receipts shows
		seedAuthorityFixture(t, e, kind("receipt"), "receipt-"+person, map[string]any{"total": "12", "visitorId": userRef(person)})
	}
	for person, follows := range map[string]string{"guest": "", "host": kind("visit") + ":visit-guest"} {
		seedAuthorityFixture(t, e, kind("key"), "key-"+person, map[string]any{"hash": "hash-" + person, "visitorId": userRef(person)})
		seedAuthorityFixture(t, e, kind("visit"), "visit-"+person, map[string]any{"visitorId": userRef(person), "place": "hall", "remark": "of " + person,
			"keyId": kind("key") + ":key-" + person, "receiptId": kind("receipt") + ":receipt-" + person, "followsId": follows})
		seedAuthorityFixture(t, e, kind("line"), "line-"+person, map[string]any{"visitId": kind("visit") + ":visit-" + person})
	}
	seedAuthorityFixture(t, e, kind("visit"), "visit-nobody", map[string]any{"visitorId": "", "place": "hall", "remark": "old"})
	return e
}

func TestGatedQueriesReadWhatNobodyElseDoes(t *testing.T) {
	authtest.RolesDecide(t)
	e := gatedQueriesEngine(t)
	const guest, host = `"v1:identity:user:guest"`, `"v1:identity:user:host"`
	everybody := []string{"visit-guest", "visit-host", "visit-nobody"}

	callers := map[string]context.Context{
		// The server's own code, before there is an actor.
		"server": auth.ContextWithInternalOrigin(context.Background()),
		"guest":  ownSessionContext(t, context.Background(), "guest", auth.RoleReader),
		"host":   ownSessionContext(t, context.Background(), "host", auth.RoleAdmin),
		"chief":  ownSessionContext(t, context.Background(), "chief", auth.RoleOwner),
	}
	for _, tc := range []struct {
		caller, query string
		want          []string // the rows of the answer
		refusedAs     string
	}{
		// A gated query returns what it selects, to whoever it is for.
		{"server", `query keyByHash(hash: "hash-guest")`, []string{"key-guest"}, ""},
		{"server", `query visitById(visitId: "visit-guest")`, []string{"visit-guest"}, ""},
		{"server", `query visitById(visitId: "visit-nobody")`, []string{"visit-nobody"}, ""},
		{"server", `query visitsOf(visitorId: ` + guest + `)`, []string{"visit-guest"}, ""},
		{"server", `query visitsAt(place: "hall")`, everybody, ""},
		{"host", `query visitsOf(visitorId: ` + guest + `)`, []string{"visit-guest"}, ""},
		{"host", `query visitsAt(place: "hall")`, everybody, ""},
		{"host", `paginate(query visitsAt(place: "hall"), 50)`, everybody, ""},
		{"host", `asOf(query visitsAt(place: "hall"), latest)`, everybody, ""},
		{"guest", `query keyByHash(hash: "hash-guest")`, nil, "server-only"},
		{"chief", `query visitById(visitId: "visit-guest")`, nil, "server-only"},
		{"guest", `query visitsOf(visitorId: ` + guest + `)`, nil, "capability_not_held"},
		{"guest", `query visitsAt(place: "hall")`, nil, "admin"},

		// Every other read is held to the rest of the tier: the person's own
		// visits, and nobody's keys.
		{"guest", `query myVisits()`, []string{"visit-guest"}, ""},
		{"host", `query myVisits()`, []string{"visit-host"}, ""},
		{"host", `query visitsHere(place: "hall")`, []string{"visit-host"}, ""},
		{"chief", `query visitsHere(place: "hall")`, nil, ""},
		{"host", rawRead(gatedVisit), []string{"visit-host"}, ""},
		{"chief", rawRead(gatedVisit), nil, ""},
		{"host", `id=="` + gatedVisit + `:visit-guest"`, nil, ""},
		{"host", `query keysOf(visitorId: ` + host + `)`, nil, ""},
		{"host", rawRead(gatedKey), nil, ""},
		{"chief", rawRead(gatedKey), nil, ""},
		// So is a gated query with something beside it, or with a predicate or
		// an order of the caller's own around it, which would judge the fields
		// a query leaves out of its answer.
		{"host", `query visitsAt(place: "hall") || query visitsHere(place: "hall")`, []string{"visit-host"}, ""},
		{"host", `query visitsAt(place: "hall") && payload.remark=="of guest"`, nil, ""},
		{"host", `refine(paginate(query visitsOf(visitorId: ` + guest + `), 50), row => row.remark == "of guest")`, nil, ""},
		{"host", `refine(paginate(query visitsAt(place: "hall"), 50), row => row.remark != "")`, []string{"visit-host"}, ""},
		{"host", `sort(query visitsAt(place: "hall"), "payload.remark", "asc")`, []string{"visit-host"}, ""},
		// A kind that says nothing of gated queries is held to its tier in them
		// too, and before a page is cut: the guest's receipt is the first.
		{"host", `paginate(query receiptsOfAll(), 1)`, []string{"receipt-host"}, ""},
		// A relationship is held to the tier as well, and tells nothing of a row
		// the caller may not read.
		{"host", `parentOf(concept==` + gatedVisit + ` && payload.remark=="of guest")`, nil, ""},
		{"guest", `parentOf(concept==` + gatedVisit + ` && payload.remark=="of guest")`, []string{"guest"}, ""},
		{"host", `references(concept==` + gatedVisit + `)`, []string{"receipt-host"}, ""},

		// The server's own origin is no gate: it reads through a query too.
		{"server", rawRead(gatedVisit), nil, ""},
		{"server", rawRead(gatedKey), nil, ""},
		{"server", `query keysOf(visitorId: ` + guest + `)`, nil, ""},
		{"server", `query visitsHere(place: "hall")`, nil, "carries no caller identity"},
	} {
		t.Run(tc.caller+" "+tc.query, func(t *testing.T) {
			got, err := gatedRoots(e, callers[tc.caller], tc.query)
			if tc.refusedAs != "" {
				require.ErrorContains(t, err, tc.refusedAs)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tc.want, got)
		})
	}

	for query, want := range map[string]int64{
		`count(query visitsAt(place: "hall"))`:                   3,
		`count(query visitsHere(place: "hall"))`:                 1,
		`count(concept==` + gatedVisit + `)`:                     1,
		`count(concept==` + gatedKey + `)`:                       0,
		`count(query keysOf(visitorId: ` + host + `))`:           0,
		`count(query visitsOf(visitorId: "v1:identity:user:x"))`: 0,
		`count(query visitsOf(visitorId: ` + guest + `))`:        1,
		`count(id=="` + gatedVisit + `:visit-guest")`:            0,
		`count(parentOf(concept==` + gatedKey + `))`:             0,
		`count(references(concept==` + gatedVisit + `))`:         1,
		`count(query myVisits() || concept==` + gatedKey + `)`:   1,
	} {
		res, err := e.Execute(callers["host"], query)
		require.NoError(t, err, query)
		counted, _ := res.OutputPayload().(map[string]any)
		require.Equal(t, want, counted["count"], query)
	}

	// A gated query is paged through like any other, by the cursor each page
	// hands back.
	var paged []string
	cursor := ""
	for range everybody {
		res, err := e.Execute(ContextWithCursor(callers["host"], cursor), `paginate(query visitsAt(place: "hall"), 1)`)
		require.NoError(t, err)
		require.Len(t, res.Bundle.GetRootIds(), 1)
		paged, cursor = append(paged, BareShortId(res.Bundle.GetRootIds()[0])), res.Meta.Cursor
	}
	require.ElementsMatch(t, everybody, paged)

	// The generic search reads through a query it makes for the call, which
	// states nothing.
	found, _ := searchPage(t, e, callers["host"], gatedVisit, "hall", "")
	require.Equal(t, []string{"visit-host"}, found)
	found, _ = searchPage(t, e, callers["host"], gatedKey, "hash", "")
	require.Empty(t, found)
}

// The gate decides the rows the query selects. A row they lead to is held to
// its own kind's rule, whoever may call the query.
func TestAGatedQueryOpensNoRowItLeadsTo(t *testing.T) {
	authtest.RolesDecide(t)
	e := gatedQueriesEngine(t)
	seedPrincipal(t, e, "second-host", auth.RoleAdmin)
	host := ownSessionContext(t, context.Background(), "host", auth.RoleAdmin)
	second := ownSessionContext(t, context.Background(), "second-host", auth.RoleAdmin)
	guest := ownSessionContext(t, context.Background(), "guest", auth.RoleReader)
	server := auth.ContextWithInternalOrigin(context.Background())

	of := func(ctx context.Context, query string) []string {
		t.Helper()
		res, err := e.Execute(ctx, query)
		require.NoError(t, err, query)
		var out []string
		for _, node := range res.Bundle.Nodes {
			if strings.HasPrefix(node.Concept, "v1:"+gatedQueriesDomain+":") {
				out = append(out, BareShortId(node.Id))
			}
		}
		return out
	}
	everybodys := `withDepth(query visitsAt(place: "hall"), 3)`
	require.ElementsMatch(t, []string{"visit-guest", "visit-host", "visit-nobody", "receipt-host"}, of(host, everybodys), "their own receipt, and no key")
	require.ElementsMatch(t, []string{"visit-guest", "visit-host", "visit-nobody"}, of(second, everybodys))
	// So the answer depends on who asks, and is cached for them alone. Two
	// service accounts are callers whom nothing else in the key tells apart.
	plan := mustPlan(t, e, everybodys)
	require.NotEqual(t, keyOf(e, callerCtx("system:one"), plan), keyOf(e, callerCtx("system:two"), plan))

	// The visit another one follows is of the same kind, and was not selected.
	require.Equal(t, []string{"visit-host"}, of(second, `withDepth(query visitsOf(visitorId: "v1:identity:user:host"), 3)`))
	require.Equal(t, []string{"visit-guest"}, of(server, `withDepth(query visitById(visitId: "visit-guest"), 3)`))
	require.ElementsMatch(t, []string{"line-guest", "line-host", "visit-guest", "receipt-guest"},
		of(guest, `withDepth(concept==v1:frontdesk:line, 3)`))
	require.ElementsMatch(t, []string{"line-guest", "line-host", "visit-host", "receipt-host"},
		of(host, `withDepth(concept==v1:frontdesk:line, 3)`))
}

// A builtin hands back rows no query selected. They are held to their kind's
// tier, and a call made while a gated query reads is a read of its own.
func TestABuiltinIsNoGatedQuery(t *testing.T) {
	authtest.RolesDecide(t)
	e := gatedQueriesEngine(t)
	require.NoError(t, e.RegisterIntegration(deskScreen{}))
	host := ownSessionContext(t, context.Background(), "host", auth.RoleAdmin)
	for name, ctx := range map[string]context.Context{"by itself": host, "while a gated query reads": contextWithGatedRead(host, gatedVisit)} {
		res, err := e.Execute(ctx, `builtin screen()`)
		require.NoError(t, err, name)
		shown, _ := json.Marshal(res.OutputPayload())
		require.Contains(t, string(shown), "visit-host", name)
		require.NotContains(t, string(shown), "visit-guest", name)
	}
}

// deskScreen answers the builtin with a visit of the guest and one of the host.
type deskScreen struct{}

func (deskScreen) IntegrationName() string { return gatedQueriesDomain }

func (deskScreen) Capabilities() []IntegrationCapability {
	return []IntegrationCapability{{Name: "screen", Description: "the visits on the desk's screen",
		Handler: func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
			var rows []memorynodes.MemoryNode
			for _, person := range []string{"guest", "host"} {
				rows = append(rows, memorynodes.MemoryNode{ID: gatedVisit + ":visit-" + person, Concept: gatedVisit,
					Payload: []byte(`{"visitorId":"` + userRef(person) + `","place":"hall"}`)})
			}
			return rows, nil
		}}}
}

// What a caller puts around a gated query and reads the whole row takes the
// gate off. A client's text has no projection today; the rule names it all the
// same, because it would show what the query leaves out.
func TestAGatedQueryIsCalledByItself(t *testing.T) {
	functions := newFunctionRegistry()
	require.NoError(t, functions.Upsert(&Function{Name: "gated", ServerOnly: true}))
	require.NoError(t, functions.Upsert(&Function{Name: "open"}))
	call := func(name string) *FunctionCallExpression { return &FunctionCallExpression{Name: name} }
	limit := 5
	for name, tc := range map[string]struct {
		plan QueryPlan
		want bool
	}{
		"by itself":          {QueryPlan{Root: call("gated")}, true},
		"a page of it":       {QueryPlan{Root: call("gated"), Limit: &limit, Depth: &limit, Count: true}, true},
		"refined":            {QueryPlan{Root: call("gated"), Refine: &RefineExpression{}}, false},
		"sorted":             {QueryPlan{Root: call("gated"), Sort: []SortField{{}}}, false},
		"some fields":        {QueryPlan{Root: call("gated"), PayloadSelect: true}, false},
		"another shape":      {QueryPlan{Root: call("gated"), ShapeTemplate: &shapeLiteral{}}, false},
		"a shape by name":    {QueryPlan{Root: call("gated"), ShapeTemplateName: "whole"}, false},
		"with another":       {QueryPlan{Root: &LogicalExpression{Op: LogicalOr, Left: call("gated"), Right: call("gated")}}, false},
		"it says nothing":    {QueryPlan{Root: call("open")}, false},
		"nobody knows it":    {QueryPlan{Root: call("unknown")}, false},
		"no call of a query": {QueryPlan{}, false},
	} {
		require.Equal(t, tc.want, gatedQueryCall(&tc.plan, functions, auth.OriginClient) != nil, name)
	}
}

func TestASubscriptionIsNoGatedQuery(t *testing.T) {
	mountFixtureDomain(t, gatedQueriesDomain, fstest.MapFS{
		"concepts.memql": {Data: []byte(gatedQueriesConcepts)},
	})
	visit := []byte(`{"visitorId":"v1:identity:user:guest","place":"hall"}`)
	key := []byte(`{"visitorId":"v1:identity:user:guest","hash":"h"}`)
	for user, role := range map[string]auth.Role{"guest": auth.RoleReader, "host": auth.RoleAdmin, "chief": auth.RoleOwner} {
		access := &auth.AccessContext{UserId: user, Role: role}
		want := SubscriptionDeny
		if user == "guest" {
			want = SubscriptionAdmit
		}
		require.Equal(t, want, AdmitSubscriptionRow(context.Background(), access, gatedVisit, gatedVisit+":visit-guest", visit), user)
		require.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(context.Background(), access, gatedVisit, gatedVisit+":visit-nobody", []byte(`{"visitorId":"","place":"hall"}`)), user)
		require.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(context.Background(), access, gatedKey, gatedKey+":key-guest", key), user)
	}
	require.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(auth.ContextWithInternalOrigin(context.Background()), nil, gatedKey, gatedKey+":key-guest", key))
}

// A write is no read: what a query's gate decides never reaches the write
// guard, which asks the tier.
func TestGatedQueriesSayNothingAboutAWrite(t *testing.T) {
	authtest.RolesDecide(t)
	mountFixtureDomain(t, gatedQueriesDomain, fstest.MapFS{
		"concepts.memql": {Data: []byte(gatedQueriesConcepts)},
	})
	host := contextWithGatedRead(ownSessionContext(t, context.Background(), "host", auth.RoleAdmin), gatedVisit)
	visit := memorynodes.MemoryNode{ID: gatedVisit + ":visit-guest", Concept: gatedVisit, Payload: []byte(`{"visitorId":"v1:identity:user:guest","place":"hall"}`)}
	require.Equal(t, rowAuthzAdmit, rowAuthzAdmits(host, visit.Concept, visit.ID, visit.Payload))
	require.Equal(t, rowAuthzDeny, rowAuthzAdmitsWrite(host, visit.Concept, visit.ID, visit.Payload))
	require.Equal(t, rowAuthzDeny, rowAuthzAdmits(host, gatedKey, gatedKey+":key-guest", []byte(`{"visitorId":"v1:identity:user:host"}`)), "the gate is of one kind")

	const receipt = "v1:" + gatedQueriesDomain + ":receipt"
	require.Equal(t, rowAuthzDeny, rowAuthzAdmits(contextWithGatedRead(host, receipt), receipt, receipt+":receipt-guest", []byte(`{"visitorId":"v1:identity:user:guest"}`)),
		"and of a kind that leaves its rows to it")
}

// Nobody satisfies the tier that stands alone, so an ungated query over such a
// kind asks the store for no row, whatever else is asked of each one.
func TestAnUngatedQueryOverSuchAKindSelectsNothing(t *testing.T) {
	e := gatedQueriesEngine(t)
	plan := mustPlan(t, e, `query keysOf(visitorId: "v1:identity:user:host")`)
	require.False(t, plan.RowAuthzGated)
	require.True(t, plan.RowAuthzInjected)
	require.Contains(t, canonicalExpression(plan.Root), "const(false)")
}

// gatedRoots is the bare ids of the rows a read answers with, leaving out what
// its expansion brought in.
func gatedRoots(e *MemQLEngine, ctx context.Context, query string) ([]string, error) {
	res, err := e.Execute(ctx, query)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range res.Bundle.GetRootIds() {
		out = append(out, BareShortId(id))
	}
	return out, nil
}
