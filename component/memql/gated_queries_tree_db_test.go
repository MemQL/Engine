package memql

// gated_queries_tree_db_test.go -- on a started node, a query of a mounted folder that
// states who may call it reads a concept of another tree like one that states nothing
// (rowauthz_gated_queries.go).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

func TestAQueryOfAnotherTreeReadsWhatItsCallerReadsAnyway(t *testing.T) {
	authtest.RolesDecide(t)
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	desk := frontdeskBundle()
	desk["builtins.memql"] = gatedQueriesBuiltins
	desk["lobby.memql"] = queriesFile("visitsForAnybody")
	registerPack(t, gatedQueriesDomain, desk)
	var all []string
	for _, q := range elsewhereQueries {
		all = append(all, q.name)
	}
	mountFolders(t, map[string]map[string]string{"annex": {"queries.memql": queriesFile(all...)}})
	e := gatedQueriesEngine(t)
	seedPrincipal(t, e, "porter", auth.RoleWriter)
	seedAuthorityFixture(t, e, "v1:frontdesk:room", "room-guest", map[string]any{"keeperId": userRef("guest"), "name": "blue"})
	seedAuthorityFixture(t, e, "v1:identity:authSession", "session-guest", map[string]any{
		"userId": userRef("guest"), "subject": userRef("guest"), "tokenHash": "hash-session-guest", "source": "oidc_cookie", "expiresAt": "2199-01-01T00:00:00Z",
	})

	server := auth.ContextWithInternalOrigin(context.Background())
	guest := ownSessionContext(t, context.Background(), "guest", auth.RoleReader)
	host := ownSessionContext(t, context.Background(), "host", auth.RoleAdmin)
	porter := ownSessionContext(t, context.Background(), "porter", auth.RoleWriter)
	for _, tc := range []struct {
		who       context.Context
		query     string
		want      []string
		refusedAs string
	}{
		// The concept's own tree, as before.
		{host, `query frontdesk.visitsAt(place: "hall")`, []string{"visit-guest", "visit-host", "visit-nobody"}, ""},
		{host, `query sessionsForSubjectAdmin(subject: "v1:identity:user:guest")`, []string{"session-guest"}, ""},
		{server, `query keyByHash(hash: "hash-guest")`, []string{"key-guest"}, ""},
		{server, `query visitById(visitId: "visit-guest")`, []string{"visit-guest"}, ""},
		// A rank that everybody has decides nothing there either.
		{guest, `query frontdesk.visitsForAnybody(place: "hall")`, []string{"visit-guest"}, ""},
		{host, `query frontdesk.visitsForAnybody(place: "hall")`, []string{"visit-host"}, ""},

		// Another tree: each reads what the rest of the tier shows its caller.
		{host, `query annex.visitsThere(place: "hall")`, []string{"visit-host"}, ""},
		{host, `query annex.visitsOfPerson(visitorId: "v1:identity:user:guest")`, nil, ""},
		{host, `query annex.visitsOfPerson(visitorId: "v1:identity:user:host")`, []string{"visit-host"}, ""},
		{host, `query annex.myVisitsThere(place: "hall")`, []string{"visit-host"}, ""},
		{host, `query annex.myVisitsOrThere(place: "hall")`, []string{"visit-host"}, ""},
		{host, `query annex.myKeys()`, nil, ""},
		{host, `query annex.myself()`, []string{"host"}, ""},
		{host, `query annex.sessionsOfPerson(subject: "v1:identity:user:guest")`, nil, ""},
		{host, `query annex.roomsCalled(name: "blue")`, []string{"room-guest"}, ""},
		{porter, `query annex.roomsCalledSo(name: "blue")`, nil, ""},
		{server, `query annex.keyAt(hash: "hash-guest")`, nil, ""},
		{server, `query annex.visitAt(visitId: "visit-guest")`, nil, "carries no caller identity"},
		{auth.ContextWithInternalOrigin(host), `query annex.visitAt(visitId: "visit-guest")`, nil, ""},
		{auth.ContextWithInternalOrigin(guest), `query annex.visitAt(visitId: "visit-guest")`, []string{"visit-guest"}, ""},
		// Its statement still decides who may call it.
		{porter, `query annex.visitsThere(place: "hall")`, nil, "admin"},
		{host, `query annex.keyAt(hash: "hash-guest")`, nil, "server-only"},
	} {
		got, err := gatedRoots(e, tc.who, tc.query)
		if tc.refusedAs != "" {
			require.ErrorContains(t, err, tc.refusedAs, tc.query)
			continue
		}
		require.NoError(t, err, tc.query)
		require.ElementsMatch(t, tc.want, got, tc.query)
	}

	res, err := e.Execute(host, `count(query annex.visitsThere(place: "hall"))`)
	require.NoError(t, err)
	counted, _ := res.OutputPayload().(map[string]any)
	require.Equal(t, int64(1), counted["count"])
}
