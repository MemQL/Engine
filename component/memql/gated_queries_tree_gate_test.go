package memql

// gated_queries_tree_gate_test.go -- a gate opens a concept for the queries of the
// concept's own tree alone (rowauthz_gated_queries.go). It needs no database: it reads
// declarations, and starts an engine over none.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// deskRooms adds a concept to the front desk whose rows an administrator reads by the
// tier, besides leaving them to its queries.
const deskRooms = `/// A room somebody keeps.
@serverWritten
@rowAuthz(owner="keeperId", rankFloor="admin", gatedQueries)
@belongsTo(cluster)
concept room {
  keeperId string
  name     string!
}
`

// elsewhereQueries are queries over the front desk's concepts, and over the engine's,
// that another domain brings. kind is the concept that a query would open with its gate,
// or "" where it opens none.
var elsewhereQueries = func() []struct{ name, body, kind string } {
	var out []struct{ name, body, kind string }
	add := func(kind, gate, bound, name, args, filter string) {
		if gate != "" {
			gate += "\n"
		}
		if args != "" {
			args = "  args { " + args + " }\n"
		}
		out = append(out, struct{ name, body, kind string }{name, fmt.Sprintf("/// %s.\n%squery %s %s {\n%s  filter row => %s\n}\n\n", name, gate, bound, name, args, filter), kind})
	}
	const (
		admins   = `@requiresRank("admin")`
		managers = `@requiresCapability("update", "principal")`
		place    = "place string!"
		person   = "visitorId string!"
		session  = "v1:identity:authSession"
	)
	// Each form of a gate, over a concept that nobody reads otherwise and over one
	// that shows each person their own.
	add(gatedKey, "@serverOnly", "key", "keyAt", "hash string!", "row.hash == args.hash")
	add(gatedVisit, "@serverOnly", "visit", "visitAt", "visitId string!", "row.id == args.visitId")
	add(gatedVisit, admins, "visit", "visitsThere", place, "row.place == args.place")
	add(gatedVisit, managers, "visit", "visitsOfPerson", person, "row.visitorId == args.visitorId")
	add(session, admins, "authSession", "sessionsOfPerson", "subject string!", "row.subject == args.subject")
	// The person's own, by the filter: their gate gives them nothing more.
	add("", admins+"\n@actor", "visit", "myVisitsThere", place, "row.visitorId == actor.userId && row.place == args.place")
	add("", admins+"\n@actor", "user", "myself", "", "row.id == actor.userId")
	add(gatedVisit, admins+"\n@actor", "visit", "myVisitsOrThere", place, "row.visitorId == actor.userId || row.place == args.place")
	add(gatedKey, admins+"\n@actor", "key", "myKeys", "", "row.visitorId == actor.userId")
	// Whoever may call it reads every row by the tier, or not.
	add("", admins, "room", "roomsCalled", "name string!", "row.name == args.name")
	add("v1:frontdesk:room", `@requiresRank("writer")`, "room", "roomsCalledSo", "name string!", "row.name == args.name")
	// It states nothing, or a rank that everybody has, or its concept leaves nothing to
	// a gate.
	add("", "", "visit", "visitsAnywhere", place, "row.place == args.place")
	add("", `@requiresRank("viewer")`, "visit", "visitsForAnybody", place, "row.place == args.place")
	add("", `@requiresRank("reader")`, "visit", "visitsForReaders", place, "row.place == args.place")
	add("", admins, "receipt", "receiptsOver", "total string!", "row.total == args.total")
	add("", admins, "line", "linesAbout", "visitId string!", "row.visitId == args.visitId")
	return out
}()

// queriesFile is a file with some of these queries, and what it imports for them.
func queriesFile(names ...string) string {
	body := ""
	for _, q := range elsewhereQueries {
		if slices.Contains(names, q.name) {
			body += q.body
		}
	}
	return "use frontdesk.concepts.{ key, line, receipt, room, visit }\nuse identity.concepts.{ authSession, user }\n\n" + body
}

func frontdeskBundle() map[string]string {
	return map[string]string{"concepts.memql": gatedQueriesConcepts, "rooms.memql": deskRooms, "queries.memql": gatedQueriesQueries}
}

// In a program, a query that would open a concept of another tree is refused, and the
// refusal says where it belongs. One that opens nothing is not.
func TestAGateOpensAConceptForItsOwnTreeAlone(t *testing.T) {
	authtest.RolesDecide(t)
	registerPack(t, gatedQueriesDomain, frontdeskBundle())
	_, err, lines := startOverTree(t)
	require.NoError(t, err)
	require.Empty(t, lines)

	for _, q := range elsewhereQueries {
		t.Run(q.name, func(t *testing.T) {
			registerPack(t, "annex", map[string]string{"queries.memql": queriesFile(q.name)})
			_, err, _ := startOverTree(t)
			if q.kind == "" {
				require.NoError(t, err)
				return
			}
			kind, getErr := concept.Get(q.kind)
			require.NoError(t, getErr)
			for _, says := range []string{"1 skipped construct(s)", RuleGatedElsewhere, "annex." + q.name, "in annex/queries.memql", q.kind, "Declare the query beside it, where " + kind.DeclaredIn + " is"} {
				require.ErrorContains(t, err, says)
			}
			require.False(t, startedAllTheSame(t, q.name).RowAuthzGated)
		})
	}
}

// startedAllTheSame is the plan of a call of a query on a node an operator starts
// although its tree is refused.
func startedAllTheSame(t *testing.T, name string) *QueryPlan {
	t.Helper()
	t.Setenv(AllowSkipsEnvVar, "1")
	engine, err, _ := startOverTree(t)
	require.NoError(t, err)
	return serversPlan(t, engine, name)
}

// serversPlan is the plan of a call of a query by its bare name, with a text for each
// argument, by the server's own code, which may call every one.
func serversPlan(t *testing.T, engine *MemQLEngine, name string) *QueryPlan {
	t.Helper()
	fn, err := engine.functions.Get(name)
	require.NoError(t, err)
	var given []string
	if fn.ArgsSchema != nil {
		for _, arg := range fn.ArgsSchema.Fields {
			given = append(given, arg.Name+`: "x"`)
		}
	}
	plan, err := engine.parseWithFunctionsOrigin("query "+fn.Name+"("+strings.Join(given, ", ")+")", engine.functions, auth.OriginInternal)
	require.NoError(t, err)
	return plan
}

// A tree is what is mounted under one directory, and the engine's domains are one: a
// directory inside a domain is of its tree, and a pin or a name puts nothing in it.
func TestWhichQueriesAreOfAConceptsTree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		packs map[string]map[string]string
		query string
		gated bool
	}{
		{"beside it", map[string]map[string]string{gatedQueriesDomain: {"annex.memql": queriesFile("visitsThere")}}, "frontdesk.visitsThere", true},
		{"in a directory inside its domain", map[string]map[string]string{gatedQueriesDomain: {"annex/queries.memql": queriesFile("visitsThere")}}, "frontdesk/annex.visitsThere", true},
		{"in a domain that is pinned to it", map[string]map[string]string{"annex": {"namespace.pin": gatedQueriesDomain, "queries.memql": queriesFile("visitsThere")}}, "annex.visitsThere", false},
		{"in a directory of its name elsewhere", map[string]map[string]string{"annex": {"frontdesk/queries.memql": queriesFile("visitsThere")}}, "annex/frontdesk.visitsThere", false},
		{"in a domain named like a version", map[string]map[string]string{"v1": {"frontdesk/queries.memql": queriesFile("visitsThere")}}, "frontdesk.visitsThere", false},
		{"in a domain named like the engine's inside", map[string]map[string]string{"v1": {"identity/queries.memql": queriesFile("sessionsOfPerson")}}, "identity.sessionsOfPerson", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packs := map[string]map[string]string{gatedQueriesDomain: frontdeskBundle()}
			for domain, files := range tc.packs {
				if packs[domain] == nil {
					packs[domain] = map[string]string{}
				}
				for name, body := range files {
					packs[domain][name] = body
				}
			}
			for domain, files := range packs {
				registerPack(t, domain, files)
			}
			_, err, _ := startOverTree(t)
			if tc.gated {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, RuleGatedElsewhere)
			}
			require.Equal(t, tc.gated, startedAllTheSame(t, tc.query).RowAuthzGated)
		})
	}

	// One domain of the engine reads another's by a gate, and this tree does.
	_, err, _ := startOverTree(t)
	require.NoError(t, err)
	fn, err := loadedTreeRegistry(t).Get("accounts.invitationsForAccount")
	require.NoError(t, err)
	invitation, err := concept.Get(fn.BoundConcept)
	require.NoError(t, err)
	require.Equal(t, "identity/concepts.memql", invitation.DeclaredIn)
	require.True(t, decidedByItsGate(fn, invitation))
}

// A rank that everybody has decides nothing, so it opens no concept, in its own tree
// either.
func TestARankThatEverybodyHasIsNoGate(t *testing.T) {
	authtest.RolesDecide(t)
	desk := frontdeskBundle()
	desk["lobby.memql"] = queriesFile("visitsThere", "visitsAnywhere", "visitsForAnybody", "visitsForReaders")
	registerPack(t, gatedQueriesDomain, desk)
	engine, err, lines := startOverTree(t)
	require.NoError(t, err)
	require.Empty(t, lines)
	for name, gated := range map[string]bool{"visitsThere": true, "visitsAnywhere": false, "visitsForAnybody": false, "visitsForReaders": false} {
		require.Equal(t, gated, serversPlan(t, engine, "frontdesk."+name).RowAuthzGated, name)
	}
}

// A bundle in MEMQL_DSL_PATH was not built with the node it meets: the node starts with
// it, and says once which of its queries open nothing with their gate. A bundle's own
// queries open its own concepts.
func TestAMountedQueryOpensNoConceptOfAnotherTree(t *testing.T) {
	authtest.RolesDecide(t)
	var all, want []string
	for _, q := range elsewhereQueries {
		all = append(all, q.name)
		if q.kind != "" {
			want = append(want, "annex."+q.name+" in annex/queries.memql")
		}
	}
	slices.Sort(want)
	queries := map[string]map[string]string{"annex": {"queries.memql": queriesFile(all...)}}
	holds := func(t *testing.T) {
		t.Helper()
		engine, err, lines := startOverTree(t)
		require.NoError(t, err)
		require.Len(t, lines, 1, strings.Join(lines, "\n"))
		for _, says := range []string{`queries="` + strings.Join(want, ", ") + `"`, fmt.Sprintf("count=%d", len(want)), "MEMQL_DSL_PATH"} {
			require.Contains(t, lines[0], says)
		}
		for _, q := range elsewhereQueries {
			require.False(t, serversPlan(t, engine, "annex."+q.name).RowAuthzGated, q.name)
		}
		require.True(t, serversPlan(t, engine, "frontdesk.visitsAt").RowAuthzGated)
	}
	t.Run("a program's", func(t *testing.T) {
		registerPack(t, gatedQueriesDomain, frontdeskBundle())
		mountFolders(t, queries)
		holds(t)
	})
	t.Run("another bundle's", func(t *testing.T) {
		queries := map[string]map[string]string{"annex": queries["annex"], gatedQueriesDomain: frontdeskBundle()}
		mountFolders(t, queries)
		holds(t)
	})
	// Its name may read like one of the engine's own. The file says whose it is.
	t.Run("the engine's, by a name like one of its own", func(t *testing.T) {
		registerPack(t, gatedQueriesDomain, frontdeskBundle())
		mountFolders(t, map[string]map[string]string{"v1": {"identity/queries.memql": queriesFile("sessionsOfPerson")}})
		_, err, lines := startOverTree(t)
		require.NoError(t, err)
		require.Len(t, lines, 1, strings.Join(lines, "\n"))
		require.Contains(t, lines[0], `queries="identity.sessionsOfPerson in v1/identity/queries.memql"`)
	})
}
