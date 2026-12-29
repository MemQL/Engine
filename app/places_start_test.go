package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/memql"
)

// A node says once, as it starts, whether places decide, and does not start with a value of
// the setting that is none.
func TestANodeStartsWithAValueOfTheSettingThatIsOne(t *testing.T) {
	keepProcessState(t)
	for value, refused := range map[string]bool{"": false, "off": false, "off\n": false, "on": false, "true": true, "ON": true} {
		t.Setenv(auth.PlacesEnv, value)
		decide := strings.TrimSpace(value) != "off"
		undo := auth.SetPlacesDecide(decide)
		var said bytes.Buffer
		why := ""
		newApp(slog.New(slog.NewTextHandler(&said, nil)), "test", Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			why = msg + " " + fmt.Sprint(args...)
		}})
		undo()
		if refused {
			require.Contains(t, why, fmt.Sprintf(`MEMQL_PLACES is %q: it has to be empty, "off" or "on"`, value))
			continue
		}
		require.Empty(t, why)
		require.Equal(t, 1, strings.Count(said.String(), auth.PlacesEnv), said.String())
		require.Contains(t, said.String(), fmt.Sprintf("placesDecide=%t", decide))
	}
}

// So it is with the setting that says whether the data of people who were removed is erased.
func TestANodeStartsWithAValueOfErasingThatIsOne(t *testing.T) {
	keepProcessState(t)
	for value, wants := range map[string]string{"": "erases=true", "on": "erases=true", "off": "erases=false", "no": ""} {
		t.Setenv(memql.ErasingEnv, value)
		var said bytes.Buffer
		why := ""
		newApp(slog.New(slog.NewTextHandler(&said, nil)), "test", Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			why = msg
		}})
		if wants == "" {
			require.Contains(t, why, `MEMQL_ERASE_REMOVED_PEOPLE is "no": it has to be empty, "off" or "on"`)
			continue
		}
		require.Empty(t, why)
		require.Contains(t, said.String(), wants)
	}
}

// The first start of an empty instance where places decide: its rows are seeded, and the one
// who claims it is its Owner, the only one.
func TestAnEmptyInstanceStartsWherePlacesDecide(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	mail := hostedInstance(t, "first start where places decide")
	t.Setenv(auth.PlacesEnv, "on")
	t.Cleanup(auth.SetPlacesDecide(true))
	addr := loopbackAddress(t)
	nodeEnv(t, "identity", addr)
	node, _ := startNodeLogging(t, ctx, "sign-in", buildSignInNode)
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+addr)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api := startNode(t, ctx, "API", buildAPINode)
	for _, n := range []*App{node, api} {
		require.NoError(t, n.engine.ReloadCapabilityCatalog(ctx))
	}
	waitForStartupRow(t, ctx, node.BunDB(), "v1:accounts:account", "self")
	var roles int
	require.NoError(t, node.BunDB().QueryRowContext(ctx, `SELECT count(DISTINCT payload->>'slug') FROM "MemoryNodes" WHERE concept = 'v1:rbac:role'`).Scan(&roles))
	require.Equal(t, 5, roles, "the roles are seeded")

	people := func() (rows []string) {
		require.NoError(t, node.BunDB().NewRaw(`SELECT (payload->>'role') || ' ' || coalesce(payload->>'place', '') FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = 'v1:identity:user' ORDER BY id, "createdAt" DESC) newest`).Scan(ctx, &rows))
		return rows
	}
	require.Empty(t, people())
	code := claimCode(t, mail)
	status, body := postToNode(t, addr, "/setup/claim", "", map[string]string{"code": code})
	require.Equal(t, http.StatusOK, status, string(body))
	var setup identityhttp.SetupResponse
	require.NoError(t, json.Unmarshal(body, &setup))
	passkey, handle := completeOwnerPasskey(t, addr, setup.BootstrapToken)
	require.Equal(t, []string{"owner "}, people())
	standing, err := api.engine.StandingOf(ctx, personKind+":"+string(handle))
	require.NoError(t, err)
	require.Equal(t, auth.Standing{Place: auth.PlaceOwner}, standing)
	passkeySignIn(t, ctx, addr, passkey, string(handle), "owner")
	status, _ = postToNode(t, addr, "/setup/claim", "", map[string]string{"code": code})
	require.NotEqual(t, http.StatusOK, status)
	require.Equal(t, []string{"owner "}, people())
}

// isAManager makes somebody a manager, as the server writes it.
func isAManager(t *testing.T, a *App, user string) {
	t.Helper()
	testMutation(t, a.engine, standingWriter(), "identity.updateUser", map[string]any{"userId": user, "payload": map[string]any{"place": "manager"}})
}

// PEOPLE FROM BEFORE GO BY THEIR PLACE once places decide: their rows have a title and no
// place, and they sign in as they did. The Owner is the Owner, somebody made a manager is one,
// and everybody else is a member with nothing ticked, whatever their title was. The calls about
// places and permissions answer each as their place says, over the stream and over HTTP.
func TestPeopleFromBeforeAreAnsweredByTheirPlace(t *testing.T) {
	n := startRuleNode(t)
	before := auth.SetPlacesDecide(false)
	users := map[string]string{"owner": n.owner.user} // the node has one, whose row is from before too
	for _, title := range []string{"developer", "admin", "writer", "reader", "manager"} {
		users[title] = n.person(t, strings.Replace(title, "manager", "viewer", 1))
	}
	before()
	isAManager(t, n.app, users["manager"])
	var team []*rulePerson
	for title, user := range users {
		team = append(team, n.connect(t, title, user))
	}
	owner := team[slices.IndexFunc(team, func(p *rulePerson) bool { return p.role == "owner" })]
	inCharge := []string{"owner", "manager"}

	for _, call := range []struct {
		statement string
		whom      []string // nil: everybody
	}{
		{"builtin teamPeople()", nil},
		{"builtin myPermissions()", nil},
		{"builtin permissionsOffered()", inCharge},
		{"builtin rolesList()", inCharge},
		{fmt.Sprintf("builtin personPermissions(userId: %q)", users["reader"]), inCharge},
		{fmt.Sprintf("builtin personPermissionsCheck(userId: %q, permissions: [])", users["reader"]), inCharge},
		{fmt.Sprintf("builtin personPermissionsSet(userId: %q, permissions: [], revision: %q)", users["reader"], owner.oneRow(t, fmt.Sprintf("builtin personPermissions(userId: %q)", users["reader"]))["rolesRevision"]), inCharge},
		{"query recentAuthActivity()", inCharge},
	} {
		for _, p := range team {
			for _, answer := range p.everyRoute(t, call.statement) {
				said := fmt.Sprintf("%s, as the %s over %s: %s%s", call.statement, p.who(), answer.route, answer.text, answer.refused)
				if call.whom == nil || slices.Contains(call.whom, p.who()) {
					require.Empty(t, answer.refused, said)
					require.NotContains(t, answer.text, `"ok":false`, said)
				} else {
					require.NotEmpty(t, answer.refused, said)
				}
			}
		}
	}
	for _, p := range team {
		place := "member"
		if slices.Contains(inCharge, p.who()) {
			place = p.who()
		}
		mine := p.oneRow(t, "builtin myPermissions()")
		require.Equal(t, place, mine["place"], p.who())
		if place == "member" {
			require.Empty(t, mine["permissions"], p.who())
		}
	}
	told := owner.overTheStream(t, "builtin teamPeople()").text
	for title, user := range users {
		require.Contains(t, told, memql.BareShortId(user), "the %s is on the team", title)
	}

	// A badge makes nobody more than a member, the Owner's own too.
	terminal := n.someone(t, "reader")
	terminal.takesABadge(t, owner)
	require.Equal(t, "member", terminal.oneRow(t, "builtin myPermissions()")["place"])
	require.NotEmpty(t, terminal.overTheStream(t, "query recentAuthActivity()").refused)
}
