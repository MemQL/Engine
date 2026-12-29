package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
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

// The first start of an empty instance where places decide: its rows are seeded, and the one
// who claims it is its Owner, the only one.
func TestAnEmptyInstanceStartsWherePlacesDecide(t *testing.T) {
	keepProcessState(t)
	standings := auth.InstalledStandingSource()
	t.Cleanup(func() { auth.SetStandingSource(standings) })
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
