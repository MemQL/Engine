package app

import (
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// A SIGN-IN NODE DOES NOT START WITH AN ASSISTANT AMONG THE ORDINARY CLIENTS, nor
// with one that is an ordinary client as well. A node of a release that knows no
// labels may run beside it on the same settings, and would take the assistant for
// an ordinary client. component/identity/assistant_test.go has every list that is
// refused; here the node stops at them, before it serves anybody.
func TestASignInNodeDoesNotStartWithAnAssistantAmongTheOrdinaryClients(t *testing.T) {
	keepProcessState(t)
	concept.ReplaceAll(nil)
	_, _, err := memql.LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)

	type refusal string
	start := func(t *testing.T, enabled string, lists map[string]string) (why string) {
		t.Helper()
		t.Setenv("MEMQL_IDENTITY_ENABLED", enabled)
		t.Setenv("MEMQL_ASSISTANT_DOOR_URL", helperDoor)
		for _, setting := range []string{"MEMQL_IDENTITY_REGISTERED_CLIENTS", "MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS", "MEMQL_ASSISTANT_CLIENTS"} {
			t.Setenv(setting, lists[setting])
		}
		a := newApp(discardLogger(), "test", Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			panic(refusal(msg + " " + fmt.Sprint(args...)))
		}})
		a.engine, err = memql.New(nil)
		require.NoError(t, err)
		require.NoError(t, a.engine.Init(concept.DefaultRegistry()))
		defer func() {
			switch stop := recover().(type) {
			case nil:
			case refusal:
				why = string(stop)
			default:
				panic(stop)
			}
		}()
		a.integrationsIdentity()
		return ""
	}

	const ordinary = `{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"]}`
	for _, setting := range []string{"MEMQL_IDENTITY_REGISTERED_CLIENTS", "MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS"} {
		t.Run(setting, func(t *testing.T) {
			require.Contains(t, start(t, "true", map[string]string{setting: "[" + helperClient + "]"}),
				setting+`: client "https://assistant.example/client.json" has the assistant label "helper"`)
			require.Contains(t, start(t, "true", map[string]string{setting: "[" + ordinary + "]", "MEMQL_ASSISTANT_CLIENTS": "[" + helperClient + "]"}),
				setting+`: client "https://assistant.example/client.json" is an assistant in MEMQL_ASSISTANT_CLIENTS`)
		})
	}
	// In its own setting it is accepted. With the service off the phase ends once
	// the settings are read.
	require.Empty(t, start(t, "false", map[string]string{"MEMQL_ASSISTANT_CLIENTS": "[" + helperClient + "]",
		"MEMQL_IDENTITY_REGISTERED_CLIENTS": `[{"clientId":"example-client","redirectURIs":["` + nodesRedirectURI + `"]}]`}))
}
