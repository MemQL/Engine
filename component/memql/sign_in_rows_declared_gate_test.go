package memql

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// TestSignInSessionsAndCodesAreDeclaredTheServersOwn holds the shipped tree to
// what a sign-in session and a one-time code are: rows the server alone writes,
// a code that it alone reads, and a session that its person reads too, and an
// administrator through one list.
//
// The tier leaves a query that states who may call it to that statement, so a
// new construct over either kind decides for itself who gets the rows. It says
// so here as well.
func TestSignInSessionsAndCodesAreDeclaredTheServersOwn(t *testing.T) {
	registry := loadedTreeRegistry(t)
	const session, code = "v1:identity:authSession", "v1:identity:authCode"
	for name, tier := range map[string]string{
		session: `@rowAuthz(owner="userId", gatedQueries)`,
		code:    `@rowAuthz(gatedQueries)`,
	} {
		concept, err := memoryNodes.Get(name)
		require.NoError(t, err)
		require.True(t, concept.ServerWritten, "%s is not @serverWritten", name)
		require.NotNil(t, concept.RowAuthz, name)
		spelled, err := langparser.FormatRowAuthz(*concept.RowAuthz)
		require.NoError(t, err)
		require.Equal(t, tier, spelled, name)
	}

	// The constructs that are not the server's alone, and who may call them.
	const caller, administrators = "the caller, about themselves", "administrators"
	managesPeople := CapabilityRequirement{Verb: "update", Resource: "principal"}
	others := map[string]string{
		"authSessionsForSelf":                 caller,
		"authSessionsForSelfIncludingRevoked": caller,
		"sessionsForSubjectAdmin":             administrators,
	}
	var servers int
	for _, fn := range registry.List() {
		if fn == nil || (fn.BoundConcept != session && fn.BoundConcept != code) {
			continue
		}
		switch who := others[fn.Name]; {
		case fn.ServerOnly:
			servers++
			require.Empty(t, who, "%s is the server's alone", fn.Name)
		case fn.FunctionKind == "query" && who == caller:
			verdict, why := analyzeImplication(fn.Expr, rowAuthzDeclFor(fn.BoundConcept))
			require.Equal(t, verdictImplied, verdict, "%s: %s", fn.Name, why)
		case fn.FunctionKind == "query" && who == administrators:
			require.Equal(t, managesPeople, fn.RequiresCapability, fn.Name)
		default:
			t.Errorf("the %s %s over %s is not @serverOnly, and is none of the lists a person or an administrator has",
				fn.FunctionKind, fn.Name, fn.BoundConcept)
			continue
		}
		delete(others, fn.Name)
	}
	require.Empty(t, others, "the lists a person and an administrator have are gone")
	require.NotZero(t, servers)

	builtins := newFunctionRegistry()
	_, err := LoadUnifiedBuiltins(slog.New(slog.DiscardHandler), builtins)
	require.NoError(t, err)
	ending, err := builtins.Get("revokeUserSession")
	require.NoError(t, err)
	require.Equal(t, managesPeople, ending.RequiresCapability, "who ends a session of the administrators' list is who may ask for it")
}
