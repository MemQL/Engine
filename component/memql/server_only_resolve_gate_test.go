package memql

import (
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// loadRealTree builds an engine whose registry holds the ACTUAL dsl/ tree, so
// these tests exercise the authored constructs rather than fixtures.
func loadRealTree(t *testing.T) (*FunctionRegistry, *SpecRegistry) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := LoadUnifiedConcepts(logger); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	registry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(logger, registry, memoryNodes.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	specs := newSpecRegistry()
	if _, err := LoadUnifiedSpecs(logger, specs); err != nil {
		t.Fatalf("LoadUnifiedSpecs: %v", err)
	}
	return registry, specs
}

// resolveAuthored expands the named construct through the same frame a real
// query goes through (functionValidator.expandFunctionCall), at the given
// origin. It deliberately avoids the engine's Execute path, which needs a
// database -- the defect this catches lives in expansion, not in execution.
func resolveAuthored(t *testing.T, fns *FunctionRegistry, specs *SpecRegistry, name string, origin auth.CallOrigin, args map[string]any) error {
	t.Helper()
	fn, err := fns.Get(name)
	if err != nil || fn == nil {
		t.Fatalf("construct %q not in the loaded tree: %v", name, err)
	}
	v := newFunctionValidatorWithOrigin(fns.LookupIndex(), specs, origin)
	_, err = v.expandFunctionCall(&FunctionCallExpression{Name: name, Args: args})
	return err
}

// userIdArg is the required arg most constructs under test declare.
func userIdArg() map[string]any {
	return map[string]any{"userId": "v1:identity:user:someone"}
}

// emailArg is the required arg of the reads that key on the address, not an id.
func emailArg() map[string]any {
	return map[string]any{"primaryEmail": "someone@example.com"}
}

// argsFor returns the call args for a construct under test. The sweeps and
// searchUsers declare NO required args -- which is what makes them dangerous
// on the wire, since a call with nothing returns every row they reach -- so
// they take an empty map rather than userIdArg(), whose `userId` they do not
// declare.
func argsFor(name string) map[string]any {
	switch name {
	case "userByEmail", "usersByEmailIncludingInactive":
		return emailArg()
	case "searchUsers", "activeUsers", "usersInDeletionCooldown", "usersScheduledForDeletion",
		"accountsForGroupSweep", "archivedAccountsForGroupSweep":
		return map[string]any{}
	default:
		return userIdArg()
	}
}

// TestAuthoredQueriesResolve resolves the authored user reads through the
// expansion a real call goes through.
//
// A filter can carry a call that nothing resolves -- a gate spelled in a call
// form the expander does not know, a misspelled spec. The tree still loads,
// and an audit that matches gate names textually, without evaluating the
// predicate, reports the construct as correctly gated while every invocation
// fails for every caller, admins included.
//
// A lexical gate cannot tell a working predicate from an unresolvable one.
// Something has to resolve it.
func TestAuthoredQueriesResolve(t *testing.T) {
	fns, specs := loadRealTree(t)

	for _, name := range []string{
		"userById", "userByIdSystem", "userByIdIncludingInactive", "userDisplayById", "currentUser",
		"userByEmail", "usersByEmailIncludingInactive",
		// A call in any of these filters that does not resolve refuses every
		// caller, admins included.
		"searchUsers", "activeUsers", "usersInDeletionCooldown", "usersScheduledForDeletion",
	} {
		// Internal origin, so @serverOnly is not what fails here and any
		// error is a genuine resolution problem.
		if err := resolveAuthored(t, fns, specs, name, auth.OriginInternal, argsFor(name)); err != nil {
			t.Errorf("%s did not resolve: %v", name, err)
		}
	}
}

// TestServerOnlyQueriesRefuseClientOrigin proves the gate is live against the
// REAL authored constructs, not just a fixture -- and that it refuses by name.
func TestServerOnlyQueriesRefuseClientOrigin(t *testing.T) {
	fns, specs := loadRealTree(t)

	for name, wantRefused := range map[string]bool{
		"userByIdSystem":            true,
		"userByIdIncludingInactive": true,
		// A sweep whose reads span every owner, so caller-scoping is not
		// merely inconvenient but wrong: @serverOnly is its gate.
		"accountsForGroupSweep":         true,
		"archivedAccountsForGroupSweep": true,
		"userByEmail":                   true,
		"usersByEmailIncludingInactive": true,
		// All three project userFull -- every @pii field plus the cluster-wide
		// auth role -- and all three take only optional args, so without the
		// gate a bare client call would return every matching user.
		"activeUsers":               true,
		"usersInDeletionCooldown":   true,
		"usersScheduledForDeletion": true,
		// The client-callable siblings must still resolve.
		"userDisplayById": false,
		"currentUser":     false,
		"userById":        false, // admin-gated, but reachable from the wire
		// searchUsers is gated by ROLE, not by origin, because unlike its
		// siblings it is meant to be called by clients. It must therefore
		// still RESOLVE from the wire -- its capability is checked against the
		// caller when the call runs, not at expansion.
		"searchUsers": false,
	} {
		err := resolveAuthored(t, fns, specs, name, auth.OriginClient, argsFor(name))
		refused := err != nil && strings.Contains(err.Error(), "server-only")
		if refused != wantRefused {
			t.Errorf("%s: refused=%v want %v (err=%v)", name, refused, wantRefused, err)
		}
	}
}

// TestServerOnlyQueriesPassInternalOrigin is the other half: the server-side
// callers must keep working, which is the entire reason @serverOnly exists
// rather than @disabled.
func TestServerOnlyQueriesPassInternalOrigin(t *testing.T) {
	fns, specs := loadRealTree(t)

	for _, name := range []string{
		"userByIdSystem", "userByIdIncludingInactive", "usersByEmailIncludingInactive", "accountsForGroupSweep", "archivedAccountsForGroupSweep",
		// These three have server-side callers that MUST keep working, the
		// two deletion sweeps among them. Gating them by origin is only
		// correct if internal origin still passes.
		"activeUsers", "usersInDeletionCooldown", "usersScheduledForDeletion",
	} {
		// Asserts on ANY error, not just a "server-only" one: gating on the
		// message would let an UNRESOLVABLE construct pass, which is the dead
		// gate this file exists to catch.
		if err := resolveAuthored(t, fns, specs, name, auth.OriginInternal, argsFor(name)); err != nil {
			t.Errorf("%s did not resolve from INTERNAL origin: %v -- this is the path "+
				"authentication and the sweeps depend on", name, err)
		}
	}
}
