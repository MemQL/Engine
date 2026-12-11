package memql

// server_only_mutation_resolve_test.go
//
// `updateUser` is a @serverOnly MUTATION, and mutations do not reach the gate
// the queries reach: queries expand through
// functionValidator.expandFunctionCall, mutations dispatch through
// (*MemQLEngine).executeMutationFunctionCall. engine.go says so where the check
// lives -- "Mutations and logic dispatch here rather than through the query
// expansion path, so the gate is repeated at each entry point ... a single
// check in one of the three would leave the other two open."
//
// So server_only_resolve_test.go, which covers the authored @serverOnly
// QUERIES, structurally cannot cover this one. Adding "updateUser" to its map
// does not work: expandFunctionCall rejects mutations at function_validator.go
// before it ever reaches the @serverOnly check, with `function "updateUser" is
// a mutation and cannot be used inside query expressions` -- an error that does
// not contain "server-only", so that test reads it as NOT refused whether the
// gate works or not.
//
// server_only_gate_test.go exercises the mutation dispatch gate against a
// synthetic fixture (`mk("mutation")`, name "secret"). This file exercises it
// against the authored construct, at the point that actually refuses it, so an
// annotation-to-loader divergence for mutations cannot pass green.
//
// No database: the assertion is about which error comes back from the gate, and
// the gate runs before anything touches storage.

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// TestServerOnlyMutationRefusesClientOrigin proves the gate is live against the
// REAL authored mutation, at the real dispatch point, and that it discriminates
// rather than refusing everything.
//
// Failing-first: remove @serverOnly from `mutation user updateUser` in
// dsl/identity/mutations.memql and the client-origin case stops being refused.
func TestServerOnlyMutationRefusesClientOrigin(t *testing.T) {
	fns, _ := loadRealTree(t)
	e := &MemQLEngine{}

	// Every construct this test names must actually be in the tree, asserted
	// UP FRONT rather than inside a subtest. Without it a RENAMED construct
	// returns `function "X" not found`, which does not contain "server-only" --
	// so the control subtest below would pass while guarding nothing.
	// resolveAuthored in server_only_resolve_test.go does the same check for
	// the same reason.
	//
	// Hoisted out of the subtests deliberately: t.Fatalf on the parent's *T from
	// inside a subtest goroutine does not reliably stop the run.
	for _, name := range []string{"updateUser", "cancelScheduledDeletion"} {
		if fn, err := fns.Get(name); err != nil || fn == nil {
			t.Fatalf("construct %q is not in the loaded tree (%v) -- if it was renamed, move "+
				"this guard with it rather than letting the assertion pass vacuously", name, err)
		}
	}

	call := func(name string) *FunctionCallExpression {
		return &FunctionCallExpression{
			Name: name,
			Args: map[string]any{
				"userId":  "v1:identity:user:someone",
				"payload": map[string]any{"displayName": "someone"},
			},
		}
	}

	// serverOnly reports whether the gate -- and not some later, unrelated
	// failure -- is what stopped the call. Matching on the message rather than
	// on err != nil matters: these calls DO fail afterwards (no concept
	// registry, no database), and treating that as a refusal would make this
	// test pass for the wrong reason.
	serverOnly := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "server-only")
	}

	t.Run("client origin is refused", func(t *testing.T) {
		_, err := e.executeMutationFunctionCall(context.Background(), call("updateUser"), fns)
		if !serverOnly(err) {
			t.Errorf("updateUser was NOT refused at client origin (err=%v).\n"+
				"@serverOnly is the only thing standing between a wire caller and "+
				"`update { id: args.userId; args.payload }` on the row that holds "+
				"v1:identity:user.role -- i.e. naming any user and any role. Do not remove "+
				"the annotation without another guard on that write in its place.", err)
		}
	})

	t.Run("internal origin passes the gate", func(t *testing.T) {
		ctx := auth.ContextWithInternalOrigin(context.Background())
		_, err := e.executeMutationFunctionCall(ctx, call("updateUser"), fns)
		if serverOnly(err) {
			t.Errorf("updateUser was refused at INTERNAL origin: %v\n"+
				"This is the half that breaks the engine rather than securing it: its "+
				"server-side callers -- the identity admin handlers and role testing's "+
				"persona rename -- each stamp an internal origin precisely so this call "+
				"keeps working.", err)
		}
	})

	t.Run("a non-serverOnly mutation is not refused", func(t *testing.T) {
		// The control. Without it, a gate that refused EVERY mutation would
		// satisfy the first subtest and look correct. cancelScheduledDeletion has
		// updateUser's shape -- a caller-supplied userId naming the user row --
		// and no @serverOnly.
		_, err := e.executeMutationFunctionCall(context.Background(), call("cancelScheduledDeletion"), fns)
		if serverOnly(err) {
			t.Errorf("cancelScheduledDeletion carries no @serverOnly but was refused as server-only: %v\n"+
				"The gate is over-firing -- it should key on the construct's own flag.", err)
		}
	})
}

// TestServerOnlyCORSGrantMutationRefusesClientOrigin is the same gate over
// another @serverOnly mutation, `setOAuthClientCORSOrigins`.
//
// It gets its own test rather than a row in the loop above because the STAKES
// are a different sentence, and the sentence is the reason the annotation is
// there: the field this mutation writes decides which browser origins may make
// cookie-bearing requests to identity's auth endpoints and read the responses.
// The row it writes to is created by an UNAUTHENTICATED stranger at POST
// /register. So if a wire caller reaches this mutation, the owner/admin gate in
// front of its one caller is decorative and any authenticated writer can grant
// their own origin credentialed access.
//
// An annotation the loader reads but the dispatch path ignores is not a gate,
// which is why this test calls the dispatch path.
func TestServerOnlyCORSGrantMutationRefusesClientOrigin(t *testing.T) {
	fns, _ := loadRealTree(t)
	e := &MemQLEngine{}

	const name = "setOAuthClientCORSOrigins"
	if fn, err := fns.Get(name); err != nil || fn == nil {
		t.Fatalf("construct %q is not in the loaded tree (%v) -- a renamed construct returns "+
			"`function not found`, which does not contain \"server-only\", so the internal-origin "+
			"subtest below would pass while guarding nothing", name, err)
	}

	call := &FunctionCallExpression{
		Name: name,
		Args: map[string]any{
			"clientId":        "client_selfregistered",
			"corsOriginsJSON": `["https://evil.example"]`,
		},
	}
	serverOnly := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "server-only")
	}

	t.Run("client origin is refused", func(t *testing.T) {
		_, err := e.executeMutationFunctionCall(context.Background(), call, fns)
		if !serverOnly(err) {
			t.Errorf("%s was NOT refused at client origin (err=%v).\n"+
				"This mutation takes a caller-supplied client id AND a caller-supplied origin "+
				"list, and v1:identity:oauthClient declares no @rowAuthz tier and has no owning "+
				"user to scope against. Origin is the only boundary there is.", name, err)
		}
	})

	t.Run("internal origin passes the gate", func(t *testing.T) {
		ctx := auth.ContextWithInternalOrigin(context.Background())
		_, err := e.executeMutationFunctionCall(ctx, call, fns)
		if serverOnly(err) {
			t.Errorf("%s was refused at INTERNAL origin: %v\n"+
				"This is the half that breaks the feature rather than securing it: the "+
				"identity admin handler is the one server-side caller and it stamps an "+
				"internal origin, downstream of its owner/admin gate, precisely so this call "+
				"keeps working.", name, err)
		}
	})
}
