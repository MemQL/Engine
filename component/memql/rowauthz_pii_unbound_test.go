package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// rowauthz_pii_unbound_test.go -- unbound-read PII admission.
//
// The hole: a generic keyset browse over v1:identity:user, which any client
// may issue, would return every user row -- eight @pii fields included -- to
// any authenticated caller whatever their role, because the concept declares
// no `@rowAuthz` tier and an undeclared concept is admitted unconditionally.
//
// A `reader` must not read another user's row through the GENERIC browse,
// not only through the named reads. The rest of this file exists so that
// rule cannot hold for the wrong reason -- a browse that is accidentally
// bound, a gate that also breaks the named reads, or a cache that serves an
// admin's page to a reader.

// loadConcepts makes the unified concept registry available. Every test
// here resolves @pii and @rowAuthz off the LOADED concept rather than a
// hand-built fixture, so a change to the .memql source moves the tests.
func loadConcepts(t *testing.T) {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
}

func piiActorCtx(userId string, role auth.Role) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   role,
	})
}

// The generic browse really is UNBOUND.
//
// Everything above rests on it. If the generic browse's query string ever
// resolved a declared binding, the gate would silently stop applying and
// every test here would still pass. Parse the exact string a client sends
// and assert the plan carries no binding.
func TestGenericBrowseOverUserIsStamped(t *testing.T) {
	loadConcepts(t)

	e := &MemQLEngine{initialized: true, functions: newFunctionRegistry()}

	// The string a generic browse sends.
	const browse = `sort(paginate(concept==v1:identity:user, 200), "createdAt", "asc")`

	plan, err := e.parseWithFunctions(browse, e.functions)
	if err != nil {
		t.Fatalf("parse the generic browse string: %v", err)
	}
	if strings.TrimSpace(plan.BoundConcept) != "" {
		t.Fatalf(`the generic browse resolves a declared binding (%q).

If that is deliberate, this gate does not apply to it -- filter
injection does, and enforceRowAuthzOnPlan would AND the concept's tier
into the browse instead. Re-derive which mechanism guards the browse
before assuming it is guarded.`, plan.BoundConcept)
	}
	if !planIsUnbound(plan) {
		t.Fatal("planIsUnbound disagrees with plan.BoundConcept; the cache key and the row gate " +
			"would then disagree about which reads are unbound")
	}
}

// The cache cannot serve one caller's browse page to another.
//
// The row gate drops rows per caller, so an unbound read is
// actor-dependent. Neither of the other cache-key conditions catches it:
// an unbound plan never sets RowAuthzInjected, and the raw browse string
// references no actor. Without the boundness term an admin's full user
// list would be cached and handed to the next reader -- the hole the gate
// closes, reopened one layer up.
func TestUnboundPlansAreActorKeyedInTheCache(t *testing.T) {
	loadConcepts(t)

	e := &MemQLEngine{initialized: true, functions: newFunctionRegistry()}
	const browse = `sort(paginate(concept==v1:identity:user, 200), "createdAt", "asc")`

	plan, err := e.parseWithFunctions(browse, e.functions)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	admin := e.planCacheSignature(piiActorCtx("operator", auth.RoleAdmin), plan)
	reader := e.planCacheSignature(piiActorCtx("bob", auth.RoleReader), plan)

	if admin == reader {
		t.Fatalf(`the generic browse produces ONE cache signature for an admin and a reader:

  %q

The row gate drops rows per caller, so the cached result is the FIRST
caller's view. An admin browsing v1:identity:user would populate the
entry and a reader would then be served every user row from cache,
bypassing the gate entirely.`, admin)
	}
	if !strings.Contains(admin, "actor:operator|") {
		t.Fatalf("unbound plan signature is not actor-keyed: %q", admin)
	}
}
