package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The per-row half of enforcement.
//
// Filter injection resolves the tier from the construct's declared
// binding, which a RAW query string does not have -- `handleExecuteQuery`
// hands the engine a client-supplied string with no construct behind it,
// and graph expansion reaches rows with no filter at all. This gate
// resolves the tier from the concept the ROW itself names, so no
// spelling of a filter can steer it.

// callerCtx is an authenticated caller with a concrete user id, the
// shape ensureAccess builds from verified claims.
func callerCtx(userId string) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.Role("writer"),
	})
}

// ownerRoleCtx is a caller the envelope resolves as cluster owner.
// (clusterOwnerCtx is taken by executor_actor_postfilter_db_test.go,
// which also carries a TokenInfo for its seeding mutations.)
func ownerRoleCtx(userId string) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleOwner,
	})
}

func rowOf(t *testing.T, conceptName, id string, payload map[string]any) memorynodes.MemoryNode {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return memorynodes.MemoryNode{ID: id, Concept: conceptName, Payload: raw}
}

// An UNDECLARED concept is untouched by the gate -- enforcement covers
// the declared population only.
func TestRowGateIgnoresUndeclaredConcepts(t *testing.T) {
	row := rowOf(t, "v1:identity:user", "v1:identity:user:u1", map[string]any{"email": "a@b.c"})
	if !admitRowAuthzNode(context.Background(), row) {
		t.Fatal("a row of an undeclared concept was denied; enforcement must not invent a tier")
	}
}

// The four tiers, at the predicate level, including the two the tree
// declares nowhere today.
//
// `public` injects NOTHING and must keep doing so -- that is the tier's
// entire meaning, and a public concept that started injecting a term
// would silently empty every unauthenticated read of it.
func TestPredicateRenderingPerTier(t *testing.T) {
	cases := []struct {
		name    string
		decl    *langparser.RowAuthzDecl
		want    string // canonicalExpression of the built predicate, "" == none
		wantErr string
	}{
		{
			name: "public injects nothing",
			decl: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic},
			want: "",
		},
		{
			name: "owned",
			decl: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"},
			want: `owneruserid==&{userId}`,
		},
		{
			name: "self-owned names the row id, not a payload property",
			decl: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: langparser.RowAuthzSelfOwnedField},
			want: `row.id==&{userId}`,
		},
		{
			name: "clusterOwner",
			decl: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner},
			want: `actor.isclusterowner==true`,
		},
		{
			name: "granted resolves to the declared spec",
			decl: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "spaceMember"},
			want: `spec(spaceMember)`,
		},
		{
			name:    "owned with no owner field refuses",
			decl:    &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned},
			wantErr: "names no owner field",
		},
		{
			name:    "granted with no spec refuses",
			decl:    &langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted},
			wantErr: "names no spec",
		},
		{
			name:    "unknown tier refuses",
			decl:    &langparser.RowAuthzDecl{Tier: langparser.RowAuthzTier("sudo")},
			wantErr: "unknown tier",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr, err := rowAuthzPredicateExpr(tc.decl)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("wanted a refusal containing %q, got predicate %v", tc.wantErr, expr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q does not mention %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want == "" {
				if expr != nil {
					t.Fatalf("the %s tier injected %s; it must inject nothing",
						tc.decl.Tier, canonicalExpression(expr))
				}
				return
			}
			if expr == nil {
				t.Fatalf("tier %s injected nothing, wanted %q", tc.decl.Tier, tc.want)
			}
			if got := strings.ToLower(canonicalExpression(expr)); got != strings.ToLower(tc.want) {
				t.Fatalf("predicate = %q, want %q", got, tc.want)
			}
		})
	}
}

// The predicate cache must hand out a COPY. rewriteFilterFieldRefs
// mutates the node it is given (bare `ownerUserId` becomes
// `payload.ownerUserId`), so a shared node would be rewritten once and
// then handed to every later query already rewritten -- and rewritten
// twice is `payload.payload.ownerUserId`, a JSON path no row carries.
func TestPredicateCacheHandsOutACopy(t *testing.T) {
	decl := &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"}
	first, err := rowAuthzPredicateExpr(decl)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := rewriteFilterFieldRefs(first); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	second, err := rowAuthzPredicateExpr(decl)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if first == second {
		t.Fatal("the cache handed out the same node twice")
	}
	if got := strings.ToLower(canonicalExpression(second)); got != "owneruserid==&{userid}" {
		t.Fatalf("the cached predicate was corrupted by a caller's rewrite: %q", got)
	}
}

// The clusterOwner tier does not compare against a user id, so the
// actorless refusal must not fire for it -- the admin gate itself
// already denies (nil resolves isClusterOwner false).
func TestActorlessRefusalIsScopedToTheOwnedTier(t *testing.T) {
	e := probeEngine(t, declaredClusterOwnerConcept, map[string]string{
		"probeAdminActorless": `concept=="` + declaredClusterOwnerConcept + `"`,
	})
	withDeclaredTierConcepts(t)
	plan, err := e.parseWithFunctions("probeAdminActorless()", e.functions)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := refuseRowAuthzWithoutActor(context.Background(), plan); err != nil {
		t.Fatalf("the clusterOwner tier refused on the owned tier's grounds: %v", err)
	}
}

// registerProbeConcept adds a synthetic declared concept to the loaded
// registry so the tiers the tree declares NOWHERE (public, granted) are
// exercised through the real lookup rather than around it.
//
// The registry is process-global and a synthetic concept carries no
// schema variants, so the probe is REMOVED again on cleanup. Left
// behind, it fails every later test in the package that boots the engine
// over the embedded tree ("schema variant \"definition\" not
// registered for concept ...") -- a real failure of a real invariant,
// caused entirely by the fixture.
func registerProbeConcept(t *testing.T, name string, decl *langparser.RowAuthzDecl) string {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	memorynodes.MergeAll(map[string]*memorynodes.Concept{
		name: {Name: name, RowAuthz: decl},
	})
	return name
}

func withDeclaredTierConcepts(t *testing.T) {
	t.Helper()
	registerProbeConcept(t, declaredOwnedConcept,
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"})
	registerProbeConcept(t, declaredClusterOwnerConcept,
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner})
}

// The `public` tier admits everyone, including a caller with no
// identity. "Declared public" and "declares nothing" are different
// states, and enforcement must keep the first one readable.
func TestRowGatePublicTierAdmitsEveryone(t *testing.T) {
	name := registerProbeConcept(t, "v1:rowauthzprobe:publicThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic})
	row := rowOf(t, name, name+":p1", map[string]any{"ownerUserId": "somebody-else"})

	if !admitRowAuthzNode(context.Background(), row) {
		t.Error("the public tier denied an unauthenticated caller")
	}
	if !admitRowAuthzTraversal(context.Background(), row) {
		t.Error("the public tier denied a traversal")
	}
}

// GRAPH EXPANSION.
//
// Traversal has no filter, so `granted` -- whose predicate is a
// relationship spec -- cannot be deferred to one and fails closed
// there, while the filtered path admits it because the filter carried
// the spec. This pins that asymmetry, the only place the two gates
// differ.
func TestTraversalGateFailsClosedWhereTheFilterGateDefers(t *testing.T) {
	name := registerProbeConcept(t, "v1:rowauthzprobe:grantedThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "spaceMember"})
	row := rowOf(t, name, name+":g1", map[string]any{"spaceId": "space-1"})

	if got := rowAuthzAdmits(callerCtx("user-a"), row.Concept, row.ID, row.Payload); got != rowAuthzUndecided {
		t.Fatalf("granted tier resolved to %v against a lone row, want undecided -- a relationship "+
			"grant cannot be decided without the join the filter performs", got)
	}
	if !admitRowAuthzNode(callerCtx("user-a"), row) {
		t.Error("the FILTERED path denied a granted-tier row; there the filter carries the spec " +
			"as a top-level conjunct and has already done the join")
	}
	if admitRowAuthzTraversal(callerCtx("user-a"), row) {
		t.Fatal("graph expansion admitted a granted-tier row. Traversal runs no filter, so there " +
			"is nothing for the undecidable verdict to defer to -- it must fail closed")
	}
}

// An unknown tier is a broken declaration, not a permission: it denies
// on both paths.
func TestRowGateDeniesAnUnknownTier(t *testing.T) {
	name := registerProbeConcept(t, "v1:rowauthzprobe:brokenThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzTier("sudo")})
	row := rowOf(t, name, name+":b1", map[string]any{"ownerUserId": "user-a"})

	if admitRowAuthzNode(callerCtx("user-a"), row) {
		t.Error("an unrecognised tier was read as permission on the filtered path")
	}
	if admitRowAuthzTraversal(callerCtx("user-a"), row) {
		t.Error("an unrecognised tier was read as permission on the traversal path")
	}
}
