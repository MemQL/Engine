package memql

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// `actor.userId` must REFUSE against an envelope that names nobody, on BOTH
// the read and the write path.
//
// # What it prevents
//
// auth.ActorEnvelopeValue(nil, "userId") answers ("", true). A binding surface
// that took that at face value would produce:
//
//	read   resolveActorReferences(ctx, `ownerUserId == actor.userId`)
//	       -> err=<nil>, term becomes `payload #>> '{ownerUserId}' = ''`
//	write  a mutation stamping `ownerUserId: actor.userId`
//	       -> payload["ownerUserId"] = ""
//
// Neither is an empty result or a skipped write. `F == ""` is a legal
// predicate that MATCHES, so the read would return every row whose owner is
// the empty string; the write would MINT such a row. The two compose: the
// write creates the row and the read hands it to a caller who never
// authenticated.
//
// # Why the value surfaces must agree with the gate surfaces
//
// The gate surfaces treat the same emptiness as DENY --
// refuseRowAuthzWithoutActor and rowAuthzAdmits both refuse an empty caller,
// and stampRowAuthzOwner refuses to stamp one on the raw
// insert() path. But stampRowAuthzOwner early-returns on
// FromTemplate, which is exactly what a template mutation is, and no concept
// schema rejects an empty owner (`@required` means present, not non-empty --
// see zeroValueFor's comment in executor_mutation.go). Without this refusal
// the value surfaces would treat as writable what the gate surfaces treat as
// nobody.
//
// Refusing costs nothing: every legitimate caller has a user id, and an
// internal path that writes is given an actor rather than an exemption.

// ---------------------------------------------------------------------------
// READ half
// ---------------------------------------------------------------------------

// ownerTerm builds `ownerUserId == actor.userId` -- the shape owned-tier
// reads carry, and the shape the row-authz injector produces.
func ownerTerm() *ComparisonExpression {
	return &ComparisonExpression{
		Field:    FieldReference{Raw: "ownerUserId", Parts: []string{"ownerUserId"}},
		Operator: OpEq,
		Value:    &ActorReference{Path: "userId"},
	}
}

func TestActorUserIdInAFilterRefusesWithNoCaller(t *testing.T) {
	resolved, err := resolveActorReferences(context.Background(), ownerTerm())
	if err == nil {
		cmp, _ := resolved.(*ComparisonExpression)
		bound := "<not a comparison>"
		if cmp != nil {
			bound, _ = cmp.Value.(string)
			bound = "\"" + bound + "\""
		}
		t.Fatalf("resolveActorReferences bound actor.userId to %s with no AccessContext.\n"+
			"That term compiles to `payload #>> '{ownerUserId}' = ?` with an empty argument and "+
			"nothing else narrows the query, so it returns every row owned by nobody -- to a "+
			"caller who never authenticated.", bound)
	}
	if !errors.Is(err, auth.ErrActorEnvelopeNoCaller) {
		t.Fatalf("refusal must carry auth.ErrActorEnvelopeNoCaller so both binding surfaces "+
			"report one identity; got %v", err)
	}
	if !strings.Contains(err.Error(), "actor.userId") {
		t.Errorf("the refusal must name the path it refused; got %q", err.Error())
	}
}

// The positive control. Without it the test above is satisfied by a resolver
// that refuses everything.
func TestActorUserIdInAFilterBindsARealCaller(t *testing.T) {
	ctx := auth.ContextWithAccess(context.Background(),
		&auth.AccessContext{UserId: "user-1", Role: auth.RoleWriter})

	resolved, err := resolveActorReferences(ctx, ownerTerm())
	require.NoError(t, err)
	cmp, ok := resolved.(*ComparisonExpression)
	require.True(t, ok)
	require.Equal(t, "user-1", cmp.Value,
		"an authenticated caller must still bind normally")
}

// A WHITESPACE-ONLY user id is the same absence wearing a different string.
// Comparing an owner column against a run of spaces names no more of a caller
// than comparing it against the empty string does, and the row gate trims
// before comparing (rowauthz_enforce.go) -- so a resolver that admitted it
// would disagree with the gate all over again.
func TestActorUserIdInAFilterRefusesABlankCaller(t *testing.T) {
	ctx := auth.ContextWithAccess(context.Background(),
		&auth.AccessContext{UserId: "   ", Role: auth.RoleWriter})

	_, err := resolveActorReferences(ctx, ownerTerm())
	require.Error(t, err, "a blank user id names nobody just as a nil AccessContext does")
	require.ErrorIs(t, err, auth.ErrActorEnvelopeNoCaller)
}

// The refusal is scoped to userId, and that scope is deliberate rather than
// incidental -- see auth.ActorEnvelopeBind's comment. role and isClusterOwner
// FAIL a gate when absent (so the absence is already safe), identityId is
// empty for essentially every authenticated caller (LoadFromClaims never
// populates it), and primaryEmail is legitimately blank for machine
// credentials. Refusing those would refuse the normal case.
func TestOnlyUserIdRefusesOnTheFilterPath(t *testing.T) {
	for _, path := range []string{"role", "identityId", "primaryEmail", "isClusterOwner", "now"} {
		t.Run(path, func(t *testing.T) {
			expr := &ComparisonExpression{
				Field:    FieldReference{Raw: "probe", Parts: []string{"probe"}},
				Operator: OpEq,
				Value:    &ActorReference{Path: path},
			}
			if _, err := resolveActorReferences(context.Background(), expr); err != nil {
				t.Fatalf("actor.%s must still resolve against an absent caller: %v", path, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// WRITE half
// ---------------------------------------------------------------------------

// ownedTierMutation loads a REAL shipped mutation whose concept declares
// an owner tier and whose insert stamps that field from actor.userId -- so
// this measures the shipped corpus, not a fixture that merely resembles it.
//
// `createAccount` is that mutation: v1:identity:account declares
// @rowAuthz(owner="ownerUserId"), and the insert stamps
// `ownerUserId: actor.userId`.
func ownedTierMutation(t *testing.T) (*MemQLEngine, *FunctionMutationTemplate) {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	fnRegistry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(nil, fnRegistry, concept.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	fn, err := fnRegistry.Get("createAccount")
	require.NoError(t, err, "createAccount must load from dsl/identity/mutations.memql")
	require.NotNil(t, fn.MutationTemplate)
	return &MemQLEngine{}, fn.MutationTemplate
}

// ownedTierArgs is a complete argument set for ownedTierMutation.
func ownedTierArgs() map[string]any {
	return map[string]any{
		"accountId": "acct-1",
		"name":      "Acme",
	}
}

// payloadField reads one field out of a rendered node's JSON payload.
func payloadField(t *testing.T, node MutationNode, field string) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(node.PayloadRaw), &payload); err != nil {
		t.Fatalf("unmarshal rendered payload %q: %v", node.PayloadRaw, err)
	}
	s, _ := payload[field].(string)
	return s
}

// mintArgs is shared with the mutation-values tests, which render a
// run-shaped record over it.
func mintArgs() map[string]any {
	return map[string]any{
		"runId":               "run-1",
		"automationName":      "probe",
		"templateFingerprint": "fp-1",
		"status":              "running",
		"startedAt":           "2026-09-05T12:00:00Z",
	}
}

func TestOwnedTierMutationRefusesToStampAnEmptyOwner(t *testing.T) {
	eng, tmpl := ownedTierMutation(t)

	node, err := eng.renderMutationTemplate(context.Background(), tmpl, ownedTierArgs())
	if err == nil {
		owner := payloadField(t, node, "ownerUserId")
		t.Fatalf("rendering succeeded with no AccessContext and stamped ownerUserId=%q.\n"+
			"The row is then readable and writable by nobody, while wearing the exact value an "+
			"unauthenticated owned-tier read compares against -- so the read half hands it "+
			"straight back. stampRowAuthzOwner cannot catch this: it early-returns on "+
			"FromTemplate, which every named mutation is.", owner)
	}
	require.ErrorIs(t, err, auth.ErrActorEnvelopeNoCaller)
}

// The positive control for the write half.
func TestOwnedTierMutationStampsARealCaller(t *testing.T) {
	eng, tmpl := ownedTierMutation(t)
	ctx := auth.ContextWithAccess(context.Background(),
		&auth.AccessContext{UserId: "user-1", Role: auth.RoleWriter})

	node, err := eng.renderMutationTemplate(ctx, tmpl, ownedTierArgs())
	require.NoError(t, err)
	owner := payloadField(t, node, "ownerUserId")
	require.Contains(t, owner, "user-1",
		"an authenticated caller must still have their id stamped as the owner")
}

// ---------------------------------------------------------------------------
// The system-actor paths that must KEEP working
// ---------------------------------------------------------------------------

// seedTargetDomain is the overlay that declares a per-user seed target: a
// concept whose create takes its owner as an ARGUMENT, the way the seed
// materializer passes the target user for a @scope("perUser") seed.
const seedTargetDomain = "catalog"

const seedTargetConcepts = `use identity.concepts.{ user }

/// A per-user row: its owner is the seed's target user.
@rowAuthz(owner="ownerUserId", clusterOwner)
concept item {
  ownerUserId string
  name        string!
  active      bool

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`

const seedTargetMutations = `/// Create an item for a named owner.
mutation item createItem {
  args {
    itemId      string
    ownerUserId string
    name        string!
    active      bool
  }
  insert {
    accept { ownerUserId, name }
    stamp {
      id: args.itemId
      active: args.active ?? true
    }
  }
}
`

// loadTreeWithSeedTarget loads the embedded tree plus the seed-target overlay
// and returns its function registry. The overlay is removed, and the concept
// registry restored, when the test ends.
func loadTreeWithSeedTarget(t *testing.T) *FunctionRegistry {
	t.Helper()
	before := concept.All()
	memqldsl.RegisterTree(seedTargetDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(seedTargetConcepts)},
		"mutations.memql": {Data: []byte(seedTargetMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(seedTargetDomain)
		concept.ReplaceAll(before)
	})
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	fnRegistry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(nil, fnRegistry, concept.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}
	return fnRegistry
}

// The seed materializer runs from a startup goroutine under a context with
// claims + TokenInfo AND an AccessContext (systemActorContext, this package).
//
// The AccessContext is what the row-authz WRITE GUARD's cluster-owner escape
// reads (guardRowAuthzWrite -> rowAuthzWriteEscape -> rowAuthzIsClusterOwner),
// and it reads nothing else: without one, RE-materializing an existing seed
// row in a tiered concept -- every boot after the first -- would be refused
// unconditionally. So systemActorContext stamps one, with
// UserId: seedMaterializerActor and Role: RoleOwner.
//
// That does not bring back the silently-empty owner this file refuses. The
// materializer's AccessContext carries a REAL, non-empty synthetic identity
// ("system:seedMaterializer"), so a create<Concept> mutation that reads
// actor.userId stamps a TRUTHFUL provenance value instead of either failing
// or silently writing "". A per-user seed target reads no actor at all: the
// materializer passes the target user as its `ownerUserId` argument.
//
// Rendering is not the whole property. renderMutationTemplate never runs the
// reserved-field guard of the real write path (executor_mutation.go), so a
// mutation body that writes a reserved payload field the engine stamps
// itself (`createdAt`, `createdBy`) renders "successfully" here and is
// refused on every real write. The loop below asserts the reserved-field
// property for every case, so such a mutation fails THIS test rather than a
// live boot.
func TestSeedMaterializerSystemActorStillRendersItsMutations(t *testing.T) {
	fnRegistry := loadTreeWithSeedTarget(t)
	eng := &MemQLEngine{}
	ctx := systemActorContext(context.Background())

	ac, ok := auth.AccessFromContext(ctx)
	if !ok || ac == nil {
		t.Fatal("the materializer context must carry an AccessContext -- " +
			"the row-authz write guard's cluster-owner escape reads nothing else")
	}
	if strings.TrimSpace(ac.UserId) == "" {
		t.Fatal("the materializer's AccessContext carries an EMPTY UserId -- this is exactly " +
			"the failure this file refuses (a silently-empty owner) arriving by a new door")
	}

	cases := []struct {
		mutation string
		args     map[string]any
	}{
		{"createItem", map[string]any{
			"itemId": "item-1", "ownerUserId": "user-seeded", "name": "Seeded",
		}},
		{"createRole", map[string]any{
			"roleId": "role-1", "slug": "probe", "name": "Probe", "rank": 1,
		}},
		{"createCapability", map[string]any{
			"capabilityId": "cap-1", "roleSlug": "probe",
			"verb": "read", "resourceType": "data",
		}},
		// A create that reads actor.userId: it stamps the synthetic identity.
		{"createAccount", ownedTierArgs()},
	}
	for _, tc := range cases {
		t.Run(tc.mutation, func(t *testing.T) {
			fn, err := fnRegistry.Get(tc.mutation)
			require.NoError(t, err)
			require.NotNil(t, fn.MutationTemplate)
			node, err := eng.renderMutationTemplate(ctx, fn.MutationTemplate, tc.args)
			require.NoError(t, err,
				"%s must still render under the seed materializer's system actor", tc.mutation)

			// A rendered payload the real write path would ACCEPT, not merely
			// one that rendered without error. renderMutationTemplate never
			// runs executeWrite's reserved-field guard (it needs no DB, so it
			// skips straight past it) -- so a mutation body that stamps
			// `createdAt` / `createdBy` / etc. directly renders "successfully"
			// here and is refused only later, on a real write.
			var rendered map[string]any
			require.NoError(t, json.Unmarshal([]byte(node.PayloadRaw), &rendered),
				"%s: unmarshal rendered payload %q", tc.mutation, node.PayloadRaw)
			for key := range rendered {
				require.False(t, concept.IsReservedPayloadField(key),
					"%s renders a payload declaring reserved field %q -- the real write path "+
						"(executor_mutation.go's reserved-field guard) refuses this even though "+
						"rendering alone does not catch it", tc.mutation, key)
			}
		})
	}
}

// The seeded owner must be the SEED's target user, not silently dropped. Pinned
// alongside the refusal so "it renders" cannot degrade into "it renders an
// unowned row".
func TestSeedMaterializerStampsTheSeededOwner(t *testing.T) {
	fnRegistry := loadTreeWithSeedTarget(t)
	fn, err := fnRegistry.Get("createItem")
	require.NoError(t, err)

	eng := &MemQLEngine{}
	node, err := eng.renderMutationTemplate(systemActorContext(context.Background()),
		fn.MutationTemplate, map[string]any{
			"itemId": "item-2", "ownerUserId": "user-seeded", "name": "Seeded",
		})
	require.NoError(t, err)
	owner := payloadField(t, node, "ownerUserId")
	require.Contains(t, owner, "user-seeded",
		"the perUser seed's target owner must survive; an empty owner here is the same "+
			"orphan row this file refuses, arriving by a different door")
}
