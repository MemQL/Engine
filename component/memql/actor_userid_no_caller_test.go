package memql

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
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

func mintArgs() map[string]any {
	return map[string]any{
		"runId":               "run-1",
		"automationName":      "probe",
		"templateFingerprint": "fp-1",
		"status":              "running",
		"startedAt":           "2026-09-05T12:00:00Z",
	}
}

// ---------------------------------------------------------------------------
// The system-actor paths that must KEEP working
// ---------------------------------------------------------------------------
