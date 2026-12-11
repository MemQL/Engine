package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// Row-authz ENFORCEMENT on the WRITE path -- the counterpart to the read
// path in rowauthz_enforce.go.
//
// A mutation can take a caller-supplied target id with nothing relating it
// to actor.userId, and the mutation grammar cannot express such a
// relation: a mutation carries no filter, and `update` takes `id:` plus
// field assignments and nothing else. So the guard cannot live in the DSL
// -- the engine resolves the target row and refuses the write when the
// row's declared owner is not the actor.
//
// The fixtures below use the same declared concepts as the read-path tests
// (rowauthz_enforce_test.go) rather than hand-built declarations, so a
// change to what the loader produces shows up here rather than being
// papered over.
//
// A note on the shape of these tests: they call the guard directly with
// the PRIOR row's payload, which is exactly what executeWrite hands it
// -- before the read-merge overwrites that payload with the caller's
// delta.

// writeGuardOwnedConcept declares `@rowAuthz(owner="ownerUserId")`.
// Same fixture the read-path tests use, deliberately: one declaration
// governs both directions, so both sides must be
// demonstrable against the same concept.
const writeGuardOwnedConcept = declaredOwnedConcept

// adminCtx is an `admin` caller who is NOT the cluster owner.
//
// `admin` is not an escape without a decision, and no such decision was
// taken. auth's own
// IsClusterOwner() is `Role == RoleOwner` alone, so this context must
// be refused exactly like any other stranger.
func adminRoleCtx(userId string) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.Role("admin"),
	})
}

// anonymousCtx carries no AccessContext at all.
func anonymousCtx() context.Context { return context.Background() }

const (
	// The update contract: a prior row exists and is required.
	priorExists  = true
	priorMissing = false
	isUpdate     = true
	isInsert     = false
)

// AC: the escape hatches are enumerated in ONE place, and this is the
// enumeration read back.
//
// rowAuthzWriteEscape is the only function that answers "does this
// caller bypass the guard", so the whole policy is one switch a reviewer
// can read top to bottom. This test pins the answer for every caller
// shape the request path produces, so widening the set is a visible edit
// here rather than a line somewhere in the guard body.
func TestTheWriteGuardEscapeSetIsEnumeratedInOnePlace(t *testing.T) {
	cases := []struct {
		name    string
		ctx     context.Context
		escapes bool
		reason  string
	}{
		{"no identity at all", anonymousCtx(), false, ""},
		{"authenticated writer", callerCtx("user-a"), false, ""},
		{"admin (NOT an escape)", adminRoleCtx("user-admin"), false, ""},
		{"cluster owner", ownerRoleCtx("user-operator"), true, "cluster owner"},
		{"internal origin", auth.ContextWithInternalOrigin(callerCtx("user-a")), true, "internal origin"},
		// Trust is about the CHANNEL, not the identity: the identity
		// resolver stamps internal origin before an actor exists.
		{"internal origin, no identity", auth.ContextWithInternalOrigin(anonymousCtx()), true, "internal origin"},
		// The wire says so explicitly, and it must not be undone.
		{"explicit client origin", auth.ContextWithClientOrigin(callerCtx("user-a")), false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, escaped := rowAuthzWriteEscape(tc.ctx)
			if escaped != tc.escapes {
				t.Fatalf("escape=%t, want %t (reason %q). The escape set is exactly "+
					"{internal origin, cluster owner}; changing it is an authorization "+
					"decision, not an implementation detail.", escaped, tc.escapes, reason)
			}
			if tc.escapes && !strings.Contains(reason, tc.reason) {
				t.Fatalf("escaped for reason %q, want one mentioning %q", reason, tc.reason)
			}
		})
	}
}

// SCOPE BOUNDARY: a create has no target row, so this guard has nothing
// to resolve and does not engage. Owner stamping on a create is
// rowauthz_insert_stamp.go's, and stating it here keeps someone from
// reading this file's name as a claim it covers writes in general.
func TestWriteGuardLeavesCreatesAlone(t *testing.T) {
	withDeclaredTierConcepts(t)
	if err := guardRowAuthzWrite(callerCtx("user-anyone"), writeGuardOwnedConcept,
		writeGuardOwnedConcept+":brand-new", nil, priorMissing, isInsert); err != nil {
		t.Fatalf("a create on a declared concept was refused (%v). A create has no target "+
			"row to own; owner stamping on that path is rowauthz_insert_stamp.go's.", err)
	}
}

// COVERAGE BOUNDARY: an undeclared concept is untouched. Which concepts
// declare a tier is not this guard's concern.
func TestWriteGuardLeavesUndeclaredConceptsAlone(t *testing.T) {
	undeclared := registerProbeConcept(t, "v1:fixture:undeclaredRow", nil)
	if err := guardRowAuthzWrite(callerCtx("user-anyone"), undeclared,
		undeclared+":someone-elses", map[string]any{"ownerUserId": "user-victim"},
		priorExists, isUpdate); err != nil {
		t.Fatalf("a write to an UNDECLARED concept was refused (%v). The guard reaches "+
			"exactly the concepts that declare a tier.", err)
	}
}
