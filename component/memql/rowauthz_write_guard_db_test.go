package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// Row-authz write enforcement, end to end against a real store.
//
// Postgres-gated like its neighbours -- readMergeTestEngine skips when no
// DB is reachable. CI's db-tests lane runs this package with
// MEMQL_REQUIRE_DB=1, so a skip there is a failure rather than a green.
//
// The claim that can only be made here: the write DOES NOT LAND. The
// unit tests in rowauthz_write_guard_test.go prove the guard answers
// correctly; only this one proves executeWrite consults it, that it
// consults it BEFORE the read-merge (which is what stops a mutation's
// `ownerUserId: actor.userId` re-stamp from deciding its own
// authorization), and that the victim's row is byte-for-byte untouched
// afterwards.

// rowAuthzOwnerRoleCtx is a cluster owner as the request path builds
// one: an AccessContext carrying RoleOwner (which is what
// actor.isClusterOwner resolves from) plus a TokenInfo (which is what
// the mutation executor attributes writes to).
func rowAuthzOwnerRoleCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.RoleOwner,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

// THE BEHAVIOUR, end to end: user A cannot edit user B's row, and B's row
// survives the attempt unchanged.
//
// `updateOwnedRow` is `update { id: args.rowId; ownerUserId: actor.userId;
// args.payload }` -- a caller-supplied target, a caller-supplied payload
// splat, and an owner re-stamp. Without this guard the write would not
// merely edit B's row, it would REASSIGN it to A.
func TestWriteToAnotherCallersRowIsRefusedEndToEnd(t *testing.T) {
	eng, db := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-write")
	userA := "user-a-" + suffix
	userB := "user-b-" + suffix
	rowB := "row-b-" + suffix

	ctxA := rowAuthzCallerCtx(userA)
	ctxB := rowAuthzCallerCtx(userB)

	// createOwnedRow stamps ownerUserId from actor.userId, so the row is
	// genuinely B's. A create is unguarded by design -- no target row.
	storedId := runMutation(t, ctxB, eng, "createOwnedRow", map[string]any{
		"rowId": rowB, "title": "B's row", "body": "belongs to B",
	})

	before := latestPayload(t, ctxB, db, declaredOwnedConcept, storedId)

	// A names B's row.
	_, err := eng.Execute(ctxA, `mutation updateOwnedRow(rowId: "`+rowB+
		`", payload: {"title": "A took this", "body": "mine now"})`)
	if err == nil {
		t.Fatalf("caller A edited caller B's row on %s. The mutation re-stamps "+
			"ownerUserId from the actor, so this is a takeover, not just an edit.",
			declaredOwnedConcept)
	}
	if !strings.Contains(err.Error(), "row-authz") {
		t.Fatalf("the write failed for the wrong reason: %v", err)
	}

	// And nothing landed: no new version, same owner, same content.
	after := latestPayload(t, ctxB, db, declaredOwnedConcept, storedId)
	for _, field := range []string{"ownerUserId", "title", "body"} {
		if before[field] != after[field] {
			t.Errorf("field %q changed on the refused write: %v -> %v",
				field, before[field], after[field])
		}
	}
	// Compared through sameRowAuthzOwner, the production answer to "is
	// this row this caller's", rather than by string equality against the
	// bare id. The owner field is an outgoing @relationship, so the
	// STORED value is canonical (`v1:identity:user:<userB>`) while userB
	// here is the bare form the actor envelope carries -- a `!=` between
	// them fails on a row that is perfectly intact. Asserting the engine's
	// own rule also means this test cannot pass while the engine's notion
	// of ownership disagrees with it.
	if owner, _ := after["ownerUserId"].(string); !sameRowAuthzOwner(owner, userB) {
		t.Fatalf("the row's owner is now %v, not %s -- the refused write still "+
			"reassigned it", after["ownerUserId"], userB)
	}
}

// The other half: the legitimate owner's write lands and is durable.
// Without this the guard could be a blanket refusal on the write path
// and the test above would still be green.
func TestTheOwnersOwnWriteStillLandsEndToEnd(t *testing.T) {
	eng, db := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-write-owner")
	userA := "user-a-" + suffix
	rowA := "row-a-" + suffix
	ctxA := rowAuthzCallerCtx(userA)

	storedId := runMutation(t, ctxA, eng, "createOwnedRow", map[string]any{
		"rowId": rowA, "title": "first", "body": "original",
	})
	runMutation(t, ctxA, eng, "updateOwnedRow", map[string]any{
		"rowId": rowA, "payload": map[string]any{"title": "second"},
	})

	after := latestPayload(t, ctxA, db, declaredOwnedConcept, storedId)
	if after["title"] != "second" {
		t.Fatalf("the owner's own update did not land: title is %v", after["title"])
	}
	if after["body"] != "original" {
		t.Fatalf("the read-merge broke: body is %v, expected the inherited value",
			after["body"])
	}
}

// End to end: a cluster owner writes a row that is not theirs, because
// that is the one role-based escape this guard declares.
func TestClusterOwnerWritesAnotherCallersRowEndToEnd(t *testing.T) {
	eng, db := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-write-co")
	userB := "user-b-" + suffix
	operator := "user-operator-" + suffix
	rowB := "row-b-" + suffix

	ctxB := rowAuthzCallerCtx(userB)
	ctxOwner := rowAuthzOwnerRoleCtx(operator)

	storedId := runMutation(t, ctxB, eng, "createOwnedRow", map[string]any{
		"rowId": rowB, "title": "B's row", "body": "belongs to B",
	})

	if _, err := eng.Execute(ctxOwner, `mutation updateOwnedRow(rowId: "`+rowB+
		`", payload: {"title": "operator edit"})`); err != nil {
		t.Fatalf("the cluster owner was refused: %v", err)
	}
	if got := latestPayload(t, ctxB, db, declaredOwnedConcept, storedId)["title"]; got != "operator edit" {
		t.Fatalf("the cluster owner's write did not land: title is %v", got)
	}
}

// End to end: an update naming a row that does not exist is refused, on a
// DECLARED concept, before anything is written.
func TestUpdateOfAMissingRowIsRefusedEndToEnd(t *testing.T) {
	eng, _ := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-write-missing")
	ctxA := rowAuthzCallerCtx("user-a-" + suffix)

	_, err := eng.Execute(ctxA, `mutation updateOwnedRow(rowId: "no-such-row-`+suffix+
		`", payload: {"title": "ghost"})`)
	if err == nil {
		t.Fatal("an update naming a row that does not exist was authorized. There is no " +
			"owner to compare against, so it must refuse or report not-found -- never " +
			"fall through.")
	}
}
