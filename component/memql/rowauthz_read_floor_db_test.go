package memql

import (
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
)

// THE READ FLOOR'S WRITE HALF, THROUGH THE REAL ENGINE.
//
// `@rowAuthz(clusterOwner, rankFloor="admin")` relaxes the tier's READ to a
// rank floor and leaves its WRITE at clusterOwner. The subject is
// v1:rbac:grant, the concept of the tree that declares the floor.
//
// Postgres-gated: skips when no database is reachable, and MEMQL_REQUIRE_DB=1
// turns that skip into a failure.

// The WRITE half, which the floor deliberately does not touch.
//
// `rankFloor` relaxes the READ; the tier's write rule is still plain
// clusterOwner. Without this, "relaxes the read and leaves the write where it
// was" is a sentence in a comment rather than a property -- and a grant row
// decides what its subject may do, so a wider write is a primitive for
// granting oneself anything.
//
// Asserted at the GUARD rather than through a mutation, because both of the
// concept's writers are @serverOnly and a test cannot reach them. That is the
// outer protection; this is the inner one, and the question it answers is
// what the guard would say if that outer layer were ever removed.
func TestTheReadFloorDoesNotWidenWrites(t *testing.T) {
	authtest.RolesDecide(t)
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("floorwrite")
	admin := "admin-" + suffix
	seedPrincipal(t, eng, admin, auth.RoleAdmin)

	if decl := rowAuthzDeclFor(conceptRbacGrant); decl == nil || decl.RankFloor != "admin" {
		t.Fatalf("%s resolved to %+v; this test is about its admin read floor", conceptRbacGrant, decl)
	}
	payload := []byte(`{"subjectKind":"user","subjectId":"` + admin + `","verb":"read","resourceType":"app:first","effect":"allow","active":true}`)
	ctx := contextWithRankScopeMemo(rankActorCtx(admin, auth.RoleAdmin), eng)
	id := conceptRbacGrant + ":" + suffix

	if got := rowAuthzAdmitsWrite(ctx, conceptRbacGrant, id, payload); got == rowAuthzAdmit {
		t.Fatal("an ADMIN was admitted to WRITE " + conceptRbacGrant + ". The read floor must relax the " +
			"read only -- a grant row decides what its subject may do, and a wider write is a " +
			"primitive for granting oneself anything.")
	}

	// The control: the READ is admitted for the same caller on the same row,
	// so the test above is measuring the read/write split rather than a guard
	// that denies everything.
	if got := rowAuthzAdmits(ctx, conceptRbacGrant, id, payload); got != rowAuthzAdmit {
		t.Fatalf("the same admin was refused the READ (%v). Without this the write assertion "+
			"above would pass against a floor that admits nobody at all.", got)
	}
}
