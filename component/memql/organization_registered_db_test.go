package memql

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The app's registration follows its rows through writes, lists, point reads
// and live events. Replica B must observe authorization changes made on A.
func TestRegisteredOrganizationRowsAcrossReplicas(t *testing.T) {
	mountBoundaryReads(t)
	const resource = "app:first"
	const action = "app:first/publish"
	RegisterOrganizationOwned(catalogBoard, resource)
	t.Cleanup(func() { UnregisterOrganizationOwned(catalogBoard) })
	require.True(t, organizationOwnedConcept(catalogBoard))
	require.False(t, organizationOwnedConcept(catalogSheet), "registering one concept must not change a sibling")
	a, b, _ := boundaryFixture(t)
	seedApprovalPeople(t, a)
	installAppsCatalog(t)
	previousGrants, previousMemberships := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	b.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(previousGrants); auth.SetMembershipSource(previousMemberships) })
	owner := func() context.Context { return ownSession(t, b, "primary-owner", auth.RoleOwner) }
	dev := func() context.Context { return ownSession(t, b, "dev", auth.RoleDeveloper) }
	edit := func(ctx context.Context, id string, fields map[string]any) error {
		return organizationInsert(t, b, ctx, catalogBoard, id, fields)
	}
	errAction := errors.New("publishing requires the organization's grant")
	withWriteGuard(t, catalogBoard, func(ctx context.Context, w *GuardedWrite) error {
		if w.Supplied["status"] == "published" && !w.OrganizationCapable(stringFromAny(w.Row()["accountId"]), auth.VerbExecute, action) {
			return errAction
		}
		return nil
	})
	// A new row without an explicit account defaults to the sign-in's
	// primary account. A peer with the app can edit it, preserving the
	// creator even when the edit supplies the editor as the owner.

	require.NoError(t, edit(owner(), "primary", map[string]any{"title": "owner draft", "status": "live", "ownerUserId": userRef("primary-owner")}))
	row := storedVersionOf(t, a, catalogBoard, "primary")
	require.Equal(t, conceptAccount+":self", row["accountId"])
	creator := row["ownerUserId"]
	require.Equal(t, "primary-owner", BareShortId(stringFromAny(creator)))
	require.NoError(t, edit(dev(), "primary", map[string]any{"title": "edited", "ownerUserId": userRef("dev"), "status": "published"}))
	row = storedVersionOf(t, a, catalogBoard, "primary")
	require.Equal(t, creator, row["ownerUserId"])
	require.Equal(t, "edited", row["title"])
	// The real role has the same app in both accounts. Membership in one
	// account cannot authorize creating a row in another, or grant access
	// to a row the other account already has.
	placeStaff(t, a, "client", "dev", auth.AccountMember)
	seedRowIn(t, a, catalogBoard, "inside", "ownerUserId", userRef("client-owner"), "client", map[string]any{"title": "inside", "status": "live"})
	seedRowIn(t, a, catalogBoard, "outside", "ownerUserId", userRef("client-owner"), "other", map[string]any{"title": "outside", "status": "live"})
	require.Error(t, edit(dev(), "foreign-create", map[string]any{"accountId": "other", "title": "new"}))
	require.Nil(t, storedVersionOf(t, a, catalogBoard, "foreign-create"))
	before := storedVersionOf(t, a, catalogBoard, "outside")
	require.Error(t, edit(dev(), "outside", map[string]any{"title": "edit"}))
	require.Equal(t, before, storedVersionOf(t, a, catalogBoard, "outside"))
	// An existing unattributed row must not acquire a default account on edit.
	seedRowIn(t, a, catalogBoard, "unattributed", "ownerUserId", userRef("primary-owner"), "", map[string]any{"title": "original", "status": "live"})
	before = storedVersionOf(t, a, catalogBoard, "unattributed")
	require.Error(t, edit(owner(), "unattributed", map[string]any{"title": "edit"}))
	require.Equal(t, before, storedVersionOf(t, a, catalogBoard, "unattributed"))

	// Use the exact same open stream before and after the other node's edits.
	session := ownSessionContext(t, context.Background(), "dev", auth.RoleDeveloper)
	stream := b.SubscriptionRankContext(session)
	access, _ := auth.AccessFromContext(session)
	visible := func(id string, want bool) {
		t.Helper()
		require.Equal(t, want, rootsVisibleTo(t, b, dev(), "query boardsAll()")[id], "list: %s", id)
		require.Equal(t, want, rootsVisibleTo(t, b, dev(), `query boardById(boardId: "`+id+`")`)[id], "point read: %s", id)
		stored, found, err := authorityRow(context.Background(), a.database(), catalogBoard, id)
		require.NoError(t, err)
		require.True(t, found)
		verdict := SubscriptionDeny
		if want {
			verdict = SubscriptionAdmit
		}
		require.Equal(t, verdict, AdmitSubscriptionRow(stream, access, catalogBoard, stored.ID, stored.Payload), "existing stream: %s", id)
	}
	visible("primary", true)
	visible("inside", true)
	visible("outside", false)
	// A deny on the local group's action reaches the app's guard on B. The
	// row stays readable, and the exact same action still works in self.
	actionGrant := writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbExecute, action, auth.GrantDeny)
	before = storedVersionOf(t, a, catalogBoard, "inside")
	require.ErrorContains(t, edit(dev(), "inside", map[string]any{"status": "published"}), errAction.Error())
	require.Equal(t, before, storedVersionOf(t, a, catalogBoard, "inside"))
	visible("inside", true)
	require.NoError(t, edit(dev(), "primary", map[string]any{"status": "published"}))
	deactivateGrant(t, a, actionGrant)
	require.NoError(t, edit(dev(), "inside", map[string]any{"status": "published"}))
	// Revoke just the local app read after B has read the row; no flush,
	// node restart, new stream, or forced fresh read is part of the check.
	readGrant := writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbRead, resource, auth.GrantDeny)
	visible("inside", false)
	visible("primary", true)
	before = storedVersionOf(t, a, catalogBoard, "inside")
	require.Error(t, edit(dev(), "inside", map[string]any{"title": "hidden"}))
	require.Equal(t, before, storedVersionOf(t, a, catalogBoard, "inside"))
	deactivateGrant(t, a, readGrant)
	visible("inside", true)

	t.Run("a grant held only through the organization changes standing", func(t *testing.T) {
		// This role catalog has no knowledge of the external app. Registration
		// must still put its per-organization decision in the revision.
		installSeededCatalog(t)
		readDecision := func() auth.Decision {
			t.Helper()
			for _, d := range b.ResolveOrganizationDecisionsFor(context.Background(), "dev", auth.RoleDeveloper, nil) {
				if d.AccountID == "client" && d.Verb == auth.VerbRead && d.Resource == resource {
					return d.Decision
				}
			}
			t.Fatal("standing omitted the registered app when no global decision named it")
			return auth.Decision{}
		}
		revision := func() string {
			t.Helper()
			value, err := b.AccessRevision(context.Background(), "dev", auth.RoleDeveloper, 0)
			require.NoError(t, err)
			return value
		}
		require.False(t, readDecision().Held)
		before := revision()
		id := writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbRead, resource, auth.GrantAllow)
		require.True(t, readDecision().Held)
		require.NotEqual(t, before, revision())
		deactivateGrant(t, a, id)
		require.False(t, readDecision().Held)
		require.Equal(t, before, revision())
	})

	// Two local Developers are private peers, even for a row in self.
	// The account transfer in this fixture made primary-owner a Developer
	// of client. Placing dev there at that same role activates the existing
	// peer rule; placing them as a Member above did not.
	placeStaff(t, a, "client", "dev", auth.AccountDeveloper)
	require.False(t, rootsVisibleTo(t, b, dev(), `query boardById(boardId: "primary")`)["primary"])
}

// WHILE NOBODY CAN SAY WHETHER SOMEBODY MAY, THEY MAY NOT: neither read the rows of an
// account, in a list, by their id and on a stream that was open before, nor change one. That
// holds in a client's account and in the instance's own, whichever read behind the right
// failed, and for whoever has the right as for whoever has not. As soon as it can be read,
// the next request and the next event go by the right again, and none is answered with what
// was said meanwhile.
func TestARightInAnAccountThatCouldNotBeReadOpensNothingThere(t *testing.T) {
	mountBoundaryReads(t)
	const resource = "app:first"
	RegisterOrganizationOwned(catalogBoard, resource)
	t.Cleanup(func() { UnregisterOrganizationOwned(catalogBoard) })
	a, b, _ := boundaryFixture(t)
	installAppsCatalog(t)
	previousGrants, previousMemberships := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	b.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(previousGrants); auth.SetMembershipSource(previousMemberships) })
	seedApprovalPeople(t, a)
	seedPrincipal(t, a, "dev3", auth.RoleDeveloper)

	// Four people of the instance with one place in the client's account and a group of no
	// account that has no grants. What is taken from each: nothing; all data, by a grant of
	// their own; the same, by another group; and the app in the client's account alone, by a
	// group of that account.
	roles := map[string]auth.Role{"dev": auth.RoleDeveloper, "dev2": auth.RoleDeveloper, "adm": auth.RoleAdmin, "dev3": auth.RoleDeveloper}
	seedGroup(t, a, "staff", "Staff", "custom", "")
	for who := range roles {
		placeStaff(t, a, "client", who, auth.AccountMember)
		seedMembership(t, a, "staff", who, "active")
	}
	seedGroup(t, a, "restricted", "Restricted", "custom", "")
	seedMembership(t, a, "restricted", "adm", "active")
	seedGroup(t, a, "quiet", "Quiet", "custom", "client")
	seedMembership(t, a, "quiet", "dev3", "active")
	writeGrant(t, a, auth.SubjectKindUser, "dev2", auth.VerbRead, auth.ResourceData, auth.GrantDeny)
	writeGrant(t, a, auth.SubjectKindGroup, "restricted", auth.VerbRead, auth.ResourceData, auth.GrantDeny)
	writeGrant(t, a, auth.SubjectKindGroup, "quiet", auth.VerbRead, resource, auth.GrantDeny)
	may := map[string]map[string]bool{"dev": {"inside": true, "ours": true}, "dev3": {"ours": true}}

	rows := map[string]memorynodes.MemoryNode{}
	for id, account := range map[string]string{"inside": "client", "ours": "self"} {
		seedRowIn(t, a, catalogBoard, id, "ownerUserId", userRef("client-owner"), account, map[string]any{"title": id, "status": "live"})
		stored, found, err := authorityRow(context.Background(), a.database(), catalogBoard, id)
		require.NoError(t, err)
		require.True(t, found)
		rows[id] = stored
	}
	streams := map[string]context.Context{}
	for who, role := range roles {
		streams[who] = b.SubscriptionRankContext(ownSessionContext(t, context.Background(), who, role))
	}
	edits := 0
	finds := func(t *testing.T, when string, theirs map[string]map[string]bool) {
		t.Helper()
		for who, role := range roles {
			for id, row := range rows {
				open, what := theirs[who][id], fmt.Sprintf("%s, %s, %s", when, who, id)
				for _, call := range []string{"query boardsAll()", `query boardById(boardId: "` + id + `")`} {
					assert.Equal(t, open, rootsVisibleTo(t, b, ownSession(t, b, who, role), call)[id], "%s: %s", what, call)
				}
				access, _ := auth.AccessFromContext(streams[who])
				verdict := SubscriptionDeny
				if open {
					verdict = SubscriptionAdmit
				}
				assert.Equal(t, verdict, AdmitSubscriptionRow(streams[who], access, catalogBoard, row.ID, row.Payload), "%s: on the open stream", what)

				edits++
				title, before := fmt.Sprintf("edit %d", edits), storedVersionOf(t, a, catalogBoard, id)["title"]
				if err := organizationInsert(t, b, ownSession(t, b, who, role), catalogBoard, id, map[string]any{"title": title}); open {
					assert.NoError(t, err, what)
				} else {
					assert.Error(t, err, what)
					title = stringFromAny(before)
				}
				assert.Equal(t, title, storedVersionOf(t, a, catalogBoard, id)["title"], "%s: what is stored", what)
			}
		}
	}

	finds(t, "at first", may)
	for unread, statement := range map[string]string{
		"their own grants":           "'subjectKind' = 'user'",
		"the grants of their groups": "'subjectKind' = 'group'",
		"who is in which group":      "'" + conceptIdentityGroupMembership + "'",
		"the groups":                 "'" + conceptIdentityGroup + "'",
	} {
		t.Run(unread, func(t *testing.T) {
			blind := &blindTo{names: []string{statement}}
			b.database().AddQueryHook(blind)
			blind.while.Store(true)
			finds(t, "while it cannot be read", nil)
			blind.while.Store(false)
			assert.NotZero(t, blind.hit.Load(), "nothing that was asked for failed")
			finds(t, "once it can be read", may)
		})
	}
}

// An instance with only its primary organization: three signed-in people,
// two rows, and the same account and owner fields on their actor-filtered
// point read as on their guarded change.
func TestRegisteredRowsInTheInstancesOwnAccount(t *testing.T) {
	authtest.RolesDecide(t)
	mountCatalogKinds(t)
	mountFixtureDomain(t, "orgreads", fstest.MapFS{
		"seeds.memql": {Data: []byte(`seed capability cap-owner-publish-registered-board {roleSlug: "owner" verb: "execute" resourceType: "app:first/publish" predefined: true}
seed capability cap-developer-publish-registered-board {roleSlug: "developer" verb: "execute" resourceType: "app:first/publish" predefined: true}
`)},
		"shapes.memql": {Data: []byte(`use catalog.concepts.{ board }
@row
shape board registeredBoard {
 row.id
 ownerUserId
 accountId
 title
}
`)},
		"queries.memql": {Data: []byte(`use catalog.concepts.{ board }
use common.traits.{ isNotDeleted }
@unbounded("one row by its id")
@actor
query board registeredBoardById {
 args {
   boardId string!
 }
 filter row => row.id == args.boardId && isNotDeleted(row)
 shape registeredBoard
}
`)},
		"mutations.memql": {Data: []byte(`use catalog.concepts.{ board }
@actor
mutation board registerBoard {
 args {
  boardId string!
 }
 insert {
  id: args.boardId
  ownerUserId: actor.userId
  title: "original"
  status: "live"
 }
}
@requiresCapability("execute","app:first/publish")
mutation board publishRegisteredBoard {
 args {
  boardId string!
  title string!
 }
 update {
  id: args.boardId
  title: args.title
 }
}
`)},
	})
	RegisterOrganizationOwned(catalogBoard, "app:first")
	t.Cleanup(func() { UnregisterOrganizationOwned(catalogBoard) })
	a, b, _, _, _ := twoReplicaEngines(t)
	seedSelfAccount(t, a, "owner")
	roles := map[string]auth.Role{"owner": auth.RoleOwner, "dev": auth.RoleDeveloper, "admin": auth.RoleAdmin}
	for user, role := range roles {
		seedPrincipal(t, a, user, role)
	}
	installAppsCatalog(t)
	withWriteGuard(t, catalogBoard, func(ctx context.Context, w *GuardedWrite) error {
		if w.Mutation == "publishRegisteredBoard" && !w.OrganizationCapable(stringFromAny(w.Row()["accountId"]), auth.VerbExecute, "app:first/publish") {
			return errors.New("publishing requires the organization's grant")
		}
		return nil
	})
	for _, creator := range []string{"owner", "dev"} {
		_, err := b.Execute(ownSession(t, b, creator, roles[creator]), fmt.Sprintf(`mutation registerBoard(boardId: %q)`, creator))
		require.NoError(t, err)
		row := storedVersionOf(t, a, catalogBoard, creator)
		require.Equal(t, creator, BareShortId(stringFromAny(row["ownerUserId"])))
		require.Equal(t, conceptAccount+":self", row["accountId"])
	}
	for _, caller := range []string{"owner", "dev", "admin"} {
		for _, id := range []string{"owner", "dev"} {
			call := fmt.Sprintf(`query registeredBoardById(boardId: %q)`, id)
			require.True(t, rootsVisibleTo(t, b, ownSession(t, b, caller, roles[caller]), call)[id], "%s reading %s's self-account row", caller, id)
			change := fmt.Sprintf(`mutation publishRegisteredBoard(boardId: %q, title: %q)`, id, caller)
			_, err := b.Execute(ownSession(t, b, caller, roles[caller]), change)
			if caller == "admin" {
				require.ErrorIs(t, err, ErrCapabilityNotHeld)
			} else {
				require.NoError(t, err)
			}
			row := storedVersionOf(t, a, catalogBoard, id)
			require.Equal(t, id, BareShortId(stringFromAny(row["ownerUserId"])))
			if caller == "admin" {
				require.Equal(t, "dev", row["title"])
			} else {
				require.Equal(t, caller, row["title"])
			}
		}
	}
}
