package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// A site, a mailing or another row of the instance's own organization can
// still name somebody who owned it after they handed it on. What the server
// does for such a row with nobody reading goes on, whatever role the new owner
// gives that person, and the person's own requests gain nothing from it. The
// Instance Owner loses nothing by handing it on.
func TestUnattendedWorkOutlivesAnOrganizationHandover(t *testing.T) {
	mountCatalogKinds(t)
	e, other := ownerFixture(t, "")
	installAppsCatalog(t)
	ctx := context.Background()
	act := func(r OwnershipRequest) {
		t.Helper()
		_, err := e.Ownership(ctx, r)
		require.NoError(t, err, r.Action)
	}

	// who is the person named, a developer of the instance in the end.
	who, role := "operator", auth.RoleOwner
	// borrowed is what the server does in their name for a row of the
	// organization, marked as unattended work for account.
	borrowed := func(on *MemQLEngine, account string) context.Context {
		c := auth.ContextWithUserActor(auth.ContextWithClientOrigin(ctx), who)
		c = auth.ContextWithCallAccount(c, "self")
		return contextWithAccountScopeMemo(auth.ContextWithUnattendedAccount(c, account), on)
	}
	marked := func(on *MemQLEngine) context.Context { return borrowed(on, "self") }
	unmarked := func(on *MemQLEngine) context.Context { return borrowed(on, "") }
	elsewhere := func(on *MemQLEngine) context.Context { return borrowed(on, "third") }
	own := func(on *MemQLEngine) context.Context { return ownSession(t, on, who, role) }

	works := func(state string, caller func(*MemQLEngine) context.Context, want bool) {
		t.Helper()
		for replica, on := range map[string]*MemQLEngine{"one": e, "two": other} {
			id := who + "-" + state + "-" + replica
			require.Equal(t, want, on.OrganizationCapable(caller(on), "self", auth.VerbUpdate, auth.ResourceData), "%s: change data", id)
			require.Equal(t, want, on.OrganizationCapable(caller(on), "self", auth.VerbExecute, "app:first/publish"), "%s: use an app", id)

			seedRowIn(t, on, catalogBoard, "stored-"+id, "ownerUserId", userRef(who), "self", map[string]any{"title": "before", "status": "live"})
			made := writeBoard(t, on, caller(on), "made-"+id, who, "self", "made")
			changed := writeBoard(t, on, caller(on), "stored-"+id, who, "self", "after")
			title := storedBoardTitle(t, on, "stored-"+id)
			if want {
				require.NoError(t, made, "%s: make a row", id)
				require.NoError(t, changed, "%s: change a row", id)
				require.Equal(t, "after", title, id)
				continue
			}
			require.Error(t, made, "%s: make a row", id)
			require.Error(t, changed, "%s: change a row", id)
			require.Equal(t, "before", title, "%s: a refused change was stored", id)
		}
	}

	act(OwnershipRequest{Actor: "operator", Action: "claim"})
	works("both-marked", marked, true)
	works("both-own", own, true)

	handOn(t, e, "organization", "operator", "staff")
	for what, caller := range map[string]func(*MemQLEngine) context.Context{"marked": marked, "unmarked": unmarked, "elsewhere": elsewhere, "own": own} {
		works("handed-on-"+what, caller, true)
	}

	who, role = "staff", auth.RoleDeveloper
	works("owns-marked", marked, true)
	works("owns-own", own, true)
	handOn(t, e, "organization", "staff", "recipient")
	after := func(place string) {
		t.Helper()
		works(place+"-marked", marked, true)
		works(place+"-unmarked", unmarked, false)
		works(place+"-elsewhere", elsewhere, false)
		works(place+"-own", own, false)
	}
	after("none")

	roster, err := hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", nil)
	require.NoError(t, err)
	_, err = hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", map[string]any{"operation": "members", "role": "viewer", "userIds": []string{"staff"}, "revision": roster["revision"], "remove": false})
	require.NoError(t, err)
	after("viewer")
}
