package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// A site, a mailing or another row of the instance's own organization can
// still name the Instance Owner after somebody else took the organization
// over. What the server does for such a row with nobody reading goes on,
// whatever role the new owner gives that person, and the person's own
// requests gain nothing from it.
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

	// borrowed is what the server does in the operator's name for a row of the
	// organization, marked as unattended work for account.
	borrowed := func(on *MemQLEngine, account string) context.Context {
		c := auth.ContextWithUserActor(auth.ContextWithClientOrigin(ctx), "operator")
		c = auth.ContextWithCallAccount(c, "self")
		return contextWithAccountScopeMemo(auth.ContextWithUnattendedAccount(c, account), on)
	}
	marked := func(on *MemQLEngine) context.Context { return borrowed(on, "self") }
	unmarked := func(on *MemQLEngine) context.Context { return borrowed(on, "") }
	elsewhere := func(on *MemQLEngine) context.Context { return borrowed(on, "third") }
	own := func(on *MemQLEngine) context.Context { return ownSession(t, on, "operator", auth.RoleOwner) }

	works := func(state string, caller func(*MemQLEngine) context.Context, want bool) {
		t.Helper()
		for replica, on := range map[string]*MemQLEngine{"one": e, "two": other} {
			id := state + "-" + replica
			require.Equal(t, want, on.OrganizationCapable(caller(on), "self", auth.VerbUpdate, auth.ResourceData), "%s: change data", id)
			require.Equal(t, want, on.OrganizationCapable(caller(on), "self", auth.VerbExecute, "app:first/publish"), "%s: use an app", id)

			seedRowIn(t, on, catalogBoard, "stored-"+id, "ownerUserId", userRef("operator"), "self", map[string]any{"title": "before", "status": "live"})
			made := writeBoard(t, on, caller(on), "made-"+id, "operator", "self", "made")
			changed := writeBoard(t, on, caller(on), "stored-"+id, "operator", "self", "after")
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

	act(OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Digest: "proof"})
	act(OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	after := func(role string) {
		t.Helper()
		works(role+"-marked", marked, true)
		works(role+"-unmarked", unmarked, false)
		works(role+"-elsewhere", elsewhere, false)
		works(role+"-own", own, false)
	}
	after("none")

	roster, err := hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", nil)
	require.NoError(t, err)
	_, err = hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", map[string]any{"operation": "members", "role": "viewer", "userIds": []string{"operator"}, "revision": roster["revision"], "remove": false})
	require.NoError(t, err)
	after("viewer")
}
