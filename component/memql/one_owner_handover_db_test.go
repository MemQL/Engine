package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// storedInstances are the instances that places can find in the store, by how the two owner
// roles are in it. second owns the organization of one of them.
var storedInstances = map[string]struct {
	apart    bool
	second   string
	proposes string
	arrange  func(*testing.T, *MemQLEngine)
}{
	"never separated": {arrange: func(*testing.T, *MemQLEngine) {}},
	"separated": {apart: true, arrange: func(t *testing.T, e *MemQLEngine) {
		require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	}},
	"two owners": {apart: true, second: "second", arrange: func(t *testing.T, e *MemQLEngine) {
		require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
		seedPrincipal(t, e, "second", "viewer")
		handOn(t, e, "organization", "operator", "second")
	}},
	"set up for an address": {apart: true, proposes: "client@example.test", arrange: func(t *testing.T, e *MemQLEngine) {
		require.NoError(t, e.StartOwnership(context.Background(), "operator", "client@example.test"))
	}},
	"set up for an address by places": {proposes: "client@example.test", arrange: func(t *testing.T, e *MemQLEngine) {
		defer auth.SetPlacesDecide(true)()
		require.NoError(t, e.StartOwnership(context.Background(), "operator", "client@example.test"))
	}},
}

// eachStoredInstance runs fn over each of them, on two replicas, where places decide.
func eachStoredInstance(t *testing.T, fn func(t *testing.T, e, other *MemQLEngine, second, proposes string)) {
	for name, is := range storedInstances {
		t.Run(name, func(t *testing.T) {
			e, other := claimedInstance(t)
			is.arrange(t, e)
			placesDecide(t, e)
			require.Equal(t, is.apart, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"] == true)
			fn(t, e, other, is.second, is.proposes)
		})
	}
}

// whoOwns is everybody with the role owner, and whom the primary account names.
func whoOwns(t *testing.T, e *MemQLEngine) (owners []string, named string) {
	t.Helper()
	s, err := loadAccountAccess(context.Background(), e.database(), "self")
	require.NoError(t, err)
	for person, row := range s.users {
		if accountRowPayload(row)["role"] == "owner" {
			owners = append(owners, person)
		}
	}
	return owners, BareShortId(stringFromAny(accountRowPayload(s.account)["ownerUserId"]))
}

func refusesOwnership(t *testing.T, e *MemQLEngine, r OwnershipRequest) {
	t.Helper()
	versions := allRowVersions(t, e)
	_, err := e.Ownership(context.Background(), r)
	require.ErrorIs(t, err, errOwnership, "%s %s by %s", r.Action, r.Scope, r.Actor)
	require.Equal(t, versions, allRowVersions(t, e))
}

// WHERE PLACES DECIDE AN INSTANCE HAS ONE OWNER, WHO HANDS ALL OF IT ON AT ONCE, whatever the
// store has of the two owner roles. After it nobody from before owns anything, also where roles
// decide again.
func TestTheOneOwnerHandsEverythingOn(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, other *MemQLEngine, second, proposes string) {
		ctx := context.Background()
		apart := storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"]
		seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
		seedAccountOwnedBy(t, e, "bystander", "viewer", "elsewhere", "Elsewhere")
		if second != "" {
			seedAccountOwnedBy(t, e, second, "viewer", "seconds", "The second's")
		}
		setTick(t, e, "operator", "first/see", true)

		home, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "home"})
		require.NoError(t, err)
		require.True(t, home.Instance && home.Organization)
		require.False(t, home.Choose || home.Reminder, "there is no second owner to name")
		require.Equal(t, "operator", home.OrganizationName)
		require.Equal(t, []any{proposes, proposes != ""}, []any{home.Recipient, home.Managed})
		require.Empty(t, home.Pending)

		invite := OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"}
		for _, who := range []string{"staff", "second", "recipient"} {
			for _, action := range []string{"home", "invite", "claim", "defer", "disable"} {
				r := invite
				r.Actor, r.Action = who, action
				refusesOwnership(t, e, r)
			}
		}
		for _, action := range []string{"claim", "defer", "snooze", "disable", "enable"} {
			refusesOwnership(t, e, OwnershipRequest{Actor: "operator", Action: action})
		}
		half := invite
		half.Scope = "organization"
		refusesOwnership(t, e, half)

		_, err = e.Ownership(ctx, invite)
		require.NoError(t, err)
		sent, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
		require.NoError(t, err)
		require.Equal(t, []string{"instance", "recipient@example.test"}, []string{sent.Pending, sent.Recipient})
		now, err := other.Ownership(ctx, answersToo(t, e, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"}))
		require.NoError(t, err)
		require.True(t, now.Instance && now.Organization)
		require.False(t, now.Choose || now.Managed)
		require.Empty(t, now.Recipient)

		owners, named := whoOwns(t, e)
		require.Equal(t, []string{"recipient"}, owners)
		require.Equal(t, "recipient", named)
		require.Equal(t, apart, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"])
		require.Equal(t, userRef("recipient"), storedVersionOf(t, e, conceptAccount, "client")["ownerUserId"])
		require.Equal(t, "bystander", storedVersionOf(t, e, conceptAccount, "elsewhere")["ownerUserId"])
		if second != "" {
			require.Equal(t, userRef("recipient"), storedVersionOf(t, e, conceptAccount, "seconds")["ownerUserId"])
		}
		former, err := e.PersonsTicks(ctx, "operator")
		require.NoError(t, err)
		require.Equal(t, auth.PlaceMember, former.Place)
		require.Equal(t, auth.Standing{Place: auth.PlaceMember, Roles: []string{"Stays"}}, former.Standing)
		require.Equal(t, "member", storedVersionOf(t, e, conceptIdentityUser, "operator")["place"])
		for _, who := range []string{"operator", "staff", "second"} {
			refusesOwnership(t, e, OwnershipRequest{Actor: who, Action: "home"})
		}

		off := auth.SetPlacesDecide(false)
		defer off()
		if apart == true {
			for _, who := range []string{"operator", "staff", "second"} {
				refusesOwnership(t, e, OwnershipRequest{Actor: who, Action: "home"})
			}
			both, err := e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "read"})
			require.NoError(t, err)
			require.True(t, both.Instance && both.Organization && !both.Choose)
		} else {
			require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
			require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
		}
		s := boundaryState(t, other, "self")
		require.Equal(t, "recipient", s.owner())
		for _, before := range []string{"operator", second} {
			if before != "" {
				require.Contains(t, []auth.AccountRole{auth.AccountViewer, auth.AccountMember}, s.role(before), "%s is on the team", before)
			}
		}
		off()

		// And back again, the same way.
		handOn(t, e, "instance", "recipient", "operator")
		owners, named = whoOwns(t, other)
		require.Equal(t, []string{"operator"}, owners)
		require.Equal(t, "operator", named)
	})
}

// The setting only names whom the page proposes. The installer is the Owner until they have
// handed on, to that address or to another one.
func TestTheProposedAddressTakesTheInstanceOver(t *testing.T) {
	for _, name := range []string{"set up for an address", "set up for an address by places"} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			storedInstances[name].arrange(t, e)
			placesDecide(t, e)
			seedPrincipal(t, e, "client", "viewer")
			read := func(person string) OwnershipView {
				t.Helper()
				v, err := e.Ownership(context.Background(), OwnershipRequest{Actor: person, Action: "read"})
				require.NoError(t, err)
				return v
			}
			require.Equal(t, "client@example.test", read("operator").Recipient)
			handOn(t, e, "instance", "operator", "client")
			owners, named := whoOwns(t, e)
			require.Equal(t, []string{"client"}, owners)
			require.Equal(t, "client", named)
			require.False(t, read("client").Managed)
			require.Empty(t, read("client").Recipient)
		})
	}
}

// A setup that began with the other setting is finished with the one that the nodes have now.
func TestASetupGoesOnAfterTheSettingHasChanged(t *testing.T) {
	for name, places := range map[string]bool{"to places": true, "to roles": false} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			ctx := context.Background()
			t.Cleanup(auth.SetPlacesDecide(!places))
			require.NoError(t, e.StartOwnership(ctx, "operator", "client@example.test"))
			auth.SetPlacesDecide(places)
			require.NoError(t, e.StartOwnership(ctx, "operator", "client@example.test"))
			v, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
			require.NoError(t, err)
			require.Equal(t, []any{true, places, !places, true, "client@example.test"}, []any{v.Instance, v.Organization, v.Choose, v.Managed, v.Recipient})
		})
	}
}

// A setup that was interrupted goes on, and nobody is proposed their own address.
func TestAnInstanceIsSetUpWithOneOwner(t *testing.T) {
	e, other := claimedInstance(t)
	placesDecide(t, e)
	ctx := context.Background()
	read := func() OwnershipView {
		t.Helper()
		v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
		require.NoError(t, err)
		return v
	}
	require.False(t, read().Started)
	require.Error(t, e.StartOwnership(ctx, "recipient", ""))
	require.False(t, read().Started)
	for range 2 {
		require.NoError(t, e.StartOwnership(ctx, "operator", "client@example.test"))
		require.True(t, read().Started)
		require.Equal(t, "client@example.test", read().Recipient)
	}
	require.NoError(t, e.StartOwnership(ctx, "operator", "operator@example.test"))
	require.Empty(t, read().Recipient)
	require.Nil(t, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"])
}

// The home page has the hand-over as a task where the ownership page is open, and nothing of
// a second owner.
func TestTheOneOwnersTasks(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, _ *MemQLEngine, _, proposes string) {
		offers := func(person string, role auth.Role) []OwnershipOffer {
			t.Helper()
			v, err := e.OwnershipOffers(discoveryPerson(person, role, "self"))
			require.NoError(t, err)
			return v
		}
		if storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"] == nil && proposes == "" {
			require.Empty(t, offers("operator", auth.RoleOwner), "the page is not open")
			require.NoError(t, e.OpenOwnershipPage(context.Background(), nothingToRecord, nothingMissing))
		}
		require.Equal(t, []OwnershipOffer{{Action: "transfer", Scope: "instance"}}, offers("operator", auth.RoleOwner))
		require.Empty(t, offers("staff", "viewer"))
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
		require.NoError(t, err)
		require.Equal(t, []OwnershipOffer{{Action: "cancel", Scope: "instance"}}, offers("operator", auth.RoleOwner))
	})
}

// An invitation gives what it said when it was sent: one of the two roles, or everything.
func TestAnInvitationGivesWhatItSaid(t *testing.T) {
	for name, places := range map[string]bool{"sent where places decide": true, "sent where roles decide": false} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
			placesDecide(t, e)
			accept := OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"}
			t.Cleanup(auth.SetPlacesDecide(places))
			_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"})
			require.NoError(t, err)
			back := auth.SetPlacesDecide(!places)
			refusesOwnership(t, e, accept)
			back()
			_, err = e.Ownership(context.Background(), answersToo(t, e, accept))
			require.NoError(t, err)
		})
	}
}

// AN INVITATION TO EVERYTHING IS NONE FOR v1.0.0-alpha.10, which reads the row "self" and would hand on
// one role by it. older is that version's reading of the row and its rule about an invitation, as
// they stand in its ownership.go (579de835).
func TestAnOlderVersionRefusesAnInvitationToEverything(t *testing.T) {
	older := func(raw []byte, tech, business, digest string) bool {
		var state struct {
			Client  string
			Pending struct {
				Scope, Issuer, Email, Subject, Digest string
				Passkey                               string `json:",omitempty"`
				Expires                               time.Time
			}
		}
		require.NoError(t, json.Unmarshal(raw, &state))
		pending := &state.Pending
		open := time.Now().UTC().Before(pending.Expires) && pending.Scope != ""
		mayInvite := func(scope, who string) bool {
			switch scope {
			case "instance":
				return business != "" && who == tech
			case "organization":
				return who == business && business != "" || business == "" && who == tech
			}
			return false
		}
		return open && digest != "" && digest == pending.Digest && mayInvite(pending.Scope, pending.Issuer)
	}
	for name, places := range map[string]bool{"to one role": false, "to everything": true} {
		for _, second := range []string{"operator", "second"} {
			t.Run(name+", the organization is the "+second+"'s", func(t *testing.T) {
				e, _ := claimedInstance(t)
				if second == "operator" {
					require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
				} else {
					storedInstances["two owners"].arrange(t, e)
				}
				t.Cleanup(auth.SetPlacesDecide(places))
				_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
				require.NoError(t, err)
				var raw []byte
				require.NoError(t, e.database().QueryRow("SELECT state FROM identity_ownership WHERE account_id='self'").Scan(&raw))
				require.Equal(t, !places, older(raw, "operator", second, "proof"), "%s", raw)
			})
		}
	}
}

// Whoever has no place takes nothing over.
func TestASuspendedPersonIsHandedNothing(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, _ *MemQLEngine, _, _ string) {
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"})
		require.NoError(t, err)
		row := storedVersionOf(t, e, conceptIdentityUser, "recipient")
		row["suspendedAt"] = "2026-01-01T00:00:00Z"
		seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", row)
		refusesOwnership(t, e, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	})
}

// A Manager whom the organization names as its owner stays a Manager.
func TestAManagerKeepsTheirPlaceWhenTheInstanceIsHandedOn(t *testing.T) {
	e, _ := claimedInstance(t)
	storedInstances["two owners"].arrange(t, e)
	placesDecide(t, e)
	row := storedVersionOf(t, e, conceptIdentityUser, "second")
	row["place"] = "manager"
	seedAuthorityFixture(t, e, conceptIdentityUser, "second", row)
	handOn(t, e, "instance", "operator", "recipient")
	manager, err := e.PersonsTicks(context.Background(), "second")
	require.NoError(t, err)
	require.Equal(t, auth.PlaceManager, manager.Place)
}

// Two who accept at once, on two replicas, end in one Owner.
func TestTheInstanceIsTakenOverOnce(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, other *MemQLEngine, _, _ string) {
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
		require.NoError(t, err)
		answers := make(chan error, 2)
		accept := answersToo(t, e, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
		for _, on := range []*MemQLEngine{e, other} {
			go func() {
				_, err := on.Ownership(context.Background(), accept)
				answers <- err
			}()
		}
		a, b := <-answers, <-answers
		require.True(t, (a == nil) != (b == nil), "%v, %v", a, b)
		owners, named := whoOwns(t, e)
		require.Equal(t, []string{"recipient"}, owners)
		require.Equal(t, "recipient", named)
	})
}

// A hand-over that fails at any of its writes changes nothing, and the invitation stays good.
func TestAHandoverThatFailsChangesNothing(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, _ *MemQLEngine, _, _ string) {
		ctx := context.Background()
		database := func(statement string) {
			t.Helper()
			_, err := e.database().ExecContext(ctx, statement)
			require.NoError(t, err)
		}
		seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
		setTick(t, e, "operator", "first/see", true)
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
		require.NoError(t, err)
		accept := answersToo(t, e, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
		database("CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the store failed''; END'")
		for _, at := range [][2]string{
			{`"MemoryNodes"`, `NEW.concept = 'v1:identity:user' AND NEW.payload->>'role' = 'owner'`},
			{`"MemoryNodes"`, `NEW.concept = 'v1:rbac:tick'`},
			{`"MemoryNodes"`, `NEW.concept = 'v1:accounts:account' AND NEW.id LIKE '%self'`},
			{`"MemoryNodes"`, `NEW.concept = 'v1:accounts:account' AND NEW.id LIKE '%client'`},
			{`"MemoryNodes"`, `NEW.concept = 'v1:identity:auditEvent' AND NEW.payload->>'action' = 'ownership_accept'`},
			{"identity_ownership", "true"},
		} {
			database("CREATE TRIGGER fails BEFORE INSERT ON " + at[0] + " FOR EACH ROW WHEN (" + at[1] + ") EXECUTE FUNCTION fails()")
			versions := allRowVersions(t, e)
			_, err = e.Ownership(ctx, accept)
			require.ErrorContains(t, err, "the store failed", at[1])
			require.False(t, OwnershipRefused(err))
			require.Equal(t, versions, allRowVersions(t, e), at[1])
			database("DROP TRIGGER fails ON " + at[0])
		}
		owners, _ := whoOwns(t, e)
		require.Equal(t, []string{"operator"}, owners)
		_, err = e.Ownership(ctx, accept)
		require.NoError(t, err)
	})
}

// A hand-over by roles moves no client account, and one of everything only those of the two owners
// that it finds. The owner of the instance transfers what an earlier one still has.
func TestAnOwnerFromBeforeBothKeepsTheirClientAccounts(t *testing.T) {
	e, _ := claimedInstance(t)
	storedInstances["two owners"].arrange(t, e)
	seedPrincipal(t, e, "third", "viewer")
	seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
	handOn(t, e, "instance", "operator", "recipient")
	seedAccountOwnedBy(t, e, "recipient", auth.RoleOwner, "later", "Later")
	placesDecide(t, e)
	handOn(t, e, "instance", "recipient", "third")
	require.Equal(t, userRef("third"), storedVersionOf(t, e, conceptAccount, "later")["ownerUserId"])
	require.Equal(t, "operator", BareShortId(stringFromAny(storedVersionOf(t, e, conceptAccount, "client")["ownerUserId"])))
}

// The installer opens the ownership page of an instance that was claimed without one, once, and
// can close it again. Neither changes who owns anything.
func TestTheInstallerOpensTheOwnershipPage(t *testing.T) {
	e, other := claimedInstance(t)
	placesDecide(t, e)
	ctx := context.Background()
	account := storedVersionOf(t, e, conceptAccount, "self")
	started := func() bool {
		v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
		require.NoError(t, err)
		return v.Started
	}
	require.ErrorContains(t, e.CloseOwnershipPage(ctx, nothingToRecord), "not open")
	for range 2 {
		require.NoError(t, e.OpenOwnershipPage(ctx, nothingToRecord, nothingMissing))
		require.True(t, started())
		require.ErrorContains(t, other.OpenOwnershipPage(ctx, nothingToRecord, nothingMissing), "already open")
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
		require.NoError(t, err)
		require.ErrorContains(t, e.CloseOwnershipPage(ctx, nothingToRecord), "cancel it first")
		_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "cancel"})
		require.NoError(t, err)
		require.NoError(t, other.CloseOwnershipPage(ctx, nothingToRecord))
		require.False(t, started())
	}
	require.Equal(t, account, storedVersionOf(t, e, conceptAccount, "self"))
	require.Equal(t, map[string]any{"actor": "installer", "instance": "operator", "organization": "operator"}, installerAudit(t, e)["ownership_open"]["detail"])

	// What is recorded with it and the page go together.
	failed := errors.New("not recorded")
	require.ErrorIs(t, e.OpenOwnershipPage(ctx, func(context.Context, *sql.Tx) error { return failed }, nothingMissing), failed)
	require.False(t, started())
	seedPrincipal(t, e, "second", auth.RoleOwner)
	require.ErrorContains(t, e.OpenOwnershipPage(ctx, nothingToRecord, nothingMissing), "exactly one active Owner")
}

// Closing it makes two roles that are still apart in the store one again.
func TestClosingTheOwnershipPageOfSeparateRoles(t *testing.T) {
	e, _ := claimedInstance(t)
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	placesDecide(t, e)
	require.ErrorContains(t, e.OpenOwnershipPage(context.Background(), nothingToRecord, nothingMissing), "already open")
	require.NoError(t, e.CloseOwnershipPage(context.Background(), nothingToRecord))
	require.Nil(t, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"])
	_, settings := installerLeaves(t, e)
	require.Zero(t, settings)
}

// The way back takes what both ways of deciding have stored of the page, and waits for an
// invitation in either.
func TestTheWayBackTakesBothPages(t *testing.T) {
	const page, one = "not open", "not separate"
	for name, places := range map[string]bool{"where places decide": true, "where roles decide": false} {
		t.Run(name, func(t *testing.T) {
			e, _ := claimedInstance(t)
			ctx := context.Background()
			undo, nothing := e.UndoSeparateOwnership, one
			if places {
				undo, nothing = e.CloseOwnershipPage, page
			}
			openIn := func(row, until string) {
				t.Helper()
				_, err := e.database().ExecContext(ctx, `UPDATE identity_ownership SET state = state || jsonb_build_object('Pending', jsonb_build_object('Scope', 'instance', 'Expires', ?::text)) WHERE account_id = ?`, until, row)
				require.NoError(t, err)
			}
			for _, apart := range []bool{false, true} {
				back := auth.SetPlacesDecide(true)
				require.NoError(t, e.OpenOwnershipPage(ctx, nothingToRecord, nothingMissing))
				back()
				rows := []string{"instance"}
				if apart {
					require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
					rows = append(rows, "self")
				}
				back = auth.SetPlacesDecide(places)
				for _, row := range rows {
					openIn(row, "2099-01-01T00:00:00Z")
					versions, settings := installerLeaves(t, e)
					require.ErrorContains(t, undo(ctx, nothingToRecord), "cancel it first", row)
					versionsAfter, settingsAfter := installerLeaves(t, e)
					require.Equal(t, []any{versions, settings}, []any{versionsAfter, settingsAfter})
					openIn(row, "2020-01-01T00:00:00Z")
				}
				require.NoError(t, undo(ctx, nothingToRecord))
				_, settings := installerLeaves(t, e)
				require.Zero(t, settings)
				require.Nil(t, storedVersionOf(t, e, conceptAccount, "self")["separateOwnership"])
				require.ErrorContains(t, undo(ctx, nothingToRecord), nothing)
				back()
			}
		})
	}
}

// Once the roles are apart nobody can cancel an invitation to everything, so it is over.
func TestSeparatingTheRolesEndsAnInvitationToEverything(t *testing.T) {
	e, _ := claimedInstance(t)
	ctx := context.Background()
	back := auth.SetPlacesDecide(true)
	require.NoError(t, e.OpenOwnershipPage(ctx, nothingToRecord, nothingMissing))
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof"})
	require.NoError(t, err)
	back()
	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	require.NoError(t, e.UndoSeparateOwnership(ctx, nothingToRecord))
}

// Of a key that waits its person hears, and the Owner. Whom the organization names beside them is no
// owner here: no letter goes to them, and their screen says nothing.
func TestOnlyTheOwnerHearsOfARecoveryKey(t *testing.T) {
	for whose, told := range map[string][]string{"operator": {"operator"}, "staff": {"operator", "staff"}, "second": {"operator", "second"}} {
		t.Run("a key of "+whose, func(t *testing.T) {
			e, _ := claimedInstance(t)
			storedInstances["two owners"].arrange(t, e)
			placesDecide(t, e)
			seedPasskey(t, e, whose, "theirs")
			seedRecoveryKey(t, e, "operator", "fetched", nil)
			seedRecoveryKey(t, e, whose, "the-key", nil)
			asked, err := e.AskToUseRecoveryKey(context.Background(), recoveryAt(theMoment()))
			require.NoError(t, err)
			require.Equal(t, whose == "operator", asked.Owns == "instance")
			require.NotEqual(t, "organization", asked.Owns)
			var letters []ToldOfRecovery
			for _, person := range told {
				letters = append(letters, ToldOfRecovery{Address: person + "@example.test", Own: person == whose})
			}
			require.ElementsMatch(t, letters, asked.Tell)
			for _, person := range []string{"operator", "staff", "second"} {
				require.Equal(t, slices.Contains(told, person), newsOf(t, e, person) != nil, person)
			}
		})
	}
}
