package memql

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/events"
	"github.com/stretchr/testify/require"
)

// claimedInstance is two replicas of an instance claimed before its two owner
// roles were separate: one person owns it and its organization.
func claimedInstance(t *testing.T) (*MemQLEngine, *MemQLEngine) {
	t.Helper()
	e, other, _, _, _ := twoReplicaEngines(t)
	seedPrincipal(t, e, "operator", auth.RoleOwner)
	seedPrincipal(t, e, "recipient", auth.Role("viewer"))
	seedPrincipal(t, e, "staff", auth.RoleDeveloper)
	seedSelfAccount(t, e, userRef("operator"))
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	seedMembership(t, e, "acct-self", "operator", "active")
	return e, other
}

func ownerFixture(t *testing.T, client string) (*MemQLEngine, *MemQLEngine) {
	t.Helper()
	e, other := claimedInstance(t)
	require.NoError(t, e.StartOwnership(context.Background(), "operator", client))
	return e, other
}

// handOn hands one of the two owner roles on, as the ownership page does once both people
// have shown their passkeys.
func handOn(t *testing.T, e *MemQLEngine, scope, from, to string) {
	t.Helper()
	email := stringFromAny(storedVersionOf(t, e, conceptIdentityUser, to)["primaryEmail"])
	for _, step := range []OwnershipRequest{
		{Actor: from, Action: "invite", Scope: scope, Email: email, Subject: to, Digest: "of-" + scope},
		{Actor: to, Action: "accept", Digest: "of-" + scope},
	} {
		_, err := e.Ownership(context.Background(), answersToo(t, e, step))
		require.NoError(t, err, "%s: %s", scope, step.Action)
	}
}

// AN INVITATION OF SOMEBODY WHO IS SUSPENDED HANDS NOTHING ON. It is good again with their
// sign-in, for as long as it was open anyway.
func TestAnOwnerInvitationWaitsWhileItsSenderIsSuspended(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	invited, sender := storedVersionOf(t, e, conceptIdentityUser, "staff"), storedVersionOf(t, e, conceptIdentityUser, "recipient")
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "invite", Scope: "organization", Email: stringFromAny(invited["primaryEmail"]), Subject: "staff", Digest: "proof"})
	require.NoError(t, err)
	accept := OwnershipRequest{Actor: "staff", Action: "accept", Digest: "proof"}
	is := func(active bool) {
		t.Helper()
		sender["active"] = active
		seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", sender)
	}
	is(false)
	for _, asks := range []OwnershipRequest{{Action: "inspect", Digest: "proof"}, accept} {
		_, err = e.Ownership(ctx, asks)
		require.ErrorIs(t, err, errOwnership, asks.Action)
	}
	is(true)
	_, err = e.Ownership(ctx, accept)
	require.NoError(t, err)
}

func TestIndependentOwnership(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := context.Background()
	op := rankActorCtx("operator", auth.RoleOwner)
	check := func(person, action string) OwnershipView {
		v, err := e.Ownership(ctx, OwnershipRequest{Actor: person, Action: action})
		require.NoError(t, err, action)
		return v
	}
	require.True(t, check("operator", "home").Choose)
	require.True(t, e.MayAccessAccountContent(op, "self"), "an organization that nobody owns yet")
	require.True(t, e.OrganizationCapable(op, "self", auth.VerbRead, auth.ResourceData))
	require.True(t, check("operator", "claim").Reminder)
	require.True(t, e.MayAccessAccountContent(op, "self"))
	require.False(t, check("operator", "home").Reminder)
	require.True(t, check("operator", "snooze").Next.After(time.Now().Add(29*24*time.Hour)))
	v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "home"})
	require.NoError(t, err)
	require.False(t, v.Reminder)
	require.True(t, check("operator", "disable").Disabled)
	require.True(t, check("operator", "enable").Reminder)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "disable"})
	require.Error(t, err)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Digest: "proof"})
	require.NoError(t, err)
	require.True(t, check("operator", "read").Organization)
	_, err = other.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "accept", Digest: "proof"})
	require.Error(t, err)
	v, err = other.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	require.NoError(t, err)
	require.True(t, v.Organization)
	require.False(t, v.Instance)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	require.Error(t, err)
	require.True(t, e.MayAccessAccountContent(op, "self"))
	require.True(t, e.OrganizationCapable(op, "self", auth.VerbDelete, auth.ResourceData))
	require.False(t, e.MayAccessAccountContent(rankActorCtx("staff", auth.RoleDeveloper), "self"))
	a, err := e.PersonAccounts(ctx, "operator")
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Equal(t, "instance-owner", a[0].Role)
	a, err = e.PersonAccounts(ctx, "recipient")
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Equal(t, "organization-owner", a[0].Role)
	require.True(t, e.MayAccessAccountContent(rankActorCtx("recipient", auth.Role("viewer")), "self"))
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
	require.Error(t, err)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "invite", Scope: "instance", Email: "staff@example.test", Digest: "proof2"})
	require.Error(t, err)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "proof2"})
	require.NoError(t, err)
	v, err = e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof2"})
	require.NoError(t, err)
	require.True(t, v.Instance && v.Organization)
	require.True(t, check("recipient", "home").Reminder)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
	require.Error(t, err)
}

// Whoever is about to make a way to sign in as somebody asks whether that person owns
// the organization apart from the instance. It is said by the rows as they stand on
// every replica, whoever asks, and a read that failed is no "no".
func TestWhoOwnsTheOrganizationApartFromTheInstance(t *testing.T) {
	e, other := claimedInstance(t)
	ctx := context.Background()
	owners := func() (who []string) {
		t.Helper()
		for _, person := range []string{"operator", "recipient", "staff", "nobody-with-such-an-id", ""} {
			owns, err := e.IsSeparateOrganizationOwner(ctx, person)
			require.NoError(t, err, person)
			for name, ask := range map[string]func() (bool, error){
				"the whole id":      func() (bool, error) { return e.IsSeparateOrganizationOwner(ctx, userRef(person)) },
				"the other replica": func() (bool, error) { return other.IsSeparateOrganizationOwner(ctx, person) },
			} {
				same, err := ask()
				require.NoError(t, err, "%s, %s", person, name)
				require.Equal(t, owns, same, "%s, %s", person, name)
			}
			if owns {
				who = append(who, person)
			}
		}
		return who
	}
	require.Empty(t, owners(), "while the two owner roles are one")
	require.NoError(t, e.StartOwnership(ctx, "operator", ""))
	require.Empty(t, owners(), "while the organization has no owner")
	handOn(t, e, "organization", "operator", "recipient")
	require.Equal(t, []string{"recipient"}, owners())

	// They own it while they are suspended as well.
	row := storedVersionOf(t, e, conceptIdentityUser, "recipient")
	row["active"] = false
	seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", row)
	require.Equal(t, []string{"recipient"}, owners(), "suspended")
	row["active"] = true
	seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", row)

	handOn(t, e, "organization", "recipient", "staff")
	require.Equal(t, []string{"staff"}, owners(), "handed on")

	stopped, stop := context.WithCancel(ctx)
	stop()
	for name, ask := range map[string]func() (bool, error){
		"a read that failed": func() (bool, error) { return e.IsSeparateOrganizationOwner(stopped, "recipient") },
		"no database":        func() (bool, error) { return (&MemQLEngine{}).IsSeparateOrganizationOwner(ctx, "recipient") },
		"no engine":          func() (bool, error) { return (*MemQLEngine)(nil).IsSeparateOrganizationOwner(ctx, "recipient") },
	} {
		owns, err := ask()
		require.Error(t, err, name)
		require.False(t, owns, name)
	}
	// A row that says nothing that can be read is no answer either.
	_, err := e.database().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = '[]' WHERE concept = ?`, conceptAccount)
	require.NoError(t, err)
	_, err = e.IsSeparateOrganizationOwner(ctx, "staff")
	require.Error(t, err, "a row that is no record")
}

func TestManagedOwnership(t *testing.T) {
	e, _ := ownerFixture(t, "recipient@example.test")
	for _, r := range []OwnershipRequest{
		{Actor: "operator", Action: "claim"},
		{Actor: "operator", Action: "invite", Scope: "organization", Email: "staff@example.test", Digest: "a"},
		{Actor: "operator", Action: "invite", Scope: "instance", Email: "recipient@example.test", Digest: "b"},
	} {
		_, err := e.Ownership(context.Background(), r)
		require.Error(t, err)
	}
}

func TestOwnershipInterval(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var p ownershipPreference
	require.True(t, p.show(now))
	require.False(t, p.show(now.Add(30*24*time.Hour-time.Nanosecond)))
	require.True(t, p.show(now.Add(30*24*time.Hour)))
	p.Disabled = true
	require.False(t, p.show(now.Add(90*24*time.Hour)))
}

func TestOrganizationApprovalIsIndependentOfClusterRole(t *testing.T) {
	e, other := ownerFixture(t, "recipient@example.test")
	ctx := context.Background()
	invite := func(actor, target string) {
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: actor, Action: "invite", Scope: "organization", Email: target + "@example.test", Digest: "proof", Subject: target})
		require.NoError(t, err)
		_, err = other.Ownership(ctx, OwnershipRequest{Actor: target, Action: "accept", Digest: "proof"})
		require.NoError(t, err)
	}
	invite("operator", "recipient")
	dev := rankActorCtx("staff", auth.RoleDeveloper)
	business := rankActorCtx("recipient", auth.Role("viewer"))
	require.True(t, e.OrganizationCapable(business, "self", "update", auth.ResourceData))
	require.False(t, e.MayAccessAccountContent(dev, "self"))
	_, err := hierarchyCall(t, e, "staff", auth.RoleDeveloper, "self", nil)
	require.Error(t, err)
	roster, err := hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", nil)
	require.NoError(t, err)
	for _, remove := range []bool{false, true} {
		roster, err = hierarchyCall(t, e, "recipient", auth.Role("viewer"), "self", map[string]any{"operation": "members", "role": "viewer", "userIds": []string{"staff"}, "revision": roster["revision"], "remove": remove})
		require.NoError(t, err)
		require.Equal(t, !remove, other.MayAccessAccountContent(dev, "self"))
		require.False(t, other.OrganizationCapable(dev, "self", "update", auth.ResourceData))
		require.False(t, other.OrganizationCapable(dev, "self", "execute", "app:deployables/sales"))
	}
	seedPrincipal(t, e, "next", auth.Role("viewer"))
	invite("recipient", "next")
	require.False(t, other.MayAccessAccountContent(business, "self"))
	require.True(t, other.MayAccessAccountContent(rankActorCtx("next", auth.Role("viewer")), "self"))
}

// A role in the organization stops being an instance role once the two owner
// roles are separate, so a Developer who becomes the Organization Owner can
// give the Instance Owner any role there, and take it back. The Instance Owner
// opens the organization with it and without.
func TestADeveloperWhoOwnsTheOrganizationPlacesTheInstanceOwner(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := context.Background()
	for _, r := range []OwnershipRequest{
		{Actor: "operator", Action: "claim"},
		{Actor: "operator", Action: "invite", Scope: "organization", Subject: "staff", Email: "staff@example.test", Digest: "proof"},
		{Actor: "staff", Action: "accept", Digest: "proof"},
	} {
		_, err := e.Ownership(ctx, r)
		require.NoError(t, err, r.Action)
	}
	op := rankActorCtx("operator", auth.RoleOwner)
	roster, err := hierarchyCall(t, e, "staff", auth.RoleDeveloper, "self", nil)
	require.NoError(t, err)
	for _, role := range []string{"developer", "admin", "member", "viewer"} {
		for _, remove := range []bool{false, true} {
			roster, err = hierarchyCall(t, e, "staff", auth.RoleDeveloper, "self", map[string]any{"operation": "members", "role": role, "userIds": []string{"operator"}, "revision": roster["revision"], "remove": remove})
			require.NoError(t, err, role)
			require.Equal(t, !remove, membershipRow(t, other, "acct-self", "operator")["status"] == "active", role)
			require.True(t, other.MayAccessAccountContent(op, "self"), role)
			require.True(t, other.OrganizationCapable(op, "self", auth.VerbUpdate, auth.ResourceData), role)
			v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
			require.NoError(t, err)
			require.True(t, v.Instance, "the Instance Owner keeps their role in the instance")
		}
	}
}

// Beside the name of an owner role a list of accounts carries the person's
// instance role, for the parts that open by it. It never leaves the program.
func TestAnOwnersAccountKeepsTheInstanceRole(t *testing.T) {
	e, _ := claimedInstance(t)
	ctx := context.Background()
	primary := func(person string) PersonAccount {
		t.Helper()
		a, err := e.PersonAccounts(ctx, person)
		require.NoError(t, err)
		require.Len(t, a, 1)
		raw, err := json.Marshal(a[0])
		require.NoError(t, err)
		require.NotContains(t, strings.ToLower(string(raw)), "clusterrole")
		return a[0]
	}
	accept := func(from, to string) {
		t.Helper()
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: from, Action: "invite", Scope: "organization", Subject: to, Email: to + "@example.test", Digest: "proof"})
		require.NoError(t, err)
		_, err = e.Ownership(ctx, OwnershipRequest{Actor: to, Action: "accept", Digest: "proof"})
		require.NoError(t, err)
	}
	require.Equal(t, "owner", primary("operator").Role)
	require.Equal(t, "developer", primary("staff").Role)
	require.Empty(t, primary("staff").ClusterRole)

	require.NoError(t, e.StartOwnership(ctx, "operator", ""))
	accept("operator", "staff")
	require.Equal(t, "instance-owner", primary("operator").Role)
	require.Equal(t, auth.RoleOwner, primary("operator").ClusterRole)
	require.Equal(t, "organization-owner", primary("staff").Role)
	require.Equal(t, auth.RoleDeveloper, primary("staff").ClusterRole)
	accept("staff", "recipient")
	require.Equal(t, "organization-owner", primary("recipient").Role)
	require.Equal(t, auth.Role("viewer"), primary("recipient").ClusterRole)
	accept("recipient", "operator")
	require.Equal(t, "owner", primary("operator").Role)
	require.Empty(t, primary("operator").ClusterRole)
}

// NOBODY GETS AN OWNER ROLE WHOSE ADDRESS WAS NEVER SHOWN: whoever had the link of their
// invitation may be who answers. It is asked when they are invited, and again when they
// accept. A refusal changes nothing, so the same invitation is good once they have shown it.
func TestAnOwnerHasShownTheirAddress(t *testing.T) {
	for _, scope := range []string{"instance", "organization"} {
		t.Run(scope, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			ctx := context.Background()
			_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
			require.NoError(t, err)
			invite := OwnershipRequest{Actor: "operator", Action: "invite", Scope: scope, Email: "invited@example.test", Subject: "invited", Digest: "proof"}
			accept := OwnershipRequest{Actor: "invited", Action: "accept", Digest: "proof"}
			refused := func(engine *MemQLEngine, r OwnershipRequest) {
				t.Helper()
				before := storedVersionOf(t, e, conceptIdentityUser, "invited")
				_, err := engine.Ownership(ctx, r)
				var refusal *BuiltinRefusal
				require.ErrorAs(t, err, &refusal, r.Action)
				require.Equal(t, "address_not_shown", refusal.Code)
				require.Contains(t, refusal.Sentence, "signs in once by email or through the directory first")
				require.Equal(t, before, storedVersionOf(t, e, conceptIdentityUser, "invited"))
			}

			letInByLink(t, e, "invited", nil)
			refused(e, invite)
			v, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "read"})
			require.NoError(t, err)
			require.Empty(t, v.Pending, "a refused invitation is open")

			// Invited all the same, by a node that does not ask.
			letInByLink(t, e, "invited", map[string]any{"letInBy": ""})
			_, err = e.Ownership(ctx, invite)
			require.NoError(t, err)
			letInByLink(t, e, "invited", nil)
			refused(other, accept)

			letInByLink(t, e, "invited", map[string]any{"addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
			v, err = other.Ownership(ctx, accept)
			require.NoError(t, err)
			require.Equal(t, []bool{scope == "instance", scope == "organization"}, []bool{v.Instance, v.Organization})
		})
	}
}

func TestOneReminderAcrossReplicasAndPendingHandoff(t *testing.T) {
	e, replica := ownerFixture(t, "")
	ctx := context.Background()
	run := func(action string) OwnershipView {
		v, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: action})
		require.NoError(t, err)
		return v
	}
	run("claim")
	run("snooze")
	// The database holds an overdue reminder, as if the browser had been
	// closed for more than thirty days.
	_, err := e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{Preference,Next}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)
	invite := func(digest string) {
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Subject: "recipient", Digest: digest})
		require.NoError(t, err)
	}
	invite("cancelled")
	require.False(t, run("home").Reminder)
	require.True(t, run("cancel").Organization)
	_, err = replica.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "cancelled"})
	require.Error(t, err)
	type result struct {
		v   OwnershipView
		err error
	}
	answers := make(chan result, 2)
	for _, engine := range []*MemQLEngine{e, replica} {
		go func() {
			v, err := engine.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "home"})
			answers <- result{v, err}
		}()
	}
	a, b := <-answers, <-answers
	require.NoError(t, a.err)
	require.NoError(t, b.err)
	require.NotEqual(t, a.v.Reminder, b.v.Reminder)
	require.True(t, a.v.Next.Equal(b.v.Next))
	run("disable")
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{LastSent}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)
	invite("expired")
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{Pending,Expires}', '"2020-01-01T00:00:00Z"')`)
	require.NoError(t, err)
	_, err = replica.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "expired"})
	require.Error(t, err)
	v := run("home")
	require.True(t, v.Disabled && v.Organization && v.Instance)
	require.Empty(t, v.Pending)
}

// Where places decide there is nothing to opt in to (TestTheOneOwnerHandsEverythingOn).
func TestUnmigratedInstallationsCannotOptInFromTheBrowser(t *testing.T) {
	authtest.RolesDecide(t)
	e := hierarchyTestEngine(t)
	seedPrincipal(t, e, "operator", auth.RoleOwner)
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"name": "Primary", "domainStatus": "unverified", "status": "active", "ownerUserId": "v1:identity:user:operator"})
	for _, action := range []string{"start", "claim", "home", "disable", "accept"} {
		_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: action})
		require.Error(t, err)
	}
	a, err := e.PersonAccounts(context.Background(), "operator")
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Equal(t, "owner", a[0].Role)
}

// TestOwnershipPrimaryRowBoundary: a record of the organization's that the instance keeps for
// itself is the Instance Owner's, whoever owns the organization. A developer of the instance
// reads none of it, unless the organization took them in.
func TestOwnershipPrimaryRowBoundary(t *testing.T) {
	mountCatalogKinds(t)
	e, replica := ownerFixture(t, "")
	ctx := context.Background()
	seedRowIn(t, e, catalogBin, "sensitive", "ownerUserId", "recipient", "self", nil)
	check := func(person string, role auth.Role, want bool) {
		t.Helper()
		ids := []string{"sensitive"}
		for how, call := range map[string]context.Context{"in person": ownSession(t, replica, person, role), "for them": borrowedRequest(replica, person)} {
			require.Equal(t, want, boundaryRowsSelectedBySQL(t, replica, call, catalogBin, ids)["sensitive"], "%s, %s", person, how)
			require.Equal(t, want, boundaryRowsAdmittedByTheGate(t, replica, call, catalogBin, ids)["sensitive"], "%s, %s", person, how)
		}
	}
	owners := func() {
		t.Helper()
		check("operator", auth.RoleOwner, true)
		check("staff", auth.RoleDeveloper, false)
	}
	owners()
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
	require.NoError(t, err)
	owners()
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Subject: "recipient", Email: "recipient@example.test", Digest: "proof"})
	require.NoError(t, err)
	owners()
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"})
	require.NoError(t, err)
	owners()
}

// asked is each way to write an account's id: as it is, and with its kind before it.
func asked(account string) []string {
	return []string{account, conceptAccount + ":" + account, conceptAccount + ":" + conceptAccount + ":" + account}
}

// TestTheAccountHandsThePrimaryAccountOnToNobody: an account's transfer refuses the
// primary account and says that the ownership page hands it on, while one person has both
// owner roles in one and when the two are separate. So does the preview, whoever is named.
// The account's list tells nobody that they could, and none of it writes anything.
func TestTheAccountHandsThePrimaryAccountOnToNobody(t *testing.T) {
	e, other := claimedInstance(t)
	seedMembership(t, e, "acct-self", "staff", "active")
	for _, roles := range []string{"one", "separate"} {
		if roles == "separate" {
			require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
		}
		versions := allRowVersions(t, e)
		for _, on := range []*MemQLEngine{e, other} {
			for _, id := range asked("self") {
				_, transfer := accessChange(t, on, "operator", auth.RoleOwner, id, map[string]any{"operation": "transfer", "userId": "staff"})
				_, preview := on.PreviewAccountOwnerChange(rankActorCtx("operator", auth.RoleOwner), id, "staff")
				for what, err := range map[string]error{"the transfer": transfer, "the preview": preview} {
					var refusal *BuiltinRefusal
					require.ErrorAs(t, err, &refusal, "the owner roles are %s: %s of %s", roles, what, id)
					require.Equal(t, CodeOwnershipPageRequired, refusal.Code)
					require.Contains(t, refusal.Sentence, "at the ownership page, with the passkey")
				}
			}
			state, err := hierarchyCall(t, on, "operator", auth.RoleOwner, "self", nil)
			require.NoError(t, err)
			require.Equal(t, []any{true, false, false}, []any{state["canManageMembers"], state["canTransfer"], state["canReplaceOwner"]}, "the owner roles are %s", roles)
		}
		require.Equal(t, versions, allRowVersions(t, e), "the owner roles are %s: something was written", roles)
	}
}

// TestAnOrganizationIsTheSameHoweverItsIdIsWritten: the instance's owner reads its people, and
// a developer of the instance, whom the organization has not taken in, reads nothing of it.
func TestAnOrganizationIsTheSameHoweverItsIdIsWritten(t *testing.T) {
	e, _ := ownerFixture(t, "recipient@example.test")
	handOn(t, e, "organization", "operator", "recipient")
	for _, id := range asked("self") {
		roster, err := hierarchyCall(t, e, "operator", auth.RoleOwner, id, nil)
		require.NoError(t, err, id)
		require.Equal(t, []any{"owner", true}, []any{roster["actorRole"], roster["canManageMembers"]}, id)
		_, err = hierarchyCall(t, e, "staff", auth.RoleDeveloper, id, nil)
		require.ErrorContains(t, err, "account_access_refused: this account requires an owner, developer or admin", id)
	}
}

// TestWhatHandingAnOwnerRoleOnLeaves: one entry in the trail, with who took the role over
// and whose the two were before and are after, and word of each row that was written.
// Whoever hears of one of them reads whose the two are now. A role that is good in one
// account alone takes neither over, and nothing is written.
func TestWhatHandingAnOwnerRoleOnLeaves(t *testing.T) {
	for scope, after := range map[string][2]string{
		"instance":     {"recipient", "operator"},
		"organization": {"operator", "recipient"},
	} {
		t.Run(scope, func(t *testing.T) {
			installSeededCatalog(t)
			e, _ := claimedInstance(t)
			writesSeeds(t, e, nil)
			ctx := context.Background()
			require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
			// Whose the instance and the organization are, as a query answers it.
			whose := func() (are [2]string) {
				for i, from := range []struct{ query, field string }{
					{`activeUsers(role: "owner")`, "id"}, {`clientAccountById(accountId: "self")`, "ownerUserId"},
				} {
					res, err := e.Execute(auth.ContextWithInternalOrigin(systemActorContext(ctx)), "query "+from.query)
					require.NoError(t, err)
					rows := MaterializeRows(res)
					require.Len(t, rows, 1, from.query)
					are[i] = BareShortId(stringFromAny(rows[0][from.field]))
				}
				return are
			}
			require.Equal(t, [2]string{"operator", "operator"}, whose())

			var heard [][2]string
			bus := events.NewBus(events.WithLogger(slog.New(aboutToTell(func() { heard = append(heard, whose()) }))))
			t.Cleanup(bus.Close)
			e.SetEventBus(bus)
			for _, kind := range []string{conceptIdentityUser, conceptIdentityGroupMembership, conceptAccount, conceptIdentityAuditEvent} {
				bus.Subscribe(events.BuildTopicWithConcept(events.TopicGraphNodeCreated, kind), func(events.Event) {})
			}
			versions := allRowVersions(t, e)
			handOn(t, e, scope, "operator", "recipient")
			require.Len(t, heard, allRowVersions(t, e)-versions, "each row that was written is announced")
			for _, are := range heard {
				require.Equal(t, after, are)
			}

			rows, err := authorityRows(ctx, e.database(), conceptIdentityAuditEvent)
			require.NoError(t, err)
			var entries []map[string]any
			for _, row := range rows {
				if entry := accountRowPayload(row); entry["action"] == "ownership_accept" {
					entries = append(entries, entry)
				}
			}
			require.Len(t, entries, 1)
			require.Equal(t, []any{"success", userRef("recipient"), "self"}, []any{entries[0]["outcome"], entries[0]["actorUserId"], entries[0]["targetId"]})
			require.Equal(t, map[string]any{
				"previousInstance": "operator", "previousOrganization": "operator", "instance": after[0], "organization": after[1],
			}, entries[0]["detail"])

			runServerMutation(t, systemActorContext(ctx), e, "createRole", map[string]any{"slug": "of-the-account", "name": "Of the account", "rank": 80, "aliases": []string{}, "accountId": "self"})
			require.NoError(t, e.ReloadCapabilityCatalog(ctx))
			seedPrincipal(t, e, "helper", auth.Role("of-the-account"))
			_, err = e.Ownership(ctx, OwnershipRequest{Actor: "recipient", Action: "invite", Scope: scope, Email: "helper@example.test", Subject: "helper", Digest: "to-helper"})
			require.NoError(t, err)
			takes := OwnershipRequest{Actor: "helper", Action: "accept", Digest: "to-helper"}
			versions = allRowVersions(t, e)
			_, err = e.Ownership(ctx, takes)
			require.ErrorIs(t, err, errOwnership)
			require.Equal(t, versions, allRowVersions(t, e))
			// It is their role alone: with another one they take it over.
			seedPrincipal(t, e, "helper", auth.Role("viewer"))
			_, err = e.Ownership(ctx, takes)
			require.NoError(t, err)
		})
	}
}
