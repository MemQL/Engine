package memql

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// teamRole is a new role that holds these, by its id.
func teamRole(t *testing.T, e *MemQLEngine, owner, name string, holds ...string) string {
	t.Helper()
	made, err := e.ChangeRoles(context.Background(), owner, RoleChange{Does: RoleSaved, Name: name, Permissions: holds})
	require.NoError(t, err)
	return made.Role.ID
}

// WHOEVER IS ADDED BY HAND HAS A ROLE from the first moment, which whoever adds them chose, in
// their own session. Without one nobody is added.
func TestWhoeverIsAddedByHandHasARole(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	changePerson(t, e, "stranger", `{place: "manager"}`)
	reads, publishes := teamRole(t, e, "primary-owner", "Reads", "first/see"), teamRole(t, e, "primary-owner", "Publishes", "first/publish")
	add := func(ctx context.Context, person, roles string) error {
		_, err := e.Execute(ctx, fmt.Sprintf(`mutation createUser(userId: %q, displayName: "N", primaryEmail: "%s@example.test"%s)`, person, person, roles))
		return err
	}
	both := fmt.Sprintf(`, roleIds: [%q, "v1:rbac:permissionSet:%s"]`, reads, publishes)
	for _, who := range []string{"primary-owner", "stranger"} {
		by := request(e, signedInOn(t, e, who))
		require.NoError(t, add(by, "added-by-"+who, both))
		is, err := e.PersonsTicks(context.Background(), "added-by-"+who)
		require.NoError(t, err)
		assert.Equal(t, auth.PlaceMember, is.Place)
		assert.ElementsMatch(t, []string{reads, publishes}, roleIDs(is.Roles))
		stored := storedUserPayload(t, e, "added-by-"+who)
		assert.Equal(t, []any{"member", who}, []any{stored["place"], stored["broughtInBy"]})
		for code, roles := range map[string]string{"role_missing": "", "role_unknown": `, roleIds: ["not-here"]`} {
			versions := allRowVersions(t, e)
			err := add(by, "nobody-by-"+who, roles)
			var refusal *BuiltinRefusal
			require.ErrorAs(t, err, &refusal)
			assert.Equal(t, code, refusal.Code)
			assert.Equal(t, versions, allRowVersions(t, e), "nothing is stored")
		}
	}
	require.Error(t, add(request(e, signedInOn(t, e, "member")), "by-a-member", both))
	badge, err := signInOn(t, e, "primary-owner", map[string]any{"class": auth.ForwardedClassBadge})
	require.NoError(t, err)
	require.Error(t, add(request(e, badge), "by-a-badge", both))
}

// THE LOG SAYS WHAT SOMEBODY NEW GAINED, which is what their roles give, and not what a role
// only names: money, or a permission that no app here declares.
func TestTheLogSaysWhatSomebodyNewGained(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	role := teamRole(t, e, "primary-owner", "Reads", "first/publish", "first/see")
	_, err := e.database().ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{permissions}', '["first/publish", "first/see", "gone/see"]') WHERE id = ?`, conceptTeamRole+":"+role)
	require.NoError(t, err)
	declared := func(money auth.MoneyAnswer) auth.Permission {
		return auth.Permission{ID: "publish", Says: "Publish", For: auth.ForTeam, Money: money, Opens: []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:first/publish"}}}
	}
	auth.UnregisterPermissions("first")
	auth.RegisterPermissions("first", auth.Own, declared(auth.IsMoney),
		auth.Permission{ID: "see", Says: "See", For: auth.ForTeam, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: "read", Resource: "app:first"}}})
	_, err = e.Execute(request(e, signedInOn(t, e, "primary-owner")), fmt.Sprintf(`mutation createUser(userId: "kit", displayName: "Kit", primaryEmail: "kit@example.test", roleIds: [%q])`, role))
	require.NoError(t, err)
	var gained string
	require.NoError(t, e.database().QueryRowContext(context.Background(), `SELECT payload->'detail'->>'gained' FROM "MemoryNodes"
		WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = ? AND payload->'detail'->>'userId' = 'kit'`, personRolesChanged).Scan(&gained))
	assert.JSONEq(t, `["first/see"]`, gained)
}

// Somebody new who takes the instance over is its Owner from the first moment, or nobody.
func TestTheInstanceIsHandedToSomebodyNew(t *testing.T) {
	eachStoredInstance(t, func(t *testing.T, e, _ *MemQLEngine, _, _ string) {
		ctx := context.Background()
		database := func(statement string) {
			t.Helper()
			_, err := e.database().ExecContext(ctx, statement)
			require.NoError(t, err)
		}
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "new@example.test", Subject: "newcomer", Digest: "proof"})
		require.NoError(t, err)
		accept := answersToo(t, e, OwnershipRequest{Actor: "newcomer", Action: "accept", Digest: "proof", Newcomer: &Arrival{UserID: "newcomer", DisplayName: "New", Email: "new@example.test"}})
		nothing := func(r OwnershipRequest, why string) error {
			t.Helper()
			versions := allRowVersions(t, e)
			_, err := e.Ownership(ctx, r)
			require.Error(t, err, why)
			require.Equal(t, versions, allRowVersions(t, e), why)
			return err
		}
		wrong := func(change func(*OwnershipRequest, *Arrival)) OwnershipRequest {
			r, who := accept, *accept.Newcomer
			change(&r, &who)
			r.Newcomer = &who
			return r
		}
		nothing(wrong(func(r *OwnershipRequest, _ *Arrival) { r.Digest = "another" }), "without the letter")
		nothing(wrong(func(r *OwnershipRequest, _ *Arrival) { r.Action = "settings" }), "for anything else")
		nothing(wrong(func(_ *OwnershipRequest, who *Arrival) { who.Email = "another@example.test" }), "at another address")
		nothing(wrong(func(r *OwnershipRequest, who *Arrival) { r.Actor, who.UserID = "recipient", "recipient" }), "as somebody who is here")
		database("CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the store failed''; END'")
		for _, at := range []string{
			`NEW.concept = 'v1:identity:user' AND NEW.id LIKE '%newcomer'`, `NEW.concept = 'v1:identity:groupMembership'`,
			`NEW.concept = 'v1:accounts:account'`, `NEW.concept = 'v1:identity:auditEvent' AND NEW.payload->>'action' = 'ownership_accept'`,
		} {
			database(`CREATE TRIGGER fails BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (` + at + `) EXECUTE FUNCTION fails()`)
			require.ErrorContains(t, nothing(accept, at), "the store failed", at)
			database(`DROP TRIGGER fails ON "MemoryNodes"`)
		}
		_, err = e.Ownership(ctx, accept)
		require.NoError(t, err)
		owners, named := whoOwns(t, e)
		require.Equal(t, []string{"newcomer"}, owners)
		require.Equal(t, "newcomer", named)
		stored := storedVersionOf(t, e, conceptIdentityUser, "newcomer")
		require.Equal(t, []any{"owner", nil, "operator", "passkey_only", true}, []any{stored["role"], stored["place"], stored["broughtInBy"], stored["signInPolicy"], stored["active"]})
	})
}

// The address of somebody who came in the meantime is theirs.
func TestAHandoverMakesNobodyOfATakenAddress(t *testing.T) {
	e, _ := claimedInstance(t)
	placesDecide(t, e)
	_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Email: "new@example.test", Subject: "newcomer", Digest: "proof"})
	require.NoError(t, err)
	seedPrincipal(t, e, "new", "viewer")
	_, err = e.Ownership(context.Background(), OwnershipRequest{Actor: "newcomer", Action: "accept", Digest: "proof", Newcomer: &Arrival{UserID: "newcomer", DisplayName: "New", Email: "New@example.test"}})
	require.True(t, errors.Is(err, ErrAddressInUse), "%v", err)
}
