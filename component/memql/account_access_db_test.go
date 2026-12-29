package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/stretchr/testify/require"
)

func hierarchyCall(t *testing.T, e *MemQLEngine, user string, role auth.Role, account string, change map[string]any) (map[string]any, error) {
	t.Helper()
	args := map[string]any{"accountId": account}
	name := "accountAccess"
	if change != nil {
		name = "accountAccessUpdate"
		for key, value := range change {
			args[key] = value
		}
	}
	parts := []string{}
	for key, value := range args {
		raw, err := json.Marshal(value)
		require.NoError(t, err)
		parts = append(parts, key+": "+string(raw))
	}
	res, err := e.Execute(rankActorCtx(user, role), fmt.Sprintf("builtin %s(%s)", name, strings.Join(parts, ", ")))
	if err != nil {
		return nil, err
	}
	rows := MaterializeRows(res)
	require.Len(t, rows, 1)
	if payload, ok := rows[0]["payload"].(map[string]any); ok {
		return payload, nil
	}
	return rows[0], nil
}

// One isolated graph is necessary for a cluster-wide single-owner invariant.
// Other engine tests intentionally seed unrelated hypothetical clusters into
// the shared test database. This schema contains only this test's records.
func hierarchyTestEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	eng, _, _, _, _ := twoReplicaEngines(t)
	return eng
}

func hierarchyFixture(t *testing.T) (*MemQLEngine, string, string) {
	t.Helper()
	e := hierarchyTestEngine(t)
	account, revision := seedHierarchy(t, e)
	return e, account, revision
}

// seedHierarchy writes the hierarchy fixture through e. It is separate from
// hierarchyFixture so a cross-replica test can seed through one of the two
// replicas twoReplicaEngines returns and read through the other.
//
// Its last step hands client to client-owner, and every change of a client
// account's owner writes its notices in its own transaction
// (account_owner_change.go). The fixture's own notice is then removed, so a
// test reads exactly the notices its own changes wrote; the handover's notice
// is held by TestOnlyThePrimaryOwnerReplacesFromOutside.
func seedHierarchy(t *testing.T, e *MemQLEngine) (string, string) {
	t.Helper()
	seedPrincipal(t, e, "primary-owner", auth.RoleOwner)
	for _, uid := range []string{"client-owner", "developer-a", "developer-b", "member", "stranger"} {
		seedPrincipal(t, e, uid, auth.Role("viewer"))
	}
	seedAccountOwnedBy(t, e, "primary-owner", auth.RoleOwner, "client", "Client")
	seedAccountOwnedBy(t, e, "primary-owner", auth.RoleOwner, "other", "Other")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	seedGroup(t, e, "acct-other", "Other", "account", "other")
	seedMembership(t, e, "acct-client", "primary-owner", "active")
	state, err := hierarchyCall(t, e, "primary-owner", auth.RoleOwner, "client", nil)
	require.NoError(t, err)
	change := func(args map[string]any) {
		args["revision"] = state["revision"]
		state, err = hierarchyCall(t, e, "primary-owner", auth.RoleOwner, "client", args)
		require.NoError(t, err)
	}
	change(map[string]any{"operation": "members", "userIds": []string{"client-owner", "developer-a", "developer-b", "member"}, "role": "viewer"})
	change(map[string]any{"operation": "apps", "apps": []string{"app:first", "app:second"}})
	change(map[string]any{"operation": "transfer", "userId": "client-owner"})
	_, err = e.database().ExecContext(context.Background(), `DELETE FROM account_notice`)
	require.NoError(t, err)
	seedCastOwner(t, e)
	return "client", fmt.Sprint(state["revision"])
}

func TestAccountHierarchyTransactional(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	owner := func(args map[string]any) (map[string]any, error) {
		args["revision"] = revision
		next, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, args)
		if err == nil {
			revision = fmt.Sprint(next["revision"])
		}
		return next, err
	}
	_, err := owner(map[string]any{"operation": "members", "userIds": []string{"developer-a", "developer-b"}, "role": "developer"})
	require.NoError(t, err)
	state, err := hierarchyCall(t, e, "developer-a", auth.Role("viewer"), account, nil)
	require.NoError(t, err)
	require.Equal(t, "developer", state["actorRole"])
	peerRow, _, err := authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, "acct-client-developer-b")
	require.NoError(t, err)
	peerPayload := accountRowPayload(peerRow)
	peerPayload["status"] = "removed"
	peerRow.Payload, _ = json.Marshal(peerPayload)
	peerRow.CreatedAt = time.Now().UTC().Add(time.Second)
	require.ErrorContains(t, newBunStore(e.database()).InsertMemoryNode(rankActorCtx("developer-a", auth.RoleDeveloper), &peerRow), "account_access_managed", "a raw write must not bypass peer management rules")
	_, err = hierarchyCall(t, e, "developer-a", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "members", "userIds": []string{"developer-b"}, "role": "viewer"})
	require.ErrorContains(t, err, "account_member_refused")
	_, err = owner(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "owner"})
	require.ErrorContains(t, err, "account_role_invalid")
	_, err = owner(map[string]any{"operation": "members", "userIds": []string{"client-owner"}, "remove": true})
	require.ErrorContains(t, err, "account_member_refused")
	_, err = owner(map[string]any{"operation": "apps", "apps": []string{"app:first"}})
	require.ErrorContains(t, err, "account_apps_refused")
	_, err = owner(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "member", "apps": []string{"app:third"}})
	require.ErrorContains(t, err, "account_apps_refused")
	_, err = owner(map[string]any{"operation": "members", "userIds": []string{"member", "stranger"}, "role": "member"})
	require.ErrorContains(t, err, "account_member_refused")
	row, found, err := authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, "acct-client-member")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "viewer", accountRowPayload(row)["organizationRole"], "failed batch must roll back its first member")
	_, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), "other", nil)
	require.ErrorContains(t, err, "account_access_refused")
	_, err = owner(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "member", "apps": []string{"app:first"}})
	require.NoError(t, err)
	memberCtx := contextWithAccountScopeMemo(rankActorCtx("member", auth.Role("viewer")), e)
	require.True(t, e.OrganizationCapable(memberCtx, account, auth.VerbRead, "app:first"))
	require.False(t, e.OrganizationCapable(memberCtx, account, auth.VerbRead, "app:second"))
	require.False(t, e.OrganizationCapable(memberCtx, "other", auth.VerbRead, "app:first"))
	// Current ceiling is consulted on a fresh request, even if a subordinate
	// member still carries the app that was just removed.
	_, err = hierarchyCall(t, e, "primary-owner", auth.RoleOwner, account, map[string]any{"revision": revision, "operation": "apps", "apps": []string{}})
	require.NoError(t, err)
	require.False(t, e.OrganizationCapable(contextWithAccountScopeMemo(rankActorCtx("member", auth.Role("viewer")), e), account, auth.VerbRead, "app:first"))
}

func TestAccountHierarchyOwnershipRace(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	var wg sync.WaitGroup
	outcomes := make(chan error, 2)
	for _, uid := range []string{"developer-a", "developer-b"} {
		wg.Add(1)
		go func(uid string) {
			defer wg.Done()
			_, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "transfer", "userId": uid})
			outcomes <- err
		}(uid)
	}
	wg.Wait()
	close(outcomes)
	succeeded, conflicts := 0, 0
	for err := range outcomes {
		if err == nil {
			succeeded++
		} else if strings.Contains(err.Error(), "account_access_changed") || strings.Contains(err.Error(), "account_transfer_refused") {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	require.Equal(t, 1, succeeded)
	require.Equal(t, 1, conflicts)
	state, err := hierarchyCall(t, e, "primary-owner", auth.RoleOwner, account, nil)
	require.NoError(t, err)
	owners := 0
	for _, raw := range state["people"].([]any) {
		if raw.(map[string]any)["role"] == "owner" {
			owners++
		}
	}
	require.Equal(t, 1, owners)
	// The ordinary writer cannot restore the former owner behind the transfer.
	row, _, err := authorityRow(context.Background(), e.database(), conceptAccount, account)
	require.NoError(t, err)
	payload := accountRowPayload(row)
	payload["ownerUserId"] = "v1:identity:user:client-owner"
	row.Payload, _ = json.Marshal(payload)
	row.CreatedAt = row.CreatedAt.Add(time.Microsecond)
	err = newBunStore(e.database()).InsertMemoryNode(context.Background(), &row)
	require.ErrorContains(t, err, "account_owner_transfer_required")
}

func TestAccountHierarchyDeveloperPrivacy(t *testing.T) {
	mountCatalogKinds(t)
	e, account, revision := hierarchyFixture(t)
	_, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "members", "userIds": []string{"developer-a", "developer-b"}, "role": "developer"})
	require.NoError(t, err)
	seedBoardFor(t, e, "private-a", "developer-a", account)
	seedBoardFor(t, e, "private-b", "developer-b", account)
	seen := boardsVisibleTo(t, e, "developer-a", auth.Role("viewer"))
	require.True(t, seen["private-a"])
	require.False(t, seen["private-b"], "common account membership cannot expose peer developer data")
	ctx := contextWithAccountScopeMemo(rankActorCtx("developer-a", auth.Role("viewer")), e)
	ctx = contextWithRankScopeMemo(ctx, e)
	payload, _ := json.Marshal(map[string]any{"ownerUserId": "developer-b", "accountId": account})
	require.Equal(t, rowAuthzDeny, rowAuthzAdmitsMode(ctx, catalogBoard, "private-b", payload, false))
	require.Equal(t, rowAuthzDeny, rowAuthzAdmitsMode(ctx, catalogBoard, "private-b", payload, true))
	ownerSeen := boardsVisibleTo(t, e, "client-owner", auth.Role("viewer"))
	require.True(t, ownerSeen["private-b"])
}

func TestAccountHierarchyPrimaryTransferAndOrdinaryWriters(t *testing.T) {
	e := hierarchyTestEngine(t)
	seedPrincipal(t, e, "primary-owner", auth.RoleOwner)
	seedPrincipal(t, e, "successor", auth.Role("viewer"))
	seedAccountOwnedBy(t, e, "primary-owner", auth.RoleOwner, "self", "Primary")
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	seedMembership(t, e, "acct-self", "successor", "active")
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	handOn(t, e, "instance", "primary-owner", "successor")
	handOn(t, e, "organization", "primary-owner", "successor")
	require.Equal(t, "successor", storedAccountOwner(t, e, "self"))
	owners, err := activePrimaryOwners(context.Background(), e.database())
	require.NoError(t, err)
	require.Equal(t, []string{"successor"}, owners)
	for _, uid := range []string{"primary-owner", "successor"} {
		row, _, err := authorityRow(context.Background(), e.database(), conceptIdentityUser, uid)
		require.NoError(t, err)
		epoch, _ := intWithOkFromAny(accountRowPayload(row)["revocationEpoch"])
		require.Equal(t, 1, epoch, "old JWT roles must be revoked as part of transfer")
		p := accountRowPayload(row)
		if uid == "primary-owner" {
			p["role"] = "owner"
		} else {
			p["active"] = false
		}
		row.Payload, _ = json.Marshal(p)
		row.CreatedAt = time.Now().UTC().Add(time.Second)
		err = newBunStore(e.database()).InsertMemoryNode(context.Background(), &row)
		require.Error(t, err, "ordinary writes cannot add or remove the sole owner")
	}
	for _, scope := range []string{"instance", "organization"} {
		_, err = e.Ownership(context.Background(), OwnershipRequest{Actor: "primary-owner", Action: "invite", Scope: scope, Email: "another@example.test", Digest: "another"})
		require.ErrorIs(t, err, errOwnership, "a stale owner claim must not authorize another transfer of the %s", scope)
	}
}

func TestAccountHierarchyGroupsAndLeaving(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	_, err := hierarchyCall(t, e, "stranger", auth.Role("viewer"), account, map[string]any{"operation": "leave", "groupId": "acct-client"})
	require.ErrorContains(t, err, "account_membership_required")
	change := func(args map[string]any) map[string]any {
		args["revision"] = revision
		state, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, args)
		require.NoError(t, err)
		revision = fmt.Sprint(state["revision"])
		return state
	}
	change(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "member"})
	// A groupMemberAdd caller may omit the role. Re-adding must not demote.
	change(map[string]any{"operation": "members", "userIds": []string{"member"}})
	row, _, err := authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, "acct-client-member")
	require.NoError(t, err)
	require.Equal(t, "member", accountRowPayload(row)["organizationRole"])
	state := change(map[string]any{"operation": "createGroup", "name": "Reviewers", "description": "Review team"})
	groupID := fmt.Sprint(state["groupId"])
	change(map[string]any{"operation": "groupMembers", "groupId": groupID, "userIds": []string{"member", "developer-a"}})
	change(map[string]any{"operation": "groupApps", "groupId": groupID, "apps": []string{"app:first"}})
	_, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "groupApps", "groupId": groupID, "apps": []string{"app:settings"}})
	require.ErrorContains(t, err, "account_apps_invalid")
	_, err = hierarchyCall(t, e, "member", auth.Role("viewer"), account, map[string]any{"operation": "leave", "groupId": "acct-client"})
	require.NoError(t, err)
	for _, gid := range []string{"acct-client", groupID} {
		row, _, err = authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, gid+"-member")
		require.NoError(t, err)
		require.Equal(t, "removed", accountRowPayload(row)["status"])
	}
	_, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"operation": "leave", "groupId": "acct-client"})
	require.ErrorContains(t, err, "account_owner_required")
}

func TestAccountHierarchyFirstOwnerRace(t *testing.T) {
	e := hierarchyTestEngine(t)
	for _, uid := range []string{"first", "second"} {
		seedPrincipal(t, e, uid, auth.Role("viewer"))
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, uid := range []string{"first", "second"} {
		row, _, err := authorityRow(context.Background(), e.database(), conceptIdentityUser, uid)
		require.NoError(t, err)
		p := accountRowPayload(row)
		p["role"] = "owner"
		row.Payload, err = json.Marshal(p)
		require.NoError(t, err)
		row.CreatedAt = time.Now().UTC().Add(time.Second)
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- newBunStore(e.database()).InsertMemoryNode(context.Background(), &row)
		}()
	}
	wg.Wait()
	close(results)
	accepted, refused := 0, 0
	for err := range results {
		if err == nil {
			accepted++
		} else {
			require.ErrorContains(t, err, "account_single_owner")
			refused++
		}
	}
	require.Equal(t, 1, accepted)
	require.Equal(t, 1, refused)
	owners, err := activePrimaryOwners(context.Background(), e.database())
	require.NoError(t, err)
	require.Len(t, owners, 1)
}

// TestTheOwnersRoleIsTheSameHoweverItIsWritten: a role is compared without its capitals
// and the blanks around it, here as wherever else one is. So nobody becomes a second
// owner, and the only one does not stop being it, whichever of the two is written so.
func TestTheOwnersRoleIsTheSameHoweverItIsWritten(t *testing.T) {
	for _, roles := range [][2]string{{"owner", "Owner"}, {"owner", " owner"}, {"Owner", "owner"}} {
		t.Run(fmt.Sprintf("%q beside %q", roles[1], roles[0]), func(t *testing.T) {
			e := hierarchyTestEngine(t)
			for _, uid := range []string{"first", "second"} {
				seedPrincipal(t, e, uid, auth.Role("viewer"))
			}
			gets := func(uid, role string) error {
				row, _, err := authorityRow(context.Background(), e.database(), conceptIdentityUser, uid)
				require.NoError(t, err)
				p := accountRowPayload(row)
				p["role"] = role
				row.Payload, err = json.Marshal(p)
				require.NoError(t, err)
				row.CreatedAt = row.CreatedAt.Add(time.Second)
				return newBunStore(e.database()).InsertMemoryNode(context.Background(), &row)
			}
			require.NoError(t, gets("first", roles[0]))
			require.ErrorContains(t, gets("second", roles[1]), "account_single_owner")
			require.ErrorContains(t, gets("first", "viewer"), "account_owner_required")
			owners, err := activePrimaryOwners(context.Background(), e.database())
			require.NoError(t, err)
			require.Equal(t, []string{"first"}, owners)
			runServerMutation(t, systemActorContext(context.Background()), e, "createClientAccount", map[string]any{"accountId": "self", "name": "Primary"})
			require.Equal(t, "first", storedAccountOwner(t, e, "self"), "whose the primary account is")
		})
	}
}

func TestAccountHierarchyPrivacyRefreshAndAccountOwnership(t *testing.T) {
	mountCatalogKinds(t)
	e, reader, _, _, _ := twoReplicaEngines(t)
	account, revision := seedHierarchy(t, e)
	state, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "members", "userIds": []string{"developer-a", "developer-b"}, "role": "member", "apps": []string{"app:first"}})
	require.NoError(t, err)
	revision = fmt.Sprint(state["revision"])
	seedBoardFor(t, e, "peer-work", "developer-b", account)

	// On the other replica a member reads a peer member's board, and the same
	// read again is answered from that replica's cache.
	hits := func() float64 { return metrics.ResultCacheQueryReadValue("", true) }
	require.True(t, boardsVisibleTo(t, reader, "developer-a", auth.Role("viewer"))["peer-work"])
	reader.cache.cache.Wait() // the cache takes an entry in asynchronously
	before := hits()
	require.True(t, boardsVisibleTo(t, reader, "developer-a", auth.Role("viewer"))["peer-work"])
	require.Equal(t, before+1, hits(), "precondition: the second read is answered from the reader's cache")

	// The peer becomes a developer through the first replica. Executed again
	// on the reader, neither its cached plan nor its cached rows can preserve
	// access after it.
	_, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "members", "userIds": []string{"developer-a", "developer-b"}, "role": "developer"})
	require.NoError(t, err)
	before = hits()
	require.False(t, boardsVisibleTo(t, reader, "developer-a", auth.Role("viewer"))["peer-work"])
	require.Equal(t, before, hits(), "the read cached before the change answered after it")
	seedAccountOwnedBy(t, e, "developer-a", auth.Role("viewer"), "owned-client", "Owned client")
	seedGroup(t, e, "acct-owned-client", "Owned client", "account", "owned-client")
	seedMembership(t, e, "acct-owned-client", "developer-a", "active")
	seedBoardFor(t, e, "owned-client-work", "developer-b", "owned-client")
	seen := boardsVisibleTo(t, e, "developer-a", auth.Role("viewer"))
	require.False(t, seen["peer-work"])
	require.True(t, seen["owned-client-work"], "ownership of another account must retain its oversight")
	ctx := contextWithRankScopeMemo(contextWithAccountScopeMemo(rankActorCtx("developer-a", auth.Role("viewer")), e), e)
	payload, _ := json.Marshal(map[string]any{"ownerUserId": "developer-b", "accountId": "owned-client"})
	require.Equal(t, rowAuthzAdmit, rowAuthzAdmitsMode(ctx, catalogBoard, "owned-client-work", payload, false))
}

func TestAccountHierarchyClusterDeveloperPrivacy(t *testing.T) {
	mountCatalogKinds(t)
	e, account, _ := hierarchyFixture(t)
	seedPrincipal(t, e, "developer-a", auth.RoleDeveloper)
	seedPrincipal(t, e, "developer-b", auth.RoleDeveloper)
	seedBoardFor(t, e, "global-private-a", "developer-a", account)
	seedBoardFor(t, e, "global-private-b", "developer-b", account)
	for _, actor := range []string{"developer-a", "developer-b"} {
		seen := boardsVisibleTo(t, e, actor, auth.RoleDeveloper)
		require.Equal(t, actor == "developer-a", seen["global-private-a"])
		require.Equal(t, actor == "developer-b", seen["global-private-b"])
	}
	borrowed := auth.ContextWithUserActor(context.Background(), "developer-a")
	borrowed = contextWithRankScopeMemo(contextWithAccountScopeMemo(borrowed, e), e)
	payload, _ := json.Marshal(map[string]any{"ownerUserId": "developer-b", "accountId": account})
	require.Equal(t, rowAuthzDeny, rowAuthzAdmitsMode(borrowed, catalogBoard, "global-private-b", payload, false))
}

func TestAccountHierarchyInvitationProjectionAndRevocation(t *testing.T) {
	e, account, revision := hierarchyFixture(t)
	for _, fixture := range []struct{ id, group string }{{"local-invite", "acct-client"}, {"foreign-invite", "acct-other"}} {
		seedAuthorityFixture(t, e, "v1:identity:invitation", fixture.id, map[string]any{
			"active": true, "kind": "user", "status": "pending", "inviteeRole": "viewer",
			"expiresAt":    time.Now().Add(time.Hour).Format(time.RFC3339Nano),
			"inviteeEmail": "invitee@example.test", "inviterId": "client-owner", "groupIds": []string{fixture.group}, "tokenHash": "never-return-this",
			"deliveryState": "page",
		})
	}
	state, err := hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, nil)
	require.NoError(t, err)
	invites := state["invitations"].([]any)
	require.Len(t, invites, 1)
	require.Equal(t, "page", invites[0].(map[string]any)["deliveryState"], "who has its link")
	encoded, err := json.Marshal(invites)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "never-return-this")
	require.NotContains(t, string(encoded), "foreign-invite")
	_, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "revokeInvitation", "invitationId": "foreign-invite"})
	require.Error(t, err)
	state, err = hierarchyCall(t, e, "client-owner", auth.Role("viewer"), account, map[string]any{"revision": revision, "operation": "revokeInvitation", "invitationId": "local-invite"})
	require.NoError(t, err)
	require.Empty(t, state["invitations"])
	row, _, err := authorityRow(context.Background(), e.database(), "v1:identity:invitation", "local-invite")
	require.NoError(t, err)
	require.Equal(t, false, accountRowPayload(row)["active"])
}

// An account-management write can commit after the mutation checked its
// row fence, before the lifecycle writer takes the account authority lock.
// Even a clock ahead of the winner must not turn an absent-row check into
// permission to overwrite a removal.
func TestAuthorityAppendRechecksMembershipAbsenceUnderLock(t *testing.T) {
	authtest.RolesDecide(t)
	eng := hierarchyTestEngine(t)
	ctx := ContextWithRowVersionFence(groupSeedCtx(), conceptIdentityGroupMembership, "acct-self-dev", time.Time{})
	seedMembership(t, eng, "acct-self", "dev", "removed")
	latest, found, err := authorityRow(ctx, eng.database(), conceptIdentityGroupMembership, "acct-self-dev")
	require.NoError(t, err)
	require.True(t, found)
	latest.CreatedAt = latest.CreatedAt.Add(time.Second)
	payload := accountRowPayload(latest)
	payload["status"] = "active"
	latest.Payload, err = json.Marshal(payload)
	require.NoError(t, err)
	require.ErrorIs(t, (&bunStore{db: eng.database()}).insertAuthorityNode(ctx, &latest), ErrRowVersionChanged)
}

// aboutToTell is the log of an event bus, which says there what it is about to deliver:
// on the goroutine of whoever wrote, and before anybody has heard it.
type aboutToTell func()

func (aboutToTell) Enabled(context.Context, slog.Level) bool { return true }
func (a aboutToTell) WithAttrs([]slog.Attr) slog.Handler     { return a }
func (a aboutToTell) WithGroup(string) slog.Handler          { return a }
func (a aboutToTell) Handle(_ context.Context, line slog.Record) error {
	if line.Message == "publishing event" {
		a()
	}
	return nil
}

// TestWhoeverHearsOfAChangeOfAnAccountReadsAllOfIt: a change writes several rows, and
// each is announced. Whoever hears of the first one asks for another, and is answered
// with that one as it is now.
func TestWhoeverHearsOfAChangeOfAnAccountReadsAllOfIt(t *testing.T) {
	installSeededCatalog(t)
	e, account, _ := hierarchyFixture(t)
	owner := func() string {
		res, err := e.Execute(systemActorContext(context.Background()), `query clientAccountById(accountId: "`+account+`")`)
		require.NoError(t, err)
		rows := MaterializeRows(res)
		require.Len(t, rows, 1)
		return BareShortId(stringFromAny(rows[0]["ownerUserId"]))
	}
	require.Equal(t, "client-owner", owner())
	e.cache.cache.Wait()
	before := e.cache.Stats().Hits
	require.Equal(t, "client-owner", owner())
	require.Greater(t, e.cache.Stats().Hits, before, "the account is not kept, so nothing is shown")

	var heard []string
	bus := events.NewBus(events.WithLogger(slog.New(aboutToTell(func() { heard = append(heard, owner()) }))))
	t.Cleanup(bus.Close)
	e.SetEventBus(bus)
	for _, kind := range []string{conceptIdentityGroupMembership, conceptAccount} {
		bus.Subscribe(events.BuildTopicWithConcept(events.TopicGraphNodeCreated, kind), func(events.Event) {})
	}
	_, err := transferClient(t, e, "client-owner", clientOwnerRole, account, "member")
	require.NoError(t, err)
	require.Equal(t, []string{"member", "member", "member"}, heard, "whose the account is, each time a row of the change is announced")
}
