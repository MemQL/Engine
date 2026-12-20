package memql

import (
	"context"
	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestOwnershipSettingsMatchPolicyAcrossReplicas(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	read := func() OwnershipView {
		v, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "settings", Session: "current"})
		require.NoError(t, err)
		plan, err := other.OwnershipPlan(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, v.Revision)
		require.Equal(t, v.Revision, plan.Revision)
		return v
	}
	rev := read().Revision
	require.Equal(t, rev, read().Revision)
	apply := func(action, intent, expected string) (OwnershipView, error) {
		return other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: action, Expected: expected, Intent: intent, Session: "current"})
	}
	_, err := apply("claim", "disable", rev)
	require.Error(t, err)
	_, err = apply("claim", "claim", "")
	require.Error(t, err)
	_, err = apply("defer", "defer", rev)
	require.NoError(t, err)
	require.True(t, read().Deferred)
	_, err = apply("claim", "claim", rev)
	require.Error(t, err)
	v, err := apply("claim", "claim", read().Revision)
	require.NoError(t, err)
	require.True(t, v.Organization && v.Instance && v.Reminder)
	require.True(t, v.Next.After(time.Now().Add(29*24*time.Hour)))
	for _, s := range []string{"snooze", "disable", "enable"} {
		before := read()
		_, err := apply(s, s, before.Revision)
		require.NoError(t, err)
		require.NotEqual(t, before.Revision, read().Revision)
		_, err = apply(s, s, before.Revision)
		require.Error(t, err)
	}
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "settings", Session: "other"})
	require.Error(t, err)
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{Preference,Next}', '"2020-01-01T00:00:00Z"') WHERE account_id='self'`)
	require.NoError(t, err)
	read()
	home, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "home"})
	require.NoError(t, err)
	require.True(t, home.Reminder, "inspection must not dismiss the actual reminder")
}

func TestOwnershipSettingsRejectReplacedInvitation(t *testing.T) {
	e, other := ownerFixture(t, "recipient@example.test")
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	read := func() OwnershipView {
		v, err := other.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "settings", Session: "current"})
		require.NoError(t, err)
		return v
	}
	first := read()
	require.True(t, first.Managed)
	invite := OwnershipRequest{Actor: "operator", Session: "current", Action: "invite", Scope: "organization", Email: first.Recipient, Expected: first.Revision, Intent: "transfer", Digest: "first"}
	_, err := e.Ownership(ctx, invite)
	require.Error(t, err)
	invite.Intent = "assign"
	_, err = e.Ownership(ctx, invite)
	require.NoError(t, err)
	pending := read()
	cancel := OwnershipRequest{Actor: "operator", Session: "current", Action: "cancel", Intent: "cancel", Expected: pending.Revision}
	_, err = e.Ownership(ctx, cancel)
	require.NoError(t, err)
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{LastSent}', '"2020-01-01T00:00:00Z"') WHERE account_id='self'`)
	require.NoError(t, err)
	invite.Digest = "second"
	invite.Expected = read().Revision
	_, err = e.Ownership(ctx, invite)
	require.NoError(t, err)
	_, err = other.Ownership(ctx, cancel)
	require.Error(t, err)
	require.Equal(t, "organization", read().Pending)
	_, err = e.Ownership(context.Background(), OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "second"})
	require.NoError(t, err)
	require.False(t, read().Organization)
	_, err = other.Ownership(ctx, invite)
	require.Error(t, err)
}

func TestSettingsDiscoveryCannotConsumeReminder(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "claim"})
	require.NoError(t, err)
	_, err = e.database().ExecContext(ctx, `UPDATE identity_ownership SET state=jsonb_set(state,'{Preference,Next}', '"2020-01-01T00:00:00Z"') WHERE account_id='self'`)
	require.NoError(t, err)
	read := OwnershipRequest{Actor: "operator", Action: "settings", Session: "current"}
	first, err := e.Ownership(ctx, read)
	require.NoError(t, err)
	require.True(t, first.Reminder)
	second, err := other.Ownership(ctx, read)
	require.NoError(t, err)
	require.Equal(t, first, second)
	present := OwnershipRequest{Actor: "operator", Session: "current", Action: "home", Intent: "present", Expected: first.Revision}
	shown, err := other.Ownership(ctx, present)
	require.NoError(t, err)
	require.True(t, shown.Reminder)
	_, err = e.Ownership(ctx, present)
	require.Error(t, err)
	quiet, err := e.Ownership(ctx, read)
	require.NoError(t, err)
	require.False(t, quiet.Reminder)
	require.NotEqual(t, first.Revision, quiet.Revision)
}

func TestOwnershipSettingsArePrimaryOnly(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := discoveryPerson("operator", auth.RoleOwner, "self")
	get := OwnershipRequest{Actor: "operator", Action: "settings", Session: "current"}
	v, err := e.Ownership(ctx, get)
	require.NoError(t, err)
	_, err = e.database().ExecContext(ctx, "INSERT INTO session_account (session_id,user_id,account_id,set_by,set_at) VALUES ('current','operator','client','chosen',now())")
	require.NoError(t, err)
	_, err = e.Ownership(ctx, get)
	require.Error(t, err)
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "operator", Session: "current", Action: "claim", Expected: v.Revision, Intent: "claim"})
	require.Error(t, err)
}
