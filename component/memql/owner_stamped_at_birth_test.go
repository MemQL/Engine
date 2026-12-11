package memql

import (
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/stretchr/testify/require"
)

const stampedBadge, stampedBadgeReason = "v1:reception:badge", "a badge is issued to one person, and stays theirs"

func TestRegisterOwnerStampedAtBirthRefusesAProgrammingError(t *testing.T) {
	for _, name := range []string{"", "badge", "v1:badge", "v2:reception:badge", "v1::badge", "v1:reception:", "v1:reception:badge:extra", "v1: reception:badge"} {
		require.Error(t, registerOwnerStampedAtBirth(name, stampedBadgeReason), "%q is not a concept name", name)
	}
	for _, name := range []string{"v1:identity:user", "v1:accounts:account", "v1:rbac:role"} {
		err := registerOwnerStampedAtBirth(name, stampedBadgeReason)
		require.Error(t, err, "%s is the engine's own concept", name)
		require.Contains(t, err.Error(), "engine's own domain")
	}
	for _, reason := range []string{"", "  "} {
		require.Error(t, registerOwnerStampedAtBirth(stampedBadge, reason), "a registration says why")
	}
	_, registered := OwnerStampedAtBirth(stampedBadge)
	require.False(t, registered, "a refused registration was kept")

	require.NoError(t, registerOwnerStampedAtBirth(stampedBadge, stampedBadgeReason))
	t.Cleanup(func() { UnregisterOwnerStampedAtBirth(stampedBadge) })
	err := registerOwnerStampedAtBirth(stampedBadge, stampedBadgeReason)
	require.Error(t, err, "a concept is registered once")
	require.Contains(t, err.Error(), "already registered")

	require.PanicsWithValue(t, "memql.RegisterOwnerStampedAtBirth: v1:reception:badge is already registered",
		func() { RegisterOwnerStampedAtBirth(stampedBadge, stampedBadgeReason) }, "the exported registration panics, as RegisterWriteGuard does")
}

func TestOwnerStampedAtBirthAnswersTheReasonItWasRegisteredWith(t *testing.T) {
	_, ok := OwnerStampedAtBirth(stampedBadge)
	require.False(t, ok, "a concept nobody registered keeps nothing")

	RegisterOwnerStampedAtBirth(stampedBadge, stampedBadgeReason)
	t.Cleanup(func() { UnregisterOwnerStampedAtBirth(stampedBadge) })
	reason, ok := OwnerStampedAtBirth(stampedBadge)
	require.True(t, ok)
	require.Equal(t, stampedBadgeReason, reason)
	_, ok = OwnerStampedAtBirth("v1:reception:visitor")
	require.False(t, ok, "a registration is for the concept it names")

	UnregisterOwnerStampedAtBirth(stampedBadge)
	_, ok = OwnerStampedAtBirth(stampedBadge)
	require.False(t, ok, "unregistering left the registration in place")
}

func TestCheckOwnersStampedAtBirthNamesAConceptThatIsNotLoaded(t *testing.T) {
	RegisterOwnerStampedAtBirth("v1:reception:badge", stampedBadgeReason)
	RegisterOwnerStampedAtBirth("v1:reception:pass", "a pass is issued to one person, and stays theirs")
	t.Cleanup(func() {
		UnregisterOwnerStampedAtBirth("v1:reception:badge")
		UnregisterOwnerStampedAtBirth("v1:reception:pass")
	})
	badge := &memorynodes.Concept{}
	badge.Name = "v1:reception:badge"

	err := CheckOwnersStampedAtBirth(guardTestRegistry{"v1:reception:badge": badge})
	require.Error(t, err, "a misspelt registration would leave the concept's rows to be moved")
	require.Contains(t, err.Error(), "v1:reception:pass")
	require.NotContains(t, err.Error(), "v1:reception:badge")

	pass := &memorynodes.Concept{}
	pass.Name = "v1:reception:pass"
	require.NoError(t, CheckOwnersStampedAtBirth(guardTestRegistry{"v1:reception:badge": badge, "v1:reception:pass": pass}))

	// A disabled pack loads none of its concepts, so none of its rows can be
	// moved.
	memqldsl.SetDisabledPackDomains([]string{"reception"})
	t.Cleanup(func() { memqldsl.SetDisabledPackDomains(nil) })
	require.NoError(t, CheckOwnersStampedAtBirth(guardTestRegistry{}))
}
