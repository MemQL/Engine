package memql

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// Whoever has a place and nothing ticked ends their own sessions over their stream, each of
// the three ways, and nobody else's.
func TestAMemberEndsTheirOwnSessionsWherePlacesDecide(t *testing.T) {
	f := newRevokeFixture(t)
	before := auth.InstalledStandingSource()
	auth.SetStandingSource(f.engine)
	undo := auth.SetPlacesDecide(true)
	t.Cleanup(func() { undo(); auth.SetStandingSource(before) })

	colleague := f.person(t)
	theirs, _ := f.signIn(t, colleague)
	for name, tc := range map[string]struct {
		ask         func(sess *streamSession, other string) error
		here, other bool // which of the two is over then
	}{
		"this device": {endThisDevice, true, false}, "one session": {endOneSession, false, true}, "everywhere": {endEverywhere, true, true},
	} {
		user := f.person(t)
		standing, err := f.engine.StandingOf(t.Context(), user)
		require.NoError(t, err)
		require.Equal(t, auth.Standing{Place: auth.PlaceMember}, standing)
		here, token := f.signIn(t, user)
		other, _ := f.signIn(t, user)
		sess, cs := f.streamOn(t, token)

		require.NoError(t, endOneSession(sess, theirs), name)
		assert.Equal(t, "not_found", cs.lastSent().GetRevokeSessionResult().GetErrorCode(), "%s: somebody else's", name)
		require.NoError(t, tc.ask(sess, other), name)
		assert.True(t, succeeded(cs.lastSent()), "%s: %v", name, cs.lastSent())
		assert.Equal(t, tc.here, f.revoked(t, here), "%s: this device", name)
		assert.Equal(t, tc.other, f.revoked(t, other), "%s: the other session", name)
	}
	assert.False(t, f.revoked(t, theirs))
}
