package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// With a real context the spec surface must agree with the envelope too
// -- one canonical answer, not two.
func TestBuildSpecCtx_PresentAuthMatchesTheEnvelope(t *testing.T) {
	ac := &auth.AccessContext{UserId: "u1", Role: auth.RoleOwner, IdentityId: "i1"}
	specCtx := buildSpecCtx(auth.ContextWithAccess(context.Background(), ac), nil)

	actor, ok := specCtx["actor"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, actor["isClusterOwner"], "a real owner must pass the gate")
	require.Equal(t, "u1", actor["userId"])
}
