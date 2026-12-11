package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// user_preferences_self_scoped_test.go
//
// updateMyPreferences is the person's own write for
// v1:identity:user.preferences. It stamps `id: actor.userId` and declares no
// target argument, so it reaches the caller's row and no other; and
// @mergeFields("preferences") makes the write a deep merge, so a stored key
// the call does not carry survives. These tests keep both structural --
// delete the annotation and the write starts REPLACING preferences wholesale.

// updateMyPreferencesFn loads the shipped mutation out of the real DSL tree.
func updateMyPreferencesFn(t *testing.T) *Function {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	conceptRegistry := concept.DefaultRegistry()
	require.NotNil(t, conceptRegistry)

	fnRegistry := newFunctionRegistry()
	_, _, err := LoadUnifiedFunctions(nil, fnRegistry, conceptRegistry)
	require.NoError(t, err)

	fn, err := fnRegistry.Get("updateMyPreferences")
	require.NoError(t, err, "updateMyPreferences must load from dsl/identity/mutations.memql")
	require.NotNil(t, fn.MutationTemplate)
	return fn
}

// TestUpdateMyPreferences_CarriesMergeFields is the annotation pin. It is the
// single line the merge guarantee rests on, and removing it leaves every
// happy-path assertion in this file still green.
func TestUpdateMyPreferences_CarriesMergeFields(t *testing.T) {
	fn := updateMyPreferencesFn(t)
	require.Equal(t, []string{"preferences"}, fn.MutationTemplate.MergeFields,
		"updateMyPreferences must deep-merge preferences: without it the write REPLACES the "+
			"whole block, so a stored setting the call does not carry (notifications:false, say) "+
			"comes back absent")
}

// TestUpdateMyPreferences_TargetsTheCallerOnly asserts the row is the actor's
// and that a stale client supplying somebody else's id cannot retarget it.
// Undeclared args are dropped leniently on the engine path, so the supplied
// ids below are exactly what a retargeting attempt looks like.
func TestUpdateMyPreferences_TargetsTheCallerOnly(t *testing.T) {
	fn := updateMyPreferencesFn(t)

	eng := &MemQLEngine{}
	const callerID = "user-caller"
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: callerID,
		Role:   auth.RoleWriter,
	})

	node, err := eng.renderMutationTemplate(ctx, fn.MutationTemplate, map[string]any{
		"language": "en-US",
		"userId":   "user-someone-else",
		"id":       "user-someone-else",
	})
	require.NoError(t, err, "an empty id here would mean the mutation is inert, not that it is safe")
	require.Equal(t, callerID, node.ID,
		"updateMyPreferences must target the CALLER's row; %q would mean a supplied id retargets it", node.ID)
}

// With no actor the target must come back EMPTY, so the update fails loudly
// ("update() requires an explicit id") rather than selecting some row.
func TestUpdateMyPreferences_NoActorYieldsNoTarget(t *testing.T) {
	fn := updateMyPreferencesFn(t)

	eng := &MemQLEngine{}
	node, err := eng.renderMutationTemplate(context.Background(), fn.MutationTemplate, map[string]any{
		"language": "en-US",
		"userId":   "user-someone-else",
	})
	if err == nil {
		require.Empty(t, node.ID,
			"with no actor the target must be empty (fail-closed); %q means the write selected a row for a caller that has no identity", node.ID)
	}
}

// TestUpdateMyPreferences_DeclaresNoProtectedArg is the same claim read off the
// args schema, so a future author who adds a target as an ARGUMENT trips a
// test naming the reason rather than discovering it through the render.
func TestUpdateMyPreferences_DeclaresNoProtectedArg(t *testing.T) {
	fn := updateMyPreferencesFn(t)
	require.NotNil(t, fn.ArgsSchema)
	for _, f := range fn.ArgsSchema.Fields {
		if f == nil {
			continue
		}
		require.NotEqual(t, "userId", f.Name,
			"a caller-supplied target would defeat the self-scoping; the row comes from actor.userId")
	}
}
