package memql

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// user_preferences_self_scoped_db_test.go -- updateMyPreferences against a
// real database. The sibling non-DB file pins the mutation's SHAPE; this one
// pins what a round-trip actually leaves on the row, which is the only place
// the deep-merge claim can be checked rather than asserted.

// seededLanguage is the language every test here starts from, beside
// notifications turned OFF: a stored false that a save which does not carry
// it must leave PRESENT and false.
const seededLanguage = "en-GB"

// latestUserPrefs reads the preferences block off the newest version of a user
// row. Stored ids are CANONICAL while the create helpers hand back the bare
// short id, and comparing the two spellings is how a read silently finds
// nothing.
func latestUserPrefs(t *testing.T, ctx context.Context, db *bun.DB, userID string) map[string]any {
	t.Helper()
	canonical := userID
	if len(userID) < len(conceptIdentityUser)+1 || userID[:len(conceptIdentityUser)+1] != conceptIdentityUser+":" {
		canonical = conceptIdentityUser + ":" + userID
	}
	payload := latestPayload(t, ctx, db, conceptIdentityUser, canonical)
	prefs, ok := payload["preferences"].(map[string]any)
	require.True(t, ok, "user %s carries no preferences object", userID)
	return prefs
}

// seedPreferenceFixture creates a user and puts it in the state described
// above through the REAL path: updateUser (@serverOnly, hence the internal
// origin), so the mutation under test is not also the one that set the scene.
func seedPreferenceFixture(t *testing.T, ctx context.Context, eng *MemQLEngine, db *bun.DB, suffix string) (string, context.Context) {
	t.Helper()
	userID := newReader(t, eng, ctx, suffix)
	callerCtx := rowAuthzCallerCtx(userID)

	require.NoError(t, tryMutation(t, auth.ContextWithInternalOrigin(callerCtx), eng, "updateUser", map[string]any{
		"userId": userID,
		"payload": map[string]any{
			"preferences": map[string]any{
				"language":      seededLanguage,
				"notifications": false,
			},
		},
	}), "fixture seed via updateUser")

	prefs := latestUserPrefs(t, ctx, db, userID)
	require.Equal(t, false, prefs["notifications"], "fixture precondition: notifications must be stored OFF")
	require.Equal(t, seededLanguage, prefs["language"], "fixture precondition: a sibling preference must be set")
	return userID, callerCtx
}

// TestUpdateMyPreferences_LeavesProtectedKeysAlone: an ordinary preferences
// save must not disturb the settings it does not carry.
//
// The failure this exists to catch is not an error -- it is SILENCE. Without
// @mergeFields the write replaces the preferences block wholesale, and a
// stored setting the call omitted comes back ABSENT rather than as it was.
// Everything reports success.
func TestUpdateMyPreferences_LeavesProtectedKeysAlone(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	userID, callerCtx := seedPreferenceFixture(t, ctx, eng, db, "protected")

	require.NoError(t, tryMutation(t, callerCtx, eng, "updateMyPreferences", map[string]any{
		"timezone": "America/Los_Angeles",
	}), "an ordinary preferences save must succeed")

	prefs := latestUserPrefs(t, ctx, db, userID)

	// The stored false, unchanged -- PRESENT and still false, not absent.
	require.Contains(t, prefs, "notifications",
		"the notifications key was ERASED by a save that did not carry it")
	require.Equal(t, false, prefs["notifications"], "notifications turned off must stay off")

	// The sibling the call did not carry.
	require.Equal(t, seededLanguage, prefs["language"],
		"a preference the call omitted must keep its stored value -- that is what makes the save partial")

	// And the field the call DID carry actually landed.
	require.Equal(t, "America/Los_Angeles", prefs["timezone"])
}

// TestUpdateMyPreferences_TargetsOnlyTheCallersRow: two users, two rows. The
// mutation declares no target argument at all, so this is really asking
// whether actor.userId resolves per-caller rather than being captured once.
func TestUpdateMyPreferences_TargetsOnlyTheCallersRow(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	userA, ctxA := seedPreferenceFixture(t, ctx, eng, db, "targetA")
	userB, ctxB := seedPreferenceFixture(t, ctx, eng, db, "targetB")

	require.NoError(t, tryMutation(t, ctxA, eng, "updateMyPreferences", map[string]any{"timezone": "Europe/Paris"}))
	require.NoError(t, tryMutation(t, ctxB, eng, "updateMyPreferences", map[string]any{"timezone": "Asia/Tokyo"}))

	require.Equal(t, "Europe/Paris", latestUserPrefs(t, ctx, db, userA)["timezone"])
	require.Equal(t, "Asia/Tokyo", latestUserPrefs(t, ctx, db, userB)["timezone"],
		"each caller must write their OWN row; a shared value here means the target was resolved once")

	// A caller supplying somebody else's id must still only reach their own
	// row. Undeclared args are dropped leniently on the engine path, so this
	// is exactly the shape a stale client takes.
	require.NoError(t, tryMutation(t, ctxB, eng, "updateMyPreferences", map[string]any{
		"timezone": "UTC",
		"userId":   userA,
		"id":       conceptIdentityUser + ":" + userA,
	}))
	require.Equal(t, "Europe/Paris", latestUserPrefs(t, ctx, db, userA)["timezone"],
		"a supplied id must not retarget the write: user A's row was changed by user B")
	require.Equal(t, "UTC", latestUserPrefs(t, ctx, db, userB)["timezone"])
}

// TestUpdateMyPreferences_RefusesOutOfContractValues covers the validation
// side, and asserts the ROW as well as the error: a refusal that half-applied
// would be worse than one that never fired, and only reading the row back can
// tell those apart.
func TestUpdateMyPreferences_RefusesOutOfContractValues(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	userID, callerCtx := seedPreferenceFixture(t, ctx, eng, db, "refusals")

	// A known-good baseline to compare the row against after each refusal.
	require.NoError(t, tryMutation(t, callerCtx, eng, "updateMyPreferences", map[string]any{
		"language": "fr-FR",
		"timezone": "Europe/Paris",
	}))
	before := latestUserPrefs(t, ctx, db, userID)

	cases := []struct {
		name string
		args map[string]any
	}{
		{"language that is not a BCP 47 shape", map[string]any{"language": "not a tag!!"}},
		{"timezone that is not an IANA shape", map[string]any{"timezone": "Somewhere Nice!"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tryMutation(t, callerCtx, eng, "updateMyPreferences", tc.args)
			require.Error(t, err, "%s must be REFUSED, not coerced -- a preference silently "+
				"changed to a value the user did not choose is worse than an error they can see", tc.name)

			after := latestUserPrefs(t, ctx, db, userID)
			require.Equal(t, before, after,
				"a refused write must leave the row untouched; %s changed it", tc.name)
		})
	}
}

// TestUpdateMyPreferences_AcceptsTheDocumentedEdges is the positive control for
// the test above: the edges of the documented shapes -- a bare two-letter
// language, a region-qualified one, a one-word timezone and one three segments
// deep -- must be accepted. Without it, a mutation that refused everything
// would pass every refusal case.
func TestUpdateMyPreferences_AcceptsTheDocumentedEdges(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	userID, callerCtx := seedPreferenceFixture(t, ctx, eng, db, "edges")

	require.NoError(t, tryMutation(t, callerCtx, eng, "updateMyPreferences", map[string]any{
		"language": "en",
		"timezone": "UTC",
	}), "the shortest documented shapes must be accepted")

	require.NoError(t, tryMutation(t, callerCtx, eng, "updateMyPreferences", map[string]any{
		"language": "es-MX",
		"timezone": "America/Argentina/Buenos_Aires",
	}), "the longest documented shapes must be accepted")

	prefs := latestUserPrefs(t, ctx, db, userID)
	require.Equal(t, "es-MX", prefs["language"])
	require.Equal(t, "America/Argentina/Buenos_Aires", prefs["timezone"])

	// Clearing a text preference back to unset stays possible: the concept
	// documents an empty timezone as "falls back to UTC", so the pattern
	// admits the empty string deliberately.
	require.NoError(t, tryMutation(t, callerCtx, eng, "updateMyPreferences", map[string]any{"timezone": ""}))
	require.Equal(t, "", latestUserPrefs(t, ctx, db, userID)["timezone"])
}

func newReader(t *testing.T, eng *MemQLEngine, ctx context.Context, suffix string) string {
	t.Helper()
	userId := "user-" + uniqueSuffix(suffix)
	runServerMutation(t, ctx, eng, "createUserOnFirstLogin", map[string]any{
		"userId":       userId,
		"displayName":  "Reader " + suffix,
		"primaryEmail": userId + "@example.com",
		"role":         "reader",
		"internal":     true,
	})
	return userId
}

// tryMutation runs a mutation and RETURNS its error instead of failing on it.
//
// It writes the keyword-argument call form, `name(key: value, ...)`. The
// object-literal form, `name({...})`, does not parse, so a call built that way
// fails before the guard under test is even reached -- which reads as the
// guard refusing something it never saw.
func tryMutation(t *testing.T, ctx context.Context, eng *MemQLEngine, name string, args map[string]any) error {
	t.Helper()
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(args))
	for _, k := range keys {
		vb, err := json.Marshal(args[k])
		require.NoError(t, err)
		parts = append(parts, k+": "+string(vb))
	}
	writeCtx := ctx
	if _, ok := auth.AccessFromContext(writeCtx); !ok {
		writeCtx = auth.ContextWithUserActor(writeCtx, "system:lastowner-test")
	}
	_, err := eng.Execute(writeCtx, "mutation "+name+"("+strings.Join(parts, ", ")+")")
	return err
}
