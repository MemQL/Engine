package accounts

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/memql"
)

func TestAccountRowsExactIDSearch(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	ctx := mvPerson(f.owner)
	// The target is outside the first page and has the same display title.
	for i := 0; i < 55; i++ {
		f.voyage(t, db, string(rune('A'+i)), f.a, "Same title")
	}
	target := f.voyage(t, db, "zz-target", f.a, "Same title")
	first := mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage})
	require.NotContains(t, mvIDs(first), target)
	for _, account := range []string{f.a, canonicalPrefix + f.a} {
		page := mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": account, "concept": harborVoyage, "search": target, "limit": 1, "after": "z"})
		require.Equal(t, []string{target}, mvIDs(page))
		require.Empty(t, mvCursor(t, page))
	}
	// A later head in another account cannot leak the older title or row.
	f.raw(t, db, harborVoyage, target, 4, map[string]any{"accountId": f.b, "title": "Not this account"})
	for _, account := range []string{f.a, ""} {
		page := mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": account, "concept": harborVoyage, "search": target})
		require.Empty(t, mvOfKind(page, "row"))
		require.Empty(t, mvCursor(t, page))
	}
	page := mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.b, "concept": harborVoyage, "search": target})
	require.Equal(t, "Not this account", mvOfKind(page, "row")[0]["primary"])
	loose := f.voyage(t, db, "loose-exact", "", "Unassigned")
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": "", "concept": harborVoyage, "search": loose})
	require.Equal(t, []string{loose}, mvIDs(page))
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "search": loose})
	require.Empty(t, mvIDs(page))
	page = mvMust(t, ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "search": target + "-missing"})
	require.Empty(t, mvIDs(page))
	_, err := mvCall(ctx, eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "search": harborLeg + ":other-kind"})
	require.ErrorContains(t, err, "this row id belongs to")
	_, err = mvCall(mvRole(f.owner, "viewer"), eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "search": target})
	require.ErrorContains(t, err, memql.CodeCapabilityNotHeld)
}

func TestAccountRowsBareUUIDPreservesTheStoredID(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	for _, canonicalStored := range []bool{true, false} {
		short := uuid.NewString()
		canonical := harborVoyage + ":" + short
		stored := short
		if canonicalStored {
			stored = canonical
		}
		f.raw(t, db, harborVoyage, stored, 1, map[string]any{"accountId": f.a, "title": "Opaque title"})
		t.Cleanup(func() {
			_, _ = db.DB.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept = $1 AND id = $2`, harborVoyage, stored)
		})
		for _, search := range []string{short, strings.ToUpper(short), canonical} {
			page := mvMust(t, mvPerson(f.owner), eng, "accountRows", map[string]any{"accountId": f.a, "concept": harborVoyage, "search": search})
			require.Equal(t, []string{stored}, mvIDs(page))
			require.Empty(t, mvCursor(t, page))
		}
	}
}

func TestAccountRowsExactIDKeepsSecretRedaction(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	id := mvSecretKind.Name + ":mvt" + f.s
	f.raw(t, db, mvSecretKind.Name, id, 1, map[string]any{"title": "Visible", "token": "secret-only-exact", "accountId": f.a})
	page := mvMust(t, mvPerson(f.owner), eng, "accountRows", map[string]any{"accountId": f.a, "concept": mvSecretKind.Name, "search": id})
	require.Equal(t, []string{id}, mvIDs(page))
	encoded, err := json.Marshal(page)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "secret-only-exact")
	require.Equal(t, "", mvOfKind(page, "row")[0]["secondary"])
}
