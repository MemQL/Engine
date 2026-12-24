package memql

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// query_by_row_id_db_test.go is the real-engine guard for a by-id query that
// filters on the row intrinsic.
//
// oAuthClientByClientId filters `row.id == args.clientId` rather than a
// payload field that duplicates the row id. The row id needs no prefixing by
// the query: the concept prefix is composed by the engine via resolveFullId,
// not by the caller.
//
// A by-id filter is the kind of code that fails SILENTLY -- a wrong
// composition returns zero rows rather than erroring -- so this asserts
// against a live engine. TestRowIdFilterRoundTripsWithStorageId
// (executor_filter_test.go) pins the composition itself without a database;
// this pins that the query actually finds the row the mutation wrote.
//
// Both halves are asserted: a single-sided assertion passes against a
// too-broad filter just as happily as a correct one.
//
// Postgres-gated: skips when no DB is reachable, reusing sharedReadMergeEngine.

func TestQueryOAuthClientByClientId_FiltersOnRowIdNotThePayloadMirror(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	ctx := clusterOwnerCtx("u-oauth-rowid")
	sfx := uniqueSuffix("oauth-rowid")

	wantID := fmt.Sprintf("want-%s", sfx)
	otherID := fmt.Sprintf("other-%s", sfx)

	for _, c := range []string{wantID, otherID} {
		runServerMutation(t, ctx, eng, "createOAuthClient", map[string]any{
			"clientId":         c,
			"clientName":       "Test " + c,
			"redirectURIsJSON": `["https://app.example.com/cb"]`,
			"registeredAt":     "2026-07-26T00:00:00Z",
		})
	}

	// The query is @serverOnly: the sign-in endpoints ask it for themselves.
	got := queryIds(t, auth.ContextWithInternalOrigin(ctx), eng, fmt.Sprintf("oAuthClientByClientId(clientId:%q)", wantID))

	require.True(t, contains(got, "v1:identity:oauthClient:"+wantID),
		"oAuthClientByClientId(%q) MUST return the client registered under that id; got %v", wantID, got)
	require.False(t, contains(got, "v1:identity:oauthClient:"+otherID),
		"oAuthClientByClientId(%q) MUST NOT return a different client; got %v", wantID, got)
}
