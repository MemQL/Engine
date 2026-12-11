package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The checks a claim passes before it reaches the database. The engine here
// has none, so a claim that passes them all says so.
const notConfigured = "has no database"

func TestAClaimNeedsAHostnameAndARowOfAnApp(t *testing.T) {
	ctx := context.Background()
	h := (&MemQLEngine{}).Hostnames()
	const row = "v1:guardtest:item:board"
	for _, host := range []string{
		"", "  ", "board", "localhost:8080", "a b.example.test", "-a.example.test", "a-.example.test",
		"a..example.test", ".example.test", "under_score.example.test", "*.example.test", "10.0.0.1",
		strings.Repeat("a", 64) + ".example.test", strings.Repeat("abcdefghi.", 26) + "test",
	} {
		require.ErrorContains(t, h.Claim(ctx, host, row), "is not a hostname", "%q", host)
	}
	for _, holder := range []string{
		"", "board", "v1:guardtest:item", "v1:identity:user:someone", "v1:platform:globalSecret:token", "user:someone",
	} {
		require.ErrorContains(t, h.Claim(ctx, "board.example.test", holder), "is not a row of an app's concept", "%q", holder)
	}
	require.ErrorContains(t, h.Claim(ctx, "Board.Example.Test.", row), notConfigured,
		"a claim in any spelling of a hostname, by an app's row, reaches the database")
}

func TestTheEngineKeepsTheHostnamesItServesItself(t *testing.T) {
	t.Setenv("MEMQL_DOMAIN", "Example.Test")
	ctx := context.Background()
	h := (&MemQLEngine{}).Hostnames()
	const row = "v1:guardtest:item:board"
	for _, host := range []string{"api.example.test", "identity.example.test", "API.Example.Test."} {
		require.ErrorIs(t, h.Claim(ctx, host, row), ErrHostnameReserved, host)
	}
	for _, host := range []string{"example.test", "board.example.test", "api.elsewhere.test", "api.board.example.test"} {
		require.ErrorContains(t, h.Claim(ctx, host, row), notConfigured, "%s is an app's to claim", host)
	}
}

func TestAGuardClaimsUnderTheIDOfTheRowItGuards(t *testing.T) {
	ctx := context.Background()
	w := &GuardedWrite{Concept: "v1:guardtest:item"}
	require.ErrorContains(t, w.ClaimHostname(ctx, "board.example.test"), "names none",
		"a create that names no id cannot claim: its row's id is not known until it is stored")
	for _, id := range []string{"board", "v1:guardtest:item:board"} {
		w.ID = id
		require.ErrorContains(t, w.ClaimHostname(ctx, "board.example.test"), notConfigured, id)
	}
	require.Equal(t, "v1:guardtest:item:board", rowIDOf("v1:guardtest:item", "board"))
	require.Equal(t, "v1:guardtest:item:board", rowIDOf("v1:guardtest:item", "v1:guardtest:item:board"))
}
