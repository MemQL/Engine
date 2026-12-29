package app

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity/pat"
)

// A STREAM THAT RUNS ON A PERSONAL TOKEN ENDS WITH THE TOKEN, through whichever node somebody
// ends it, and with what its person may do. The client here is only listening. Another token of
// the same person keeps its stream.
func TestAStreamEndsWithThePersonalTokenItRunsOn(t *testing.T) {
	bothWays(t, aStreamEndsWithThePersonalTokenItRunsOn)
}

func aStreamEndsWithThePersonalTokenItRunsOn(t *testing.T) {
	cluster := newStandingCluster(t)
	a := newStandingNode(t, cluster)
	tokens := &pat.Store{Engine: a.app.engine}
	cluster.personalTokens = &pat.Verifier{Store: tokens, Users: &patUserLookup{store: a.store}}
	b := newReplica(t, cluster)

	acts, another := "writer", map[string]any{"role": "reader"}
	if auth.PlacesDecide() {
		acts, another = "member", map[string]any{"place": "manager"}
	}
	made := func(t *testing.T, user string) (token, id string) {
		t.Helper()
		token, hash, err := pat.Mint()
		require.NoError(t, err)
		id, err = pat.NewId()
		require.NoError(t, err)
		testMutation(t, a.app.engine, standingWriter(), "identity.createPATIdentity", map[string]any{"identityId": id, "userId": user, "label": "Theirs", "keyHash": hash})
		t.Cleanup(func() {
			_, _ = a.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND id=?`, pat.CanonicalId(id))
		})
		return token, id
	}
	for _, tc := range []struct {
		name, code string
		change     func(t *testing.T, user, tokenId string)
		others     bool // whether their other token's stream goes on
	}{
		{"the token is ended", "token_revoked", func(t *testing.T, _, id string) { require.NoError(t, tokens.Revoke(standingWriter(), id)) }, true},
		{"its person is suspended", "account_not_active", func(t *testing.T, user, _ string) { a.deactivate(t, user) }, false},
		{"its person gets another role", "token_revoked", func(t *testing.T, user, _ string) { a.change(t, user, another) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := a.person(t, "writer")
			token, id := made(t, user)
			another, _ := made(t, user)
			stream, who, err := b.dial(t, token)
			require.NoError(t, err)
			require.Equal(t, acts, who.GetRole())
			beside, _, err := b.dial(t, another)
			require.NoError(t, err)

			tc.change(t, user, id)
			err = endsByItself(t, stream, patient)
			require.True(t, refusedAs(err, tc.code), "it ended with %v", err)
			if tc.others {
				_, err = whoAmI(beside)
				require.NoError(t, err)
				_, _, err = b.dial(t, token)
				require.Error(t, err)
				answer, reached := b.get("/memql/query", another, nil)
				require.Equal(t, http.StatusOK, answer.Code)
				require.True(t, reached)
				return
			}
			err = endsByItself(t, beside, patient)
			require.True(t, refusedAs(err, tc.code), "the other token's stream ended with %v", err)
		})
	}
}
