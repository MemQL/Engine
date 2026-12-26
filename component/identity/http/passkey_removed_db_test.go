package http

// passkey_removed_db_test.go -- a passkey is removed, on two sign-in nodes over one database:
// one is at a touch of it while the other removes it. component/memql,
// passkey_removal_db_test.go, tries what a removal writes.

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// passkeysOf is every passkey of the person that still works, by its row's id.
func passkeysOf(t *testing.T, db *bun.DB, person string) (ids []string) {
	t.Helper()
	require.NoError(t, db.NewRaw(`SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND payload->>'userId' = ?
		ORDER BY id, "createdAt" DESC) newest WHERE payload->>'identityType' = 'passkey' AND payload->>'active' = 'true' ORDER BY id`, person).Scan(context.Background(), &ids))
	return ids
}

// anotherPasskey gives the person one more, so that they may remove any of them.
func anotherPasskey(t *testing.T, s *Server, person string) (*httpSoftwareAuthenticator, string) {
	t.Helper()
	device, passkey := newHTTPSoftwareAuthenticator(t), id.NewShortId()
	require.NoError(t, (&webauthn.Store{Engine: s.Store.Engine}).Create(identity.ContextWithSystemCredentialActor(context.Background()), passkey, person, "Another one", &webauthn.RegisteredCredential{
		CredentialId: device.credentialIdB64(), PublicKey: device.publicKeyB64(), AAGUID: "test"}, person))
	return device, "v1:identity:identity:" + passkey
}

// removing has the person's passkeys removed on the other node, when a node comes to a word.
func removing(t *testing.T, node, other *Server, person, word string, passkeys ...string) *showsMeanwhile {
	t.Helper()
	_, _ = anotherPasskey(t, other, person)
	engine := &showsMeanwhile{EngineExecutor: node.Store.Engine, word: word, show: func() {
		for _, passkey := range passkeys {
			_, err := other.Store.Engine.(*memqlengine.MemQLEngine).RemovePasskey(context.Background(), memqlengine.PasskeyRemoval{PasskeyID: passkey, Person: person, By: person})
			require.NoError(t, err)
		}
	}}
	node.Store.Engine = engine
	return engine
}

// NOTHING THAT A TOUCH BEGAN IS LEFT when its passkey is removed while the node is at it,
// wherever it is by then, and the person is told that the passkey is not accepted.
func TestNothingThatATouchBeganOutlivesItsPasskey(t *testing.T) {
	board := WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
	browser := WebAuthnLoginBeginRequest{FirstParty: true}
	for name, tc := range map[string]struct {
		word     string
		ask      *WebAuthnLoginBeginRequest
		accounts int
	}{
		"a sign-in, before its person is read":       {"query userByIdSystem", &board, 2},
		"a sign-in, before its code":                 {"mutation createAuthCode", &board, 2},
		"a browser's, before its session":            {"mutation createAuthSession", &browser, 2},
		"an assistant's, before its code":            {"mutation createAssistantAuthCode", nil, 1},
		"an assistant's, before its ticket":          {"mutation createConnectTicket", nil, 2},
		"the connections, before the ticket of them": {"mutation createConnectTicket", &WebAuthnLoginBeginRequest{Purpose: forConnections}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, nodes, db := newConnectingOnReplicas(t)
			if nodes == nil {
				return
			}
			c.accounts = c.accounts[:tc.accounts]
			c.node = nodes[0]
			if tc.ask != nil {
				c.ask = *tc.ask
			}
			begun := c.begin()
			touched := passkeysOf(t, db, c.person)
			engine := removing(t, nodes[0], nodes[1], c.person, tc.word, touched...)
			rec := c.touch(begun)
			require.Nil(t, engine.show, "the node never came to "+tc.word)
			answered(t, rec, http.StatusUnauthorized, codedShape, "assertion_rejected", "")
			require.Empty(t, rec.Header().Values("Set-Cookie"))
			c.nothingIsLeftOf(db, touched[0])
		})
	}
}

// nothingIsLeftOf requires that what names a passkey lets nobody in any more, and that the
// person's other one does.
func (c *connecting) nothingIsLeftOf(db *bun.DB, passkey string) {
	c.t.Helper()
	left := passkeysOf(c.t, db, c.person)
	require.Len(c.t, left, 1, "the person's other passkey")
	require.NotContains(c.t, left, passkey)
	for concept, ended := range map[string][2]string{
		"v1:identity:authCode": {"consumedAt", ""}, "v1:identity:connectTicket": {"consumedAt", ""},
		"v1:identity:authSession": {"revokedAt", ""}, "v1:identity:approvalRequest": {"state", "approved"},
	} {
		_, good := newestIs(c.t, db, concept, "identityId", passkey, ended[0], ended[1])
		require.Zero(c.t, good, concept)
	}
}

// Whoever asked for an approval does not get it by a passkey that is removed meanwhile.
func TestAPasskeyThatIsRemovedMeanwhileApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(ofADevice)
	begun := c.beginsFor(plain)
	touched := passkeysOf(t, c.db, c.person)
	engine := removing(t, c.node, c.nodes[1], c.person, "mutation approveApprovalRequest", touched...)
	rec := c.touch(begun)
	require.Nil(t, engine.show)
	answered(t, rec, http.StatusUnauthorized, codedShape, "assertion_rejected", "")
	require.Equal(t, identity.ApprovalWaiting, c.is(plain).StateAt(c.clock))
	c.nothingIsLeftOf(c.db, touched[0])
}

// NO CODE OF A PASSKEY THAT WAS REMOVED GIVES A SESSION, and the client is told that the code
// is over, not that the node failed.
func TestNoCodeOfAPasskeyThatWasRemovedGivesASession(t *testing.T) {
	for _, word := range []string{"", "query userByIdSystem", "mutation consumeAuthCode", "mutation createAuthSession"} {
		t.Run("before "+word, func(t *testing.T) {
			c, nodes, db := newConnectingOnReplicas(t)
			if nodes == nil {
				return
			}
			c.node = nodes[0]
			c.ask = WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
				CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
			rec := c.connect()
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			callback, err := url.Parse(decodeLoginFinish(t, rec).RedirectTo)
			require.NoError(t, err)
			touched := passkeysOf(t, db, c.person)
			engine := removing(t, nodes[0], nodes[1], c.person, word, touched...)
			if word == "" { // it was removed before the client came
				engine.show()
				engine.show = nil
			}
			rec = postMountedToken(t, nodes[0], url.Values{"grant_type": {"authorization_code"}, "client_id": {boardClient.ClientId},
				"code": {callback.Query().Get("code")}, "redirect_uri": {boardClient.RedirectURIs[0]}, "code_verifier": {passkeyLoginVerifier}})
			require.Nil(t, engine.show)
			answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
			require.Empty(t, rec.Header().Values("Set-Cookie"))
			c.nothingIsLeftOf(db, touched[0])
		})
	}
}

// The same for an assistant's code.
func TestNoAssistantIsConnectedWithACodeOfAPasskeyThatWasRemoved(t *testing.T) {
	for _, word := range []string{"mutation consumeAuthCode", "mutation createAssistantAuthSession"} {
		t.Run(word, func(t *testing.T) {
			e := newExchanging(t)
			if e == nil {
				return
			}
			code := e.code()
			touched := passkeysOf(t, e.db, e.person)
			engine := removing(t, e.node, e.nodes[1], e.person, word, touched...)
			rec := e.exchange(code)
			require.Nil(t, engine.show)
			answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_grant", "")
			e.nothingIsLeftOf(e.db, touched[0])
		})
	}
}
