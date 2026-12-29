package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/MemQL/Engine/core/id"
)

// assistant_connect_db_test.go -- one connection served by two sign-in nodes,
// each with its own pool and engine over one database, as the replicas of a
// deployment share it. The person, the passkey, the challenge, the ticket and
// the code are rows; only the list of the person's accounts is a stand-in.

// newConnectingOnReplicas is a person in two accounts, and two nodes that each
// know everything the connect page's requests need. It returns no nodes when
// there is no database to run on.
func newConnectingOnReplicas(t *testing.T) (c *connecting, nodes []*Server, db *bun.DB) {
	t.Helper()
	c = newConnecting(t, acme, bolt)
	for range 2 {
		var store *identity.Store
		if store, db = limitReplica(t); store == nil {
			return nil, nil, nil
		}
		nodes = append(nodes, &Server{
			Cfg: c.node.Cfg, Store: store, Issuer: c.node.Issuer,
			Doors: c.node.Doors, Accounts: c.node.Accounts, Audit: c.node.Audit, Logger: c.node.Logger,
		})
	}

	ctx := identity.ContextWithSystemCredentialActor(context.Background())
	c.person = "v1:identity:user:" + id.NewShortId()
	passkey := id.NewShortId()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE (concept='v1:identity:user' AND id=?)
			OR (concept IN ('v1:identity:identity', 'v1:identity:authCode', 'v1:identity:connectTicket') AND payload->>'userId'=?)`, c.person, c.person)
	})
	require.NoError(t, authtest.FromBefore(func() error {
		return nodes[0].Store.CreateUserOnFirstLogin(auth.ContextWithInternalOrigin(ctx), c.person, "Ana",
			"ana-"+id.NewShortId()+"@example.test", "writer", false, identity.UserProfileSeed{})
	}))
	require.NoError(t, (&webauthn.Store{Engine: nodes[0].Store.Engine}).Create(ctx, passkey, c.person, "Ana's phone", &webauthn.RegisteredCredential{
		CredentialId: c.passkey.credentialIdB64(), PublicKey: c.passkey.publicKeyB64(), AAGUID: "test",
		Transports: []string{"internal"}, BackupEligible: true, BackupState: true,
	}, c.person))
	return c, nodes, db
}

// codesOf is how many codes the person's row store holds.
func codesOf(t *testing.T, db *bun.DB, person string) (codes int) {
	t.Helper()
	require.NoError(t, db.NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept='v1:identity:authCode' AND payload->>'userId'=?`, person).
		Scan(context.Background(), &codes))
	return codes
}

// The person's three requests may each land on another replica: the challenge,
// the ticket and the code are in the database, and nothing of a connection is
// in a node.
func TestConnectingFinishesOnAnotherReplica(t *testing.T) {
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	// The assistant compares the state it gets back with the one it sent, so
	// what it holds goes through the challenge and the ticket unharmed, down to
	// a space at either end.
	c.ask.State = ` s=1&"é"\#+ 2 `
	c.node = nodes[0]
	begun := c.begin()
	c.node = nodes[1]
	ticket := c.ticket(c.touch(begun))
	require.Zero(t, codesOf(t, db, c.person))
	c.node = nodes[0]
	rec := c.approve(ticket, "a2")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	callback, err := url.Parse(decodeLoginFinish(t, rec).RedirectTo)
	require.NoError(t, err)
	require.Equal(t, c.ask.State, callback.Query().Get("state"))

	row, err := nodes[1].Store.LookupAuthCodeByCodeHash(identity.ContextWithSystemActor(context.Background()), hashCode(callback.Query().Get("code")))
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, "a2", row.Account)
	require.Equal(t, instanceDoor, row.Resource)
	require.Equal(t, helperClient.ClientId, row.ClientId)
	require.Equal(t, c.person, row.UserId)
	require.True(t, row.ConsumedAt.IsZero())

	c.node = nodes[1]
	c.refused(c.approve(ticket, "a2"), http.StatusBadRequest, "invalid_ticket", "ticket_used")
	require.Equal(t, 1, codesOf(t, db, c.person))
}

// A double click, or a ticket in two hands, is one code however the requests
// are spread: the use of a ticket is decided in the database.
func TestOneTicketApprovedAtOnceOnTwoReplicasMakesOneCode(t *testing.T) {
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	c.node = nodes[0]
	ticket := c.ticket(c.connect())

	const racers = 6
	start, answers := make(chan struct{}), make([]*httptest.ResponseRecorder, racers)
	var wg sync.WaitGroup
	for i := range racers {
		approval, there := c.request("/authorize/approve", map[string]string{"ticket": ticket, "accountId": []string{"a1", "a2"}[i%2]}), *c
		there.node = nodes[i%2]
		wg.Go(func() {
			<-start
			answers[i] = there.send(approval)
		})
	}
	close(start)
	wg.Wait()

	won := 0
	for _, rec := range answers {
		if rec.Code == http.StatusOK {
			won++
			continue
		}
		answered(t, rec, http.StatusBadRequest, codedShape, "invalid_ticket", "")
	}
	require.Equal(t, 1, won)
	require.Equal(t, 1, codesOf(t, db, c.person))
}

// The first owner's passkey is enrolled by a route of its own, which ends in the
// owner's browser session. It is no way in for an assistant either.
func TestTheFirstOwnersPasskeyConnectsNoAssistant(t *testing.T) {
	s, _, e := bootstrapServers(t, "docker-local")
	s.Cfg.RegisteredClients = []identity.RegisteredClient{helperClient}
	token, passkey := beginBootstrap(t, s, false), newHTTPSoftwareAuthenticator(t)
	begun := decodeBegin(t, bootstrapRegister(t, s, token, false, map[string]string{}))
	finish := WebAuthnRegisterFinishRequest{ClientId: helperClient.ClientId, ChallengeId: begun.ChallengeId,
		Credential: passkey.create(begun.CreationOptions.Response.Challenge.String())}

	rec := bootstrapRegister(t, s, token, true, finish)
	answered(t, rec, http.StatusBadRequest, codedShape, "unauthorized_client", "")
	setsNoCookie(t, "the first owner's enrolment", rec)
	require.Zero(t, e.users)

	finish.ClientId = ""
	rec = bootstrapRegister(t, s, token, true, finish)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 1, e.users)
}

// A claim of the instance that was cut short is finished by the next touch of
// its passkey, whatever the touch is for. While that fails, the person owns
// nothing yet: an assistant gets what any client gets, and so does the page of
// their connections.
func TestAnUnfinishedClaimConnectsNoAssistant(t *testing.T) {
	authtest.EverybodyStandsAt(t, auth.PlaceMember)
	s, _, e := bootstrapServers(t, "docker-local")
	s.Cfg.AssistantDoorURL, s.Cfg.RegisteredClients = instanceDoor, []identity.RegisteredClient{helperClient}
	s.Accounts = func(context.Context, string) ([]identity.AccountChoice, error) {
		return []identity.AccountChoice{acme}, nil
	}
	token, passkey := beginBootstrap(t, s, false), newHTTPSoftwareAuthenticator(t)
	begun := decodeBegin(t, bootstrapRegister(t, s, token, false, map[string]string{}))
	e.fail = "createPasskeyIdentity"
	bootstrapRegister(t, s, token, true, WebAuthnRegisterFinishRequest{ChallengeId: begun.ChallengeId,
		Credential: passkey.create(begun.CreationOptions.Response.Challenge.String())})
	owner, err := s.Store.ReservedBootstrap(context.Background())
	require.NoError(t, err)

	approval := WebAuthnLoginBeginRequest{
		ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0],
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor,
	}
	touch := func(ask WebAuthnLoginBeginRequest) *httptest.ResponseRecorder {
		passkey.signCount++
		request := decodeLoginBegin(t, beginPasskeyLogin(t, s, ask))
		return drivePasskey(t, s, "/auth/webauthn/login/finish", "", WebAuthnLoginFinishRequest{
			ChallengeId: request.ChallengeId, Credential: passkey.assert(request.RequestOptions.Response.Challenge.String(), owner.UserID),
		}, s.handleWebAuthnLoginFinish)
	}
	codes := func() int { return strings.Count(strings.Join(e.mutations, "\n"), "mutation createAssistantAuthCode(") }
	for _, ask := range []WebAuthnLoginBeginRequest{approval, {Purpose: "connections"}} {
		answered(t, touch(ask), http.StatusConflict, codedShape, "bootstrap_incomplete", "")
	}
	require.Zero(t, codes())

	e.fail = ""
	rec := touch(approval)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotEmpty(t, e.settings["bootstrappedAt"], "the touch did not finish the claim")
	require.Equal(t, 1, codes())
}
