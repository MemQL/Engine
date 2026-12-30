package http

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// SOMEBODY WHO WAS TAKEN OFF THE TEAM IS TOLD SO WHEN THEY SIGN IN with a passkey that ended
// with that, once its signature has shown that it is them. Whoever has no such signature is told
// what they are of any passkey, and so is whoever has a passkey that ended before: it may be in
// other hands. Nobody is signed in.
func TestAPasskeyThatEndedWithTheRemovalSaysSo(t *testing.T) {
	t.Cleanup(auth.SetPlacesDecide(true))
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	c.node = nodes[0]
	engine := nodes[1].Store.Engine.(*memqlengine.MemQLEngine)
	ctx := context.Background()
	lost, itsRow := newHTTPSoftwareAuthenticator(t), id.NewShortId()
	lost.origin, lost.rpID = c.passkey.origin, c.passkey.rpID
	require.NoError(t, (&webauthn.Store{Engine: nodes[0].Store.Engine}).Create(identity.ContextWithSystemCredentialActor(ctx), itsRow, c.person, "The lost one", &webauthn.RegisteredCredential{
		CredentialId: lost.credentialIdB64(), PublicKey: lost.publicKeyB64(), AAGUID: "test", BackupEligible: true, BackupState: true}, c.person))
	_, err := engine.RemovePasskey(ctx, memqlengine.PasskeyRemoval{PasskeyID: itsRow, Person: c.person, By: c.person})
	require.NoError(t, err)
	// The database changes no "createdAt" where the table has a compressed chunk, and it
	// compresses its oldest one soon after it starts. So the rows are written again.
	_, err = db.ExecContext(ctx, `WITH its AS (DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND id = ? RETURNING *)
		INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept, provenance)
		SELECT id, "createdAt" - interval '1 hour', "createdBy", schema, payload, metadata, "type", concept, provenance FROM its`, "v1:identity:identity:"+itsRow)
	require.NoError(t, err)

	forClient := WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
	theirs := c.passkey
	forged := *newHTTPSoftwareAuthenticator(t)
	forged.credentialID, forged.origin, forged.rpID = theirs.credentialID, theirs.origin, theirs.rpID
	asks := func(with *httpSoftwareAuthenticator, ask WebAuthnLoginBeginRequest, status int, code string) {
		t.Helper()
		c.passkey, c.ask = with, ask
		rec := c.connect()
		answered(t, rec, status, codedShape, code, "")
		require.Empty(t, rec.Header().Values("Set-Cookie"))
	}
	asks(lost, forClient, http.StatusUnauthorized, "assertion_rejected")

	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, concept, type, "createdAt", "createdBy", schema, payload)
		VALUES ('v1:accounts:account:self', 'v1:accounts:account', 'object', now(), 'removal-test', '{}', '{"name": "Ours", "status": "active", "domainStatus": "unverified", "ownerUserId": "v1:identity:user:somebody"}')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = 'v1:accounts:account' AND "createdBy" = 'removal-test'`)
		require.NoError(t, err)
	})
	is, err := engine.CheckLeaving(ctx, c.person)
	require.NoError(t, err)
	_, err = engine.LeaveTeam(ctx, c.person, is.Revision)
	require.NoError(t, err)
	require.Empty(t, passkeysOf(t, db, c.person))

	asks(theirs, forClient, http.StatusForbidden, "person_removed")
	asks(theirs, WebAuthnLoginBeginRequest{FirstParty: true}, http.StatusForbidden, "person_removed")
	asks(theirs, WebAuthnLoginBeginRequest{Purpose: "passkeys"}, http.StatusUnauthorized, "assertion_rejected")
	asks(&forged, forClient, http.StatusUnauthorized, "assertion_rejected")
	asks(lost, forClient, http.StatusUnauthorized, "assertion_rejected")
	asks(newHTTPSoftwareAuthenticator(t), forClient, http.StatusUnauthorized, "assertion_rejected")
	defer auth.SetPlacesDecide(false)()
	asks(theirs, forClient, http.StatusUnauthorized, "assertion_rejected")
	require.Zero(t, codesOf(t, db, c.person))
}
