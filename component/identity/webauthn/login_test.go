package webauthn

// Login-ceremony tests (memql#3407), driven by the same software
// authenticator the registration tests use. The assertions here are
// REALLY SIGNED -- ES256 over authenticatorData || sha256(clientData) --
// so what these prove is that go-webauthn's verifier accepts and refuses
// the right bytes, not that our plumbing calls it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"
)

// storedRow builds the passkey row registration would have persisted for
// this authenticator, so a login test can start from a credential
// without running an enrolment first.
func storedRow(a *softwareAuthenticator, userId string, signCount uint32) Row {
	return Row{
		ID:             "v1:identity:identity:pk-" + a.CredentialIdB64()[:6],
		UserId:         userId,
		Label:          "Test passkey",
		Active:         true,
		CredentialId:   a.CredentialIdB64(),
		PublicKey:      a.PublicKeyB64(),
		SignCount:      signCount,
		Transports:     a.transports,
		BackupEligible: true,
		BackupState:    true,
		RegisteredBy:   userId,
	}
}

// resolverFor returns a CredentialResolver over a fixed row set, keyed
// the way the real one is: by credential id alone.
func resolverFor(rows ...Row) CredentialResolver {
	return func(credentialId string) (*Row, error) {
		for i := range rows {
			if rows[i].CredentialId == credentialId {
				row := rows[i]
				return &row, nil
			}
		}
		return nil, nil
	}
}

// THE USERNAMELESS PROPERTY. No email was typed, so there is no user
// whose credentials could be listed -- allowCredentials must be empty,
// and userVerification must be required.
func TestBeginLogin_IsUsernamelessAndRequiresUserVerification(t *testing.T) {
	c := newTestCeremony(t)

	challenge, err := c.BeginLogin(OAuthContext{ClientId: "cockpit", RedirectURI: "http://127.0.0.1:9-1/cb"})
	require.NoError(t, err)
	require.NotEmpty(t, challenge.ChallengeId)
	require.NotNil(t, challenge.Options)

	opts := challenge.Options.Response
	require.Empty(t, opts.AllowedCredentials, "a usernameless ceremony must not name any credential")
	require.Equal(t, "required", string(opts.UserVerification))
	require.Equal(t, testRPID, opts.RelyingPartyID)
	require.True(t, challenge.ExpiresAt.After(time.Now()))
}

// The OAuth context is held SERVER-SIDE on the challenge and comes back
// out of the ceremony untouched -- the client never restates it.
func TestFinishLogin_ReturnsTheChallengesOAuthContext(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	oauth := OAuthContext{
		ClientId:            "cockpit",
		RedirectURI:         "http://127.0.0.1:7421/callback",
		State:               "st-1",
		CodeChallenge:       "chal-1",
		CodeChallengeMethod: "S256",
	}
	challenge, err := c.BeginLogin(oauth)
	require.NoError(t, err)

	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)
	asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.NoError(t, err)

	require.Equal(t, oauth, asserted.OAuth)
	require.Equal(t, testUserId, asserted.Row.UserId)
	require.Equal(t, row.ID, asserted.Row.ID)
	require.Equal(t, uint32(1), asserted.SignCount)
	require.True(t, asserted.BackupState)
}

// aSignIn is what the challenge of a sign-in for a client holds, and an approval of
// an assistant holds the assistant's address as well.
var (
	aSignIn    = OAuthContext{ClientId: "cockpit", RedirectURI: "http://127.0.0.1:7421/callback", State: "st-1", CodeChallenge: "chal-1", CodeChallengeMethod: "S256"}
	anApproval = OAuthContext{ClientId: "https://assistant.example/client.json", RedirectURI: "https://assistant.example/callback",
		CodeChallenge: "chal-1", CodeChallengeMethod: "S256", Resource: "https://api.example.test/mcp"}
)

// keptChallenges shows what was kept of a ceremony last.
type keptChallenges struct {
	ChallengeBackend
	last *ChallengeEntry
}

func (k *keptChallenges) Put(key string, entry *ChallengeEntry, now time.Time) error {
	k.last = entry
	return k.ChallengeBackend.Put(key, entry, now)
}

func keepingCeremony(t *testing.T) (*Ceremony, *keptChallenges) {
	t.Helper()
	c := newTestCeremony(t)
	kept := &keptChallenges{ChallengeBackend: c.challenges.backend}
	c.challenges.backend = kept
	return c, kept
}

// WHAT A TOUCH IS FOR NAMES ITS CHALLENGE. A sign-in is CeremonyLogin. An approval and
// each purpose have a name that is theirs alone, also a purpose that is called like a
// ceremony. So a node that does not know what a touch is for finds no sign-in to
// finish, and a node that knows finishes it as what it is.
func TestATouchIsKeptUnderWhatItIsFor(t *testing.T) {
	names := map[string]OAuthContext{CeremonyRegister: {}, "ownership": {}}
	for _, signIn := range []OAuthContext{{}, aSignIn} {
		c, kept := keepingCeremony(t)
		_, err := c.BeginLogin(signIn)
		require.NoError(t, err)
		require.Equal(t, CeremonyLogin, kept.last.Ceremony, "%+v", signIn)
		names[CeremonyLogin] = signIn
	}
	touches := []OAuthContext{anApproval}
	for _, purpose := range []string{"connections", "later", "approval", CeremonyLogin, CeremonyRegister, "ownership"} {
		touches = append(touches, OAuthContext{Purpose: purpose}, OAuthContext{Purpose: purpose, Request: "r1"})
	}
	for _, touch := range touches {
		c, kept := keepingCeremony(t)
		challenge, err := c.BeginLogin(touch)
		require.NoError(t, err)
		require.NotContains(t, names, kept.last.Ceremony, "%+v", touch)
		names[kept.last.Ceremony] = touch

		a := newSoftwareAuthenticator(t)
		body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)
		asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(storedRow(a, testUserId, 0)))
		require.NoError(t, err, "%+v", touch)
		require.Equal(t, touch, asserted.OAuth)
	}
}

// A TOUCH IS OF A KIND WITH THAT KIND'S FIELDS AND NOTHING MORE. A node of an earlier
// release leaves out a field that it does not know. Under a kind's name it would finish
// the rest: sign the person in, or give an assistant more than it asked for. So any
// further field on a sign-in, an approval or a purpose gives the touch a name that is
// none of theirs.
//
// The fields are read from the type and tried in every mixture, so one that is added
// tomorrow is tried on each of the kinds too.
func TestATouchWithAnyFurtherFieldIsOfNoKind(t *testing.T) {
	ofASignIn := []string{"ClientId", "RedirectURI", "State", "CodeChallenge", "CodeChallengeMethod"}
	fields := reflect.VisibleFields(reflect.TypeFor[OAuthContext]())
	for mixture := range 1 << len(fields) {
		var touch OAuthContext
		var holds, beyond []string // its fields, and those of them that no sign-in has
		for i, field := range fields {
			if mixture>>i&1 == 0 {
				continue
			}
			switch value := reflect.ValueOf(&touch).Elem().FieldByIndex(field.Index); value.Kind() {
			case reflect.String:
				value.SetString("something")
			case reflect.Bool:
				value.SetBool(true)
			default:
				t.Fatalf("%s needs a value here that is not its zero", field.Name)
			}
			holds = append(holds, field.Name)
			if !slices.Contains(ofASignIn, field.Name) {
				beyond = append(beyond, field.Name)
			}
		}
		c, kept := keepingCeremony(t)
		_, err := c.BeginLogin(touch)
		require.NoError(t, err)
		name := kept.last.Ceremony
		switch {
		case len(beyond) == 0:
			require.Equal(t, CeremonyLogin, name, "a sign-in with %q", holds)
		case slices.Equal(beyond, []string{"Resource"}):
			require.Equal(t, "approval", name, "an approval with %q", holds)
		case slices.Equal(holds, []string{"Purpose"}):
			require.Equal(t, "purpose:something", name)
		case slices.Equal(holds, []string{"Purpose", "Request"}):
			require.Equal(t, "request:something", name)
		default:
			require.NotContains(t, []string{CeremonyLogin, "approval", "purpose:something", "request:something"}, name,
				"a touch with %q: a node that does not know one of them would finish the rest", holds)
		}
	}
}

// A CHALLENGE UNDER ANY OTHER NAME IS NOBODY'S. The name and what the challenge holds
// say the same, or the touch counts for nothing. So does one that a later release
// began for something of which this node reads nothing but the name.
func TestATouchUnderAnotherNameIsRefused(t *testing.T) {
	connections := OAuthContext{Purpose: "connections"}
	for name, entry := range map[string]ChallengeEntry{
		"an approval, as a sign-in":                   {Ceremony: CeremonyLogin, OAuth: anApproval},
		"a purpose, as a sign-in":                     {Ceremony: CeremonyLogin, OAuth: connections},
		"a sign-in, as an approval":                   {Ceremony: anApproval.ceremony(), OAuth: aSignIn},
		"a sign-in for no client, as a purpose":       {Ceremony: connections.ceremony()},
		"one purpose, as another":                     {Ceremony: OAuthContext{Purpose: "later"}.ceremony(), OAuth: connections},
		"an answer to a request, without the request": {Ceremony: OAuthContext{Purpose: "approve", Request: "r1"}.ceremony(), OAuth: OAuthContext{Purpose: "approve"}},
		"a purpose, as an answer to a request":        {Ceremony: OAuthContext{Purpose: "approve"}.ceremony(), OAuth: OAuthContext{Purpose: "approve", Request: "r1"}},
		"what is left of an approval that held more":  {Ceremony: "other", OAuth: anApproval},
		"a name that this node does not know":         {Ceremony: "later", OAuth: aSignIn},
		"the same, with nothing that this node knows": {Ceremony: "later"},
		"no name":                {OAuth: aSignIn},
		"a registration":         {Ceremony: CeremonyRegister},
		"an ownership's consent": {Ceremony: "ownership", UserId: testUserId},
	} {
		t.Run(name, func(t *testing.T) {
			c, a := newTestCeremony(t), newSoftwareAuthenticator(t)
			begun, err := c.beginAssertion(entry)
			require.NoError(t, err)
			body := a.Assert(begun.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)
			for _, which := range []string{"at first", "and again"} {
				_, err = c.FinishLogin(begun.ChallengeId, bytes.NewReader(body), resolverFor(storedRow(a, testUserId, 0)))
				require.ErrorIs(t, err, ErrChallengeNotFound, which)
			}
		})
	}
}

// A SIGN-IN IS KEPT IN ONE FORM. While an instance is updated, a node of one release
// begins it and a node of another finishes it. The form has these fields and no other,
// whichever client it is for, and a sign-in that was kept in it is finished here.
func TestASignInIsKeptInTheFormThatEveryReleaseReads(t *testing.T) {
	for name, signIn := range map[string]OAuthContext{"for a client": aSignIn, "for no client": {}} {
		t.Run(name, func(t *testing.T) {
			begun, kept := keepingCeremony(t)
			challenge, err := begun.BeginLogin(signIn)
			require.NoError(t, err)
			asKept, err := json.Marshal(kept.last)
			require.NoError(t, err)
			session, err := json.Marshal(kept.last.Session)
			require.NoError(t, err)
			form := fmt.Sprintf(`{"UserId":"","Ceremony":"login","Session":%s,"OAuth":{"ClientId":%q,"RedirectURI":%q,"State":%q,"CodeChallenge":%q,"CodeChallengeMethod":%q},"ExpiresAt":%q}`,
				session, signIn.ClientId, signIn.RedirectURI, signIn.State, signIn.CodeChallenge, signIn.CodeChallengeMethod, challenge.ExpiresAt.Format(time.RFC3339Nano))
			require.Equal(t, form, string(asKept))

			var read ChallengeEntry
			require.NoError(t, json.Unmarshal([]byte(form), &read))
			c, a := newTestCeremony(t), newSoftwareAuthenticator(t)
			require.NoError(t, c.challenges.backend.Put(c.challenges.key(challenge.ChallengeId), &read, time.Now()))
			body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)
			asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(storedRow(a, testUserId, 0)))
			require.NoError(t, err)
			require.Equal(t, signIn, asserted.OAuth)
		})
	}
}

// A USER WITH MULTIPLE PASSKEYS. Each of the user's authenticators
// resolves to its own row through its own credential id, and either one
// logs them in -- which is also the "enrolled on a different device"
// case, since a second device is exactly a second credential.
func TestFinishLogin_ResolvesAnyOfAUsersPasskeys(t *testing.T) {
	laptop := newSoftwareAuthenticator(t)
	phone := newSoftwareAuthenticator(t)
	rows := []Row{storedRow(laptop, testUserId, 0), storedRow(phone, testUserId, 0)}
	require.NotEqual(t, rows[0].CredentialId, rows[1].CredentialId)

	for name, a := range map[string]*softwareAuthenticator{"laptop": laptop, "phone": phone} {
		t.Run(name, func(t *testing.T) {
			c := newTestCeremony(t)
			challenge, err := c.BeginLogin(OAuthContext{})
			require.NoError(t, err)
			a.signCount = 3
			body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

			asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(rows...))
			require.NoError(t, err)
			require.Equal(t, a.CredentialIdB64(), asserted.Row.CredentialId)
			require.Equal(t, testUserId, asserted.Row.UserId)
		})
	}
}

// THE CLONED-AUTHENTICATOR SIGNAL. The stored counter is 7 and the
// assertion reports 7 again: on a real authenticator the counter only
// moves forward, so a repeat means two copies of the private key.
func TestFinishLogin_RejectsASignCountRegression(t *testing.T) {
	for _, tc := range []struct {
		name              string
		stored, asserted_ uint32
	}{
		{"counter repeats", 7, 7},
		{"counter goes backwards", 7, 3},
		{"counter drops to zero after a non-zero", 7, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCeremony(t)
			a := newSoftwareAuthenticator(t)
			row := storedRow(a, testUserId, tc.stored)

			challenge, err := c.BeginLogin(OAuthContext{})
			require.NoError(t, err)
			a.signCount = tc.asserted_
			body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

			_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
			require.Error(t, err)
			require.True(t, errors.Is(err, ErrSignCountRegression), "got %v", err)
		})
	}
}

// THE ZERO-COUNTER CASE, and the reason the test above is not simply
// "new <= stored". Most synced passkeys never implement a counter and
// report 0 on every assertion forever. Treating that as a
// regression would lock out the majority of real passkeys on their
// SECOND sign-in, which is the failure this case exists to prevent.
func TestFinishLogin_ZeroCounterAuthenticatorIsNotARegression(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)
	a.signCount = 0

	// Two consecutive logins, both reporting zero.
	for i := 0; i < 2; i++ {
		challenge, err := c.BeginLogin(OAuthContext{})
		require.NoError(t, err)
		body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

		asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
		require.NoError(t, err, "attempt %d: a zero counter on both sides is 'this authenticator does not count', not a clone", i+1)
		require.Equal(t, uint32(0), asserted.SignCount)
	}
}

// A credential id nothing matches is refused. The discoverable ceremony
// resolves through that id alone, so this is the "unknown authenticator"
// path.
func TestFinishLogin_RejectsAnUnknownCredential(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

	// Resolver holds a DIFFERENT authenticator's row.
	other := storedRow(newSoftwareAuthenticator(t), testUserId, 0)
	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(other))
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrCredentialUnknown), "got %v", err)
}

func TestFinishLogin_RejectsARevokedCredential(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)
	row.Active = false

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrCredentialRevoked), "got %v", err)
}

// The user handle binds the signature to an ACCOUNT, not just to a key.
// A row whose userId had been re-pointed at someone else fails here
// rather than logging the attacker in as them.
func TestFinishLogin_RejectsAUserHandleThatDoesNotMatchTheRow(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, "v1:identity:user:someone-else")

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.Error(t, err)
	require.Contains(t, err.Error(), "verification failed")
}

// Bootstrap registers a bare user id; the graph resolves its reference to a
// canonical id on persistence. Both spellings identify the same principal.
func TestFinishLogin_BindsBothUserIDFormsToTheSameAccount(t *testing.T) {
	bare := strings.TrimPrefix(testUserId, "v1:identity:user:")
	for _, tc := range []struct {
		name, owner, handle string
		allowed             bool
	}{
		{"bootstrap handle", testUserId, bare, true},
		{"canonical handle", testUserId, testUserId, true},
		{"bare projection", bare, testUserId, true},
		{"bare handle and projection", bare, bare, true},
		{"another bare user", testUserId, "someone-else", false},
		{"another canonical user", testUserId, "v1:identity:user:someone-else", false},
		{"another concept", testUserId, "v1:identity:identity:" + bare, false},
		{"repeated prefix", testUserId, "v1:identity:user:" + testUserId, false},
		{"missing handle", testUserId, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCeremony(t)
			a := newSoftwareAuthenticator(t)
			row := storedRow(a, tc.owner, 0)
			challenge, err := c.BeginLogin(OAuthContext{})
			require.NoError(t, err)
			a.signCount = 1
			asserted, err := c.FinishLogin(challenge.ChallengeId, bytes.NewReader(a.Assert(
				challenge.Options.Response.Challenge.String(), testRPID, testOrigin, tc.handle)), resolverFor(row))
			if tc.allowed {
				require.NoError(t, err)
				require.Equal(t, tc.owner, asserted.Row.UserId, "keep the stored owner for session issuance")
			} else {
				require.Error(t, err)
				require.Nil(t, asserted)
			}
		})
	}
}

// A user gesture is required: possession of the device is not identity.
func TestFinishLogin_RejectsAnAssertionWithoutUserVerification(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	a.flags &^= flagUserVerified
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.Error(t, err)
}

// The test above is refused by go-webauthn itself, because BeginLogin asks
// for userVerification=required, so FinishLogin's OWN check never runs
// there. This plants a session that only PREFERS verification: the library
// accepts the UV-less assertion, and the refusal has to come from
// FinishLogin reading the ceremony's authenticator data. A check that read
// anything else (the credential record, the UP flag) would pass the tests
// above and fail this one.
func TestFinishLogin_OwnCheckRefusesACeremonyThatDidNotVerify(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	assertion, session, err := c.rp.BeginDiscoverableLogin(
		gowebauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	require.NoError(t, err)
	challengeId, _, err := c.challenges.Put("", CeremonyLogin, session, OAuthContext{})
	require.NoError(t, err)

	a.signCount = 1
	a.flags &^= flagUserVerified
	body := a.Assert(assertion.Response.Challenge.String(), testRPID, testOrigin, testUserId)

	_, err = c.FinishLogin(challengeId, bytes.NewReader(body), resolverFor(row))
	require.ErrorIs(t, err, ErrUserVerification)
}

func TestFinishLogin_RejectsAWrongOrigin(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId,
		withOrigin("https://evil.example"))

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.Error(t, err)
}

func TestFinishLogin_RejectsAWrongRelyingParty(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId,
		withSignedRPID("evil.example"))

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.Error(t, err)
}

// The challenge is single-use, and a FAILED attempt burns it too --
// otherwise the window between look and consume is a replay window.
func TestFinishLogin_ChallengeIsSingleUse(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)
	row := storedRow(a, testUserId, 0)

	challenge, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	a.signCount = 1
	body := a.Assert(challenge.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.NoError(t, err)

	_, err = c.FinishLogin(challenge.ChallengeId, bytes.NewReader(body), resolverFor(row))
	require.True(t, errors.Is(err, ErrChallengeNotFound), "got %v", err)
}

// CEREMONY CONFUSION. A registration challenge presented to the login
// ceremony -- and the reverse -- is refused by the ceremony tag, so a
// challenge minted under an authenticated session can never be redeemed
// on the unauthenticated path.
func TestChallengeTagsSeparateRegistrationFromLogin(t *testing.T) {
	c := newTestCeremony(t)
	a := newSoftwareAuthenticator(t)

	reg, err := c.BeginRegistration(&User{Id: testUserId})
	require.NoError(t, err)
	body := a.Assert(reg.Options.Response.Challenge.String(), testRPID, testOrigin, testUserId)
	_, err = c.FinishLogin(reg.ChallengeId, bytes.NewReader(body), resolverFor(storedRow(a, testUserId, 0)))
	require.True(t, errors.Is(err, ErrChallengeNotFound), "got %v", err)

	login, err := c.BeginLogin(OAuthContext{})
	require.NoError(t, err)
	attestation := a.Attest(login.Options.Response.Challenge.String(), testRPID, testOrigin)
	_, err = c.FinishRegistration(login.ChallengeId, testUserId, bytes.NewReader(attestation))
	require.True(t, errors.Is(err, ErrChallengeNotFound), "got %v", err)
}
