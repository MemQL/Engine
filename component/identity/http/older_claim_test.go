package http

import (
	"context"
	"database/sql"
	"encoding/base64"
	"testing"

	"github.com/MemQL/Engine/component/identity"
	"github.com/stretchr/testify/require"
)

// claimTx runs one change of the claim's record as the installer's command
// does, in a transaction it commits only when the change was made.
func claimTx(t *testing.T, s *Server, change func(context.Context, *sql.Tx) error) error {
	t.Helper()
	tx, err := s.Store.DirectDB().BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer tx.Rollback()
	if err := change(t.Context(), tx); err != nil {
		return err
	}
	return tx.Commit()
}

func claimRecord(t *testing.T, s *Server) string {
	t.Helper()
	var record string
	require.NoError(t, s.Store.DirectDB().QueryRowContext(t.Context(), `SELECT payload::text FROM identity_bootstrap_enrollment WHERE reserved`).Scan(&record))
	return record
}

// claimRecords is claimRecord where there may be none yet.
func claimRecords(t *testing.T, s *Server) string {
	t.Helper()
	var records string
	require.NoError(t, s.Store.DirectDB().QueryRowContext(t.Context(), `SELECT coalesce(string_agg(payload::text, ''), '') FROM identity_bootstrap_enrollment WHERE reserved`).Scan(&records))
	return records
}

func recordFor(origin string) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error { return identity.RecordClaimOrigin(ctx, tx, origin) }
}

// An owner who verified an email and registered a passkey before invitations
// existed keeps signing in once the claim is recorded for this address, on
// every replica. Until then the start check names the reason, because the
// gate would refuse everybody.
func TestAnOlderClaimIsRecordedForOwnerInvitations(t *testing.T) {
	a, b, _, _, post := setupPair(t)
	invited := []*FirstOwner{a.FirstOwner, b.FirstOwner}
	a.FirstOwner, b.FirstOwner = nil, nil
	token := beginBootstrap(t, a, true)
	begin := decodeBegin(t, bootstrapRegister(t, a, token, false, map[string]string{}))
	raw, err := base64.RawURLEncoding.DecodeString(begin.CreationOptions.Response.User.ID.(string))
	require.NoError(t, err)
	handle := string(raw)
	key := newHTTPSoftwareAuthenticator(t)
	key.origin = testShell
	done := bootstrapRegister(t, b, token, true, WebAuthnRegisterFinishRequest{ChallengeId: begin.ChallengeId, Credential: key.create(begin.CreationOptions.Response.Challenge.String())})
	require.Equal(t, 200, done.Code, done.Body.String())

	signsIn := func(want bool) {
		t.Helper()
		for _, s := range []*Server{a, b} {
			start := post(s, "/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{FirstParty: true})
			if !want {
				require.Equal(t, 403, start.Code)
				continue
			}
			require.Equal(t, 200, start.Code, start.Body.String())
			asked := decodeLoginBegin(t, start)
			key.signCount++
			finish := post(s, "/auth/webauthn/login/finish", WebAuthnLoginFinishRequest{ChallengeId: asked.ChallengeId, Credential: key.assert(asked.RequestOptions.Response.Challenge.String(), handle)})
			require.Equal(t, 200, finish.Code, finish.Body.String())
			require.True(t, decodeLoginFinish(t, finish).Success)
		}
	}
	signsIn(true)
	before := claimRecord(t, a)

	a.FirstOwner, b.FirstOwner = invited[0], invited[1]
	signsIn(false)
	_, err = a.FirstOwnerClaimed(t.Context())
	require.ErrorIs(t, err, ErrOlderClaim)

	require.NoError(t, claimTx(t, a, recordFor(testShell)))
	for _, s := range []*Server{a, b} {
		claimed, err := s.FirstOwnerClaimed(t.Context())
		require.NoError(t, err)
		require.True(t, claimed)
		_, err = s.IssueFirstOwner(t.Context())
		require.Error(t, err, "a claimed instance took a new first invitation")
	}
	signsIn(true)
	recorded := claimRecord(t, a)
	require.NoError(t, claimTx(t, b, recordFor(testShell)), "it says so already")
	require.Error(t, claimTx(t, b, recordFor("https://os.other.test")), "a recorded claim got another address")
	require.Equal(t, recorded, claimRecord(t, a))

	// The claim is this address's. Under another one nobody could sign in.
	b.FirstOwner.Origin = "https://os.other.test"
	_, err = b.FirstOwnerClaimed(t.Context())
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrOlderClaim)
	b.FirstOwner.Origin = testShell

	require.NoError(t, claimTx(t, b, identity.ForgetClaimOrigin))
	require.Equal(t, before, claimRecord(t, a))
	require.Error(t, claimTx(t, b, identity.ForgetClaimOrigin), "an older claim was forgotten twice")
	_, err = b.FirstOwnerClaimed(t.Context())
	require.ErrorIs(t, err, ErrOlderClaim)
	a.FirstOwner, b.FirstOwner = nil, nil
	signsIn(true)
}

// The start check lets an instance start that waits for its first owner, or
// whose claim was interrupted and can be resumed. A claim made through an
// invitation is no older claim: its record is neither made nor taken away.
func TestTheStartCheckKnowsAnInvitedClaim(t *testing.T) {
	a, b, e, letters, post := setupPair(t)
	claimed := func(want bool) {
		t.Helper()
		for _, s := range []*Server{a, b} {
			got, err := s.FirstOwnerClaimed(t.Context())
			require.NoError(t, err)
			require.Equal(t, want, got)
		}
	}
	unchanged := func() {
		t.Helper()
		before := claimRecords(t, a)
		_ = claimTx(t, a, recordFor(testShell)) // a completed claim says it already
		require.Error(t, claimTx(t, a, recordFor("https://os.other.test")))
		require.Error(t, claimTx(t, a, identity.ForgetClaimOrigin))
		require.Equal(t, before, claimRecords(t, a))
	}
	claimed(false)
	unchanged()

	empty := map[string]string{}
	c := sessionFor(t, a, post)
	require.Equal(t, 200, post(a, firstPath+"send", map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}, c).Code)
	grant := post(b, firstPath+"verify", map[string]string{"proof": <-letters}, c).Result().Cookies()[0]
	begin := decodeBegin(t, post(a, "/auth/webauthn/register/begin", empty, c, grant))
	key := newHTTPSoftwareAuthenticator(t)
	key.origin = testShell
	reply := WebAuthnRegisterFinishRequest{ChallengeId: begin.ChallengeId, Credential: key.create(begin.CreationOptions.Response.Challenge.String())}
	e.fail = "builtin configureSelfAccount("
	require.Equal(t, 409, post(b, "/auth/webauthn/register/finish", reply, c, grant).Code)
	claimed(false)
	unchanged()

	e.fail = ""
	require.Equal(t, 200, post(a, firstPath+"resume", empty, c, grant).Code)
	claimed(true)
	unchanged()
}

// What the gate would refuse for good, or cannot read, does not start.
func TestTheStartCheckRefusesWhatTheGateWould(t *testing.T) {
	a, _, e, _, _ := setupPair(t)
	e.settings = map[string]any{"id": "cluster", "brandName": "Existing"}
	_, err := a.FirstOwnerClaimed(t.Context())
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrOlderClaim)
	e.settings = nil
	e.fail = "clusterSettingsCurrent("
	_, err = a.FirstOwnerClaimed(t.Context())
	require.ErrorContains(t, err, "injected persistence failure")
}
