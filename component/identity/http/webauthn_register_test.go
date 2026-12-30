package http

// POST /auth/webauthn/register/{begin,finish} handler tests (memql#3406).
//
// Drives the handlers directly with httptest against a real JWT issuer
// (throwaway key), a real relying party derived from Cfg.BaseURL, a real
// software authenticator, and a stub engine that serves + captures
// v1:identity:identity rows. Nothing about the ceremony is faked: the
// attestation these tests post is one the library verifies.
//
// Mirrors badge_grant_test.go's harness shape so the two credential
// surfaces stay legible side by side.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

const (
	passkeyTestBaseURL = "https://identity.test"
	passkeyTestRPID    = "identity.test"
	passkeyTestDomain  = "test"
	passkeyTestOrigin  = "https://identity.test"
	passkeyTestUserId  = "v1:identity:user:op-1"
	passkeyTestSession = "passkey-session-1"
)

// ---------------------------------------------------------------------
// software authenticator (see the ceremony package's copy for the full
// narrative -- this one is deliberately standalone so the handler tests
// do not reach into another package's test files)
// ---------------------------------------------------------------------

type httpSoftwareAuthenticator struct {
	t            *testing.T
	key          *ecdsa.PrivateKey
	aaguid       []byte
	credentialID []byte
	flags        byte
	// signCount is the counter written into authenticatorData. Zero on
	// registration (which is what a platform authenticator reports) and
	// bumped by the login tests to drive the regression check.
	signCount uint32
	origin    string
	rpID      string // the relying party the passkey is scoped to
}

func newHTTPSoftwareAuthenticator(t *testing.T) *httpSoftwareAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credentialID := make([]byte, 32)
	_, err = rand.Read(credentialID)
	require.NoError(t, err)
	return &httpSoftwareAuthenticator{
		t:            t,
		origin:       passkeyTestOrigin,
		rpID:         passkeyTestRPID,
		key:          key,
		aaguid:       []byte{0x9c, 0x83, 0x5e, 0x11, 0x40, 0x0a, 0x4a, 0x1b, 0xb2, 0x77, 0x0e, 0x9d, 0x5c, 0x64, 0x37, 0x21},
		credentialID: credentialID,
		// user present | user verified | attested credential data |
		// backup eligible | backup state
		flags: 0x01 | 0x04 | 0x40 | 0x08 | 0x10,
	}
}

func (a *httpSoftwareAuthenticator) credentialIdB64() string {
	return base64.RawURLEncoding.EncodeToString(a.credentialID)
}

// coseKey encodes the public half as a COSE_Key (ES256 over P-256).
func (a *httpSoftwareAuthenticator) coseKey() []byte {
	a.t.Helper()
	enc, err := cbor.CTAP2EncOptions().EncMode()
	require.NoError(a.t, err)
	x := make([]byte, 32)
	y := make([]byte, 32)
	a.key.PublicKey.X.FillBytes(x)
	a.key.PublicKey.Y.FillBytes(y)
	out, err := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	require.NoError(a.t, err)
	return out
}

// publicKeyIdB64 is the base64url COSE key the persisted row carries --
// what register/finish would have written, so a login test can seed a
// stored row without running an enrolment first.
func (a *httpSoftwareAuthenticator) publicKeyB64() string {
	return base64.RawURLEncoding.EncodeToString(a.coseKey())
}

// counterBytes is the big-endian signature counter for authenticatorData.
func (a *httpSoftwareAuthenticator) counterBytes() []byte {
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, a.signCount)
	return buf
}

// assert emits the PublicKeyCredential JSON body a browser would POST to
// login/finish: a REAL ES256 signature over
// authenticatorData || sha256(clientDataJSON), with the user handle the
// authenticator stored at registration.
func (a *httpSoftwareAuthenticator) assert(challenge, userHandle string) json.RawMessage {
	return a.assertFromFrame(challenge, userHandle, "")
}

func (a *httpSoftwareAuthenticator) assertFromFrame(challenge, userHandle, topOrigin string) json.RawMessage {
	a.t.Helper()
	rpIDHash := sha256.Sum256([]byte(a.rpID))
	authData := append([]byte{}, rpIDHash[:]...)
	// No attested credential data on an assertion.
	authData = append(authData, a.flags & ^byte(0x40))
	authData = append(authData, a.counterBytes()...)

	fields := map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": a.origin, "crossOrigin": topOrigin != ""}
	if topOrigin != "" {
		fields["topOrigin"] = topOrigin
	}
	clientData, err := json.Marshal(fields)
	require.NoError(a.t, err)

	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	require.NoError(a.t, err)

	body, err := json.Marshal(map[string]any{
		"id":                     a.credentialIdB64(),
		"rawId":                  a.credentialIdB64(),
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(signature),
			"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(userHandle)),
		},
	})
	require.NoError(a.t, err)
	return json.RawMessage(body)
}

func (a *httpSoftwareAuthenticator) create(challenge string) json.RawMessage {
	a.t.Helper()
	enc, err := cbor.CTAP2EncOptions().EncMode()
	require.NoError(a.t, err)

	coseKey := a.coseKey()

	rpIDHash := sha256.Sum256([]byte(a.rpID))
	authData := append([]byte{}, rpIDHash[:]...)
	authData = append(authData, a.flags)
	authData = append(authData, a.counterBytes()...)
	authData = append(authData, a.aaguid...)
	credLen := make([]byte, 2)
	binary.BigEndian.PutUint16(credLen, uint16(len(a.credentialID)))
	authData = append(authData, credLen...)
	authData = append(authData, a.credentialID...)
	authData = append(authData, coseKey...)

	attObj, err := enc.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	require.NoError(a.t, err)

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	require.NoError(a.t, err)

	body, err := json.Marshal(map[string]any{
		"id":                     a.credentialIdB64(),
		"rawId":                  a.credentialIdB64(),
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal", "hybrid"},
		},
	})
	require.NoError(a.t, err)
	return json.RawMessage(body)
}

// ---------------------------------------------------------------------
// stub engine
// ---------------------------------------------------------------------

// passkeyStubEngine answers the three reads the handlers perform
// (userByIdSystem, passkeysForSelf, passkeyByCredentialId) and captures
// every mutation so the persisted row can be asserted on.
type passkeyStubEngine struct {
	// byCredentialId is the cluster-wide row set the duplicate check
	// sees, keyed by base64url credential id.
	byCredentialId map[string]map[string]any
	// forSelf is what passkeysForSelf returns.
	forSelf []map[string]any
	// user is the directory row userByIdSystem returns; nil for none.
	user map[string]any
	// enrolment is the row enrolmentTokenByHash returns; nil for none
	// (memql#3408). Keyed by nothing -- the lookup is by a 256-bit digest, so
	// a single row is all a test ever needs to stand in for "the one that
	// matches".
	enrolment map[string]any
	// recovery is the row recoveryKeyByHash returns; nil for none
	// (memql#3968). Same single-row reasoning as enrolment above.
	recovery map[string]any
	// signInRoutes is what signInIdentitiesForUser returns. Whether an enrolment by
	// bearer needs a fresh sign-in goes by it: empty is a person with no passkey. A
	// recovery key opens at once when it is empty, and otherwise waits its day.
	signInRoutes []map[string]any
	// asked is what was asked of a recovery key, and registered what it was used for.
	asked      []memqlengine.RecoveryKeyUse
	registered []memqlengine.NewPasskey

	// sessionRevoked and sessionMissing describe the session row of the
	// bearer that authorizes an enrolment (passkeyTestSession), as the
	// standing check reads it. Both false is a live session.
	sessionRevoked bool
	sessionMissing bool
	// signedIn is what that row says about the sign-in: userId, identityId and
	// firstAuthenticatedAt. Without them it says nothing about it.
	signedIn map[string]any
	// standingFailure makes both reads of the standing check fail.
	standingFailure error
	// noPerson makes userByIdSystem find nobody: the person behind the bearer
	// was deactivated or removed.
	noPerson bool
	// inactive is who userByIdIncludingInactive finds when noPerson is set; nil for nobody.
	inactive map[string]any

	queries   []string
	mutations []string
}

var passkeyAskedUserRe = regexp.MustCompile(`userId: "((?:[^"\\]|\\.)*)"`)

func (e *passkeyStubEngine) nodes(rows ...map[string]any) (*memqlengine.ExecuteResult, error) {
	bundle := &memqlv1.GraphBundle{}
	for _, fields := range rows {
		st, err := structpb.NewStruct(fields)
		if err != nil {
			return nil, err
		}
		id, _ := fields["id"].(string)
		bundle.Nodes = append(bundle.Nodes, &memqlv1.MemoryNode{Id: id, Payload: st})
	}
	return &memqlengine.ExecuteResult{Bundle: bundle}, nil
}

func (e *passkeyStubEngine) Execute(_ context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(strings.TrimSpace(query), "mutation") {
		e.mutations = append(e.mutations, query)
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{}}, nil
	}
	e.queries = append(e.queries, query)
	switch {
	case strings.Contains(query, "authSessionByIdSystem"):
		if e.standingFailure != nil {
			return nil, e.standingFailure
		}
		if e.sessionMissing || !strings.Contains(query, passkeyTestSession) {
			return e.nodes()
		}
		row := map[string]any{"id": "v1:identity:authSession:" + passkeyTestSession}
		maps.Copy(row, e.signedIn)
		if e.sessionRevoked {
			row["revokedAt"] = "2026-12-01T00:00:00Z"
			row["revokedReason"] = "all_sessions"
		}
		return e.nodes(row)
	case strings.Contains(query, "userByIdSystem"):
		if e.standingFailure != nil {
			return nil, e.standingFailure
		}
		if e.noPerson {
			return e.nodes()
		}
		// The real read returns active people only, so a row that comes back
		// from it is active. A fixture that leaves the field out means that,
		// and a fixture that models no row at all still has a person behind
		// its bearer: a session cannot outlive its person's row. noPerson is
		// how a test says the person is gone.
		row := map[string]any{}
		for k, v := range e.user {
			row[k] = v
		}
		if _, stated := row["id"]; !stated {
			if m := passkeyAskedUserRe.FindStringSubmatch(query); m != nil {
				row["id"] = m[1]
			}
		}
		if _, stated := row["active"]; !stated {
			row["active"] = true
		}
		return e.nodes(row)
	case strings.Contains(query, "userByIdIncludingInactive"):
		if e.standingFailure != nil {
			return nil, e.standingFailure
		}
		if e.inactive == nil {
			return e.nodes()
		}
		return e.nodes(e.inactive)
	case strings.Contains(query, "passkeysForSelf"):
		return e.nodes(e.forSelf...)
	case strings.Contains(query, "enrolmentTokenByHash"):
		if e.enrolment == nil {
			return e.nodes()
		}
		return e.nodes(e.enrolment)
	case strings.Contains(query, "recoveryKeyByHash"):
		if e.recovery == nil {
			return e.nodes()
		}
		return e.nodes(e.recovery)
	case strings.Contains(query, "signInIdentitiesForUser"):
		return e.nodes(e.signInRoutes...)
	case strings.Contains(query, "passkeyByCredentialId"):
		for credId, fields := range e.byCredentialId {
			if strings.Contains(query, credId) {
				return e.nodes(fields)
			}
		}
		return e.nodes()
	}
	return e.nodes()
}

func (e *passkeyStubEngine) AskToUseRecoveryKey(_ context.Context, in memqlengine.RecoveryKeyUse) (memqlengine.RecoveryKeyAsked, error) {
	e.asked = append(e.asked, in)
	if len(e.signInRoutes) == 0 {
		return memqlengine.RecoveryKeyAsked{Opens: true}, nil
	}
	if len(e.asked) > 1 {
		return memqlengine.RecoveryKeyAsked{OpensAt: e.asked[0].Now.Add(24 * time.Hour)}, nil
	}
	return memqlengine.RecoveryKeyAsked{OpensAt: in.Now.Add(24 * time.Hour), Owns: "instance"}, nil
}

func (e *passkeyStubEngine) UseRecoveryKey(_ context.Context, _ memqlengine.RecoveryKeyUse, passkey memqlengine.NewPasskey) error {
	if len(e.signInRoutes) > 0 {
		return memqlengine.ErrRecoveryWaits
	}
	e.registered = append(e.registered, passkey)
	return nil
}

func (e *passkeyStubEngine) CallOffRecovery(context.Context, memqlengine.RecoverySignIn) error {
	return nil
}

// signedInWith makes the enroller somebody who has this passkey, and who opened the
// session with it at that time.
func (e *passkeyStubEngine) signedInWith(passkey string, at time.Time) {
	e.signInRoutes = []map[string]any{{"id": passkey, "userId": passkeyTestUserId, "identityType": "passkey", "active": true}}
	e.signedIn = map[string]any{"userId": passkeyTestUserId, "identityId": passkey, "firstAuthenticatedAt": at.UTC().Format(time.RFC3339Nano)}
}

func passkeyRow(id, userId, credentialId string, active bool) map[string]any {
	return map[string]any{
		"id":     id,
		"userId": userId,
		"label":  "Existing passkey",
		"active": active,
		"credentials": map[string]any{
			"credentialId":   credentialId,
			"publicKey":      "cGsx",
			"signCount":      float64(0),
			"aaguid":         "",
			"transports":     []any{"internal"},
			"backupEligible": true,
			"backupState":    true,
			"registeredBy":   userId,
			"lastUsedAt":     "",
		},
	}
}

// ---------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------

func newPasskeyTestServer(t *testing.T, engine *passkeyStubEngine) *Server {
	t.Helper()
	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{
		Enabled:     true,
		BaseURL:     passkeyTestBaseURL,
		JWTAudience: "memql",
		KeyDir:      dir,
		BrandName:   "MemQL Test",
	}
	// The installation names its own domain, as a deployed node does. A
	// one-label domain cannot be read back out of the base URL
	// (clusterDomainOf wants a dot).
	cfg.Bootstrap.Domain = passkeyTestDomain
	iss, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)
	return &Server{
		ChallengeBackend: webauthn.NewMemoryChallengeBackend(),
		Cfg:              cfg,
		Issuer:           iss,
		Store:            &identity.Store{Engine: engine},
	}
}

// mintPasskeyBearer mints a token of the enroller's session. Every token
// identity mints for a person names its session, and an enrolment by bearer
// is refused for one that does not stand (session_standing.go).
func mintPasskeyBearer(t *testing.T, s *Server, userId, role string) string {
	t.Helper()
	token, _, err := s.Issuer.IssueAccessToken(identity.IssueInput{UserId: userId, SessionId: passkeyTestSession, Role: role}, time.Now().UTC())
	require.NoError(t, err)
	return token
}

func drivePasskey(t *testing.T, s *Server, path, bearer string, body any, handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv(envAllowInsecurePair, "1")
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "http://identity.test"+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func decodeBegin(t *testing.T, rec *httptest.ResponseRecorder) WebAuthnRegisterBeginResponse {
	t.Helper()
	var resp WebAuthnRegisterBeginResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp
}

func decodeFinish(t *testing.T, rec *httptest.ResponseRecorder) WebAuthnRegisterFinishResponse {
	t.Helper()
	var resp WebAuthnRegisterFinishResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp
}

// register runs the full two-step ceremony and returns the finish
// response recorder.
func register(t *testing.T, s *Server, engine *passkeyStubEngine, auth *httpSoftwareAuthenticator, bearer, label string) *httptest.ResponseRecorder {
	t.Helper()
	beginRec := drivePasskey(t, s, "/auth/webauthn/register/begin", bearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusOK, beginRec.Code, "body=%s", beginRec.Body.String())
	begin := decodeBegin(t, beginRec)
	require.True(t, begin.Success)

	return drivePasskey(t, s, "/auth/webauthn/register/finish", bearer, WebAuthnRegisterFinishRequest{
		ChallengeId: begin.ChallengeId,
		Label:       label,
		Credential:  auth.create(begin.CreationOptions.Response.Challenge.String()),
	}, s.handleWebAuthnRegisterFinish)
}

// ---------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------

func TestHandleWebAuthnRegisterBegin_IssuesABoundChallenge(t *testing.T) {
	engine := &passkeyStubEngine{
		user: map[string]any{
			"id":           passkeyTestUserId,
			"primaryEmail": "op@example.test",
			"displayName":  "Op One",
		},
	}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")

	rec := drivePasskey(t, s, "/auth/webauthn/register/begin", bearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	resp := decodeBegin(t, rec)
	require.True(t, resp.Success)
	require.NotEmpty(t, resp.ChallengeId)
	require.Equal(t, passkeyTestRPID, resp.RelyingPartyId)
	require.NotNil(t, resp.CreationOptions)

	opts := resp.CreationOptions.Response
	// The RP id is the CONFIGURED one, not the request Host.
	require.Equal(t, passkeyTestRPID, opts.RelyingParty.ID)
	require.Equal(t, "required", string(opts.AuthenticatorSelection.ResidentKey))
	require.Equal(t, "required", string(opts.AuthenticatorSelection.UserVerification))
	require.Equal(t, "Op One", opts.User.DisplayName)

	expiresAt, err := time.Parse(time.RFC3339Nano, resp.ExpiresAt)
	require.NoError(t, err)
	require.True(t, expiresAt.After(time.Now()))
}

// The RP id is derived from MEMQL_IDENTITY_BASE_URL, so a request that
// arrives claiming a different Host changes nothing.
func TestHandleWebAuthnRegisterBegin_IgnoresTheRequestHost(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	t.Setenv(envAllowInsecurePair, "1")

	raw, err := json.Marshal(WebAuthnRegisterBeginRequest{})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "http://evil.example/auth/webauthn/register/begin", bytes.NewReader(raw))
	req.Host = "evil.example"
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	s.handleWebAuthnRegisterBegin(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
	resp := decodeBegin(t, rec)
	require.Equal(t, passkeyTestRPID, resp.RelyingPartyId)
	require.Equal(t, passkeyTestRPID, resp.CreationOptions.Response.RelyingParty.ID)
}

// The caller's already-enrolled credentials become excludeCredentials,
// which is what stops a user silently enrolling one authenticator twice.
func TestHandleWebAuthnRegisterBegin_ExcludesTheCallersExistingPasskeys(t *testing.T) {
	engine := &passkeyStubEngine{
		forSelf: []map[string]any{
			passkeyRow("v1:identity:identity:pk-1", passkeyTestUserId, "Y3JlZC1vbmU", true),
			// A revoked row is NOT excluded: the user is entitled to
			// re-enrol an authenticator whose row they revoked.
			passkeyRow("v1:identity:identity:pk-2", passkeyTestUserId, "Y3JlZC10d28", false),
		},
	}
	engine.signedInWith("v1:identity:identity:pk-1", time.Now())
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")

	rec := drivePasskey(t, s, "/auth/webauthn/register/begin", bearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	exclude := decodeBegin(t, rec).CreationOptions.Response.CredentialExcludeList
	require.Len(t, exclude, 1)
	require.Equal(t, "Y3JlZC1vbmU", base64.RawURLEncoding.EncodeToString(exclude[0].CredentialID))
}

func TestHandleWebAuthnRegisterBegin_RequiresABearer(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	rec := drivePasskey(t, s, "/auth/webauthn/register/begin", "",
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestHandleWebAuthnRegister_RequiresHTTPS(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")

	// No X-Forwarded-Proto, no TLS, and the dev escape hatch unset.
	raw, err := json.Marshal(WebAuthnRegisterBeginRequest{})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "http://identity.test/auth/webauthn/register/begin", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	s.handleWebAuthnRegisterBegin(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Contains(t, rec.Body.String(), "insecure_transport")
}

// A badge-class (or any non-user-class) session cannot enrol a passkey:
// enrolment binds a new way INTO the account.
func TestHandleWebAuthnRegisterBegin_RejectsNonUserClass(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	token, _, err := s.Issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
		UserId:          passkeyTestUserId,
		RoleCeiling:     "writer",
		BadgeIdentityId: "v1:identity:identity:bdg-1",
	}, time.Now().UTC())
	require.NoError(t, err)

	rec := drivePasskey(t, s, "/auth/webauthn/register/begin", token,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "caller_class_rejected", decodeBegin(t, rec).ErrorCode)
}

func TestHandleWebAuthnRegisterFinish_GoldenPath(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	rec := register(t, s, engine, auth, bearer, "Work laptop")
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	resp := decodeFinish(t, rec)
	require.True(t, resp.Success)
	require.Equal(t, "Work laptop", resp.Label, "the created credential's label comes back")
	require.Equal(t, auth.credentialIdB64(), resp.CredentialId)
	require.True(t, strings.HasPrefix(resp.IdentityId, "v1:identity:identity:"))
	require.Equal(t, "9c835e11-400a-4a1b-b277-0e9d5c643721", resp.AAGUID)
	require.ElementsMatch(t, []string{"internal", "hybrid"}, resp.Transports)
	require.True(t, resp.BackupEligible)
	require.True(t, resp.BackupState)

	require.Len(t, engine.mutations, 1)
	write := engine.mutations[0]
	require.Contains(t, write, "createPasskeyIdentity")
	require.Contains(t, write, auth.credentialIdB64())
	require.Contains(t, write, `label:"Work laptop"`)
	require.Contains(t, write, `userId:"`+passkeyTestUserId+`"`)
	require.Contains(t, write, `registeredBy:"`+passkeyTestUserId+`"`)
	require.Contains(t, write, `backupEligible:true`)
}

// An unlabelled credential still gets a distinguishable name.
func TestHandleWebAuthnRegisterFinish_GeneratesALabel(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	rec := register(t, s, engine, auth, bearer, "")
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	resp := decodeFinish(t, rec)
	require.True(t, strings.HasPrefix(resp.Label, "Passkey "))
	require.True(t, strings.HasSuffix(resp.Label, auth.credentialIdB64()[len(auth.credentialIdB64())-6:]))
}

// THE DUPLICATE-CREDENTIAL REJECTION. A credential id already present
// anywhere in the cluster is refused, because the login ceremony
// resolves an assertion through that id alone.
func TestHandleWebAuthnRegisterFinish_RejectsDuplicateCredentialId(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	// Pre-existing row carrying the same credential id, owned by the
	// SAME user.
	engine.byCredentialId = map[string]map[string]any{
		auth.credentialIdB64(): passkeyRow("v1:identity:identity:pk-existing", passkeyTestUserId, auth.credentialIdB64(), true),
	}

	rec := register(t, s, engine, auth, bearer, "Second copy")
	require.Equal(t, http.StatusConflict, rec.Code, "body=%s", rec.Body.String())
	require.Equal(t, "duplicate_credential", decodeFinish(t, rec).ErrorCode)
	require.Empty(t, engine.mutations, "a duplicate must not write a row")
}

// The same rejection when the existing row belongs to ANOTHER user --
// the case that actually matters, since two rows sharing one credential
// id would make which account an assertion lands in a matter of row
// order.
func TestHandleWebAuthnRegisterFinish_RejectsCredentialIdOwnedByAnotherUser(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	engine.byCredentialId = map[string]map[string]any{
		auth.credentialIdB64(): passkeyRow("v1:identity:identity:pk-victim", "v1:identity:user:victim", auth.credentialIdB64(), true),
	}

	rec := register(t, s, engine, auth, bearer, "Takeover attempt")
	require.Equal(t, http.StatusConflict, rec.Code, "body=%s", rec.Body.String())
	require.Equal(t, "duplicate_credential", decodeFinish(t, rec).ErrorCode)
	require.Empty(t, engine.mutations)
}

// A REVOKED row still holds the credential id: the authenticator has not
// forgotten the private key, so re-registering it would resurrect a
// credential the user revoked.
func TestHandleWebAuthnRegisterFinish_RejectsRevokedDuplicate(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	engine.byCredentialId = map[string]map[string]any{
		auth.credentialIdB64(): passkeyRow("v1:identity:identity:pk-revoked", passkeyTestUserId, auth.credentialIdB64(), false),
	}

	rec := register(t, s, engine, auth, bearer, "Re-enrol")
	require.Equal(t, http.StatusConflict, rec.Code, "body=%s", rec.Body.String())
	require.Equal(t, "duplicate_credential", decodeFinish(t, rec).ErrorCode)
	require.Empty(t, engine.mutations)
}

func TestHandleWebAuthnRegisterFinish_RejectsAnUnknownChallenge(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	rec := drivePasskey(t, s, "/auth/webauthn/register/finish", bearer, WebAuthnRegisterFinishRequest{
		ChallengeId: "not-a-real-handle",
		Credential:  auth.create("c29tZS1jaGFsbGVuZ2U"),
	}, s.handleWebAuthnRegisterFinish)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "challenge_not_found", decodeFinish(t, rec).ErrorCode)
	require.Empty(t, engine.mutations)
}

// A challenge minted for one user cannot be finished by another. Drives
// begin as user A, finish with user B's bearer.
func TestHandleWebAuthnRegisterFinish_RejectsAnotherUsersChallenge(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	victimBearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	attackerBearer := mintPasskeyBearer(t, s, "v1:identity:user:attacker", "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	beginRec := drivePasskey(t, s, "/auth/webauthn/register/begin", victimBearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusOK, beginRec.Code)
	begin := decodeBegin(t, beginRec)

	rec := drivePasskey(t, s, "/auth/webauthn/register/finish", attackerBearer, WebAuthnRegisterFinishRequest{
		ChallengeId: begin.ChallengeId,
		Credential:  auth.create(begin.CreationOptions.Response.Challenge.String()),
	}, s.handleWebAuthnRegisterFinish)

	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "challenge_user_mismatch", decodeFinish(t, rec).ErrorCode)
	require.Empty(t, engine.mutations)
}

// Replaying a successful finish fails: the challenge was consumed.
func TestHandleWebAuthnRegisterFinish_ChallengeIsSingleUse(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")
	auth := newHTTPSoftwareAuthenticator(t)

	beginRec := drivePasskey(t, s, "/auth/webauthn/register/begin", bearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusOK, beginRec.Code)
	begin := decodeBegin(t, beginRec)
	finishBody := WebAuthnRegisterFinishRequest{
		ChallengeId: begin.ChallengeId,
		Credential:  auth.create(begin.CreationOptions.Response.Challenge.String()),
	}

	first := drivePasskey(t, s, "/auth/webauthn/register/finish", bearer, finishBody, s.handleWebAuthnRegisterFinish)
	require.Equal(t, http.StatusOK, first.Code, "body=%s", first.Body.String())

	second := drivePasskey(t, s, "/auth/webauthn/register/finish", bearer, finishBody, s.handleWebAuthnRegisterFinish)
	require.Equal(t, http.StatusBadRequest, second.Code)
	require.Equal(t, "challenge_not_found", decodeFinish(t, second).ErrorCode)
	require.Len(t, engine.mutations, 1, "only the first attempt writes")
}

func TestHandleWebAuthnRegisterFinish_RequiresChallengeAndCredential(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")

	rec := drivePasskey(t, s, "/auth/webauthn/register/finish", bearer,
		WebAuthnRegisterFinishRequest{}, s.handleWebAuthnRegisterFinish)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "bad_request", decodeFinish(t, rec).ErrorCode)
}

// A base URL that yields no usable RP id makes the routes refuse rather
// than fall back to the request Host.
func TestHandleWebAuthnRegisterBegin_RefusesWithoutABaseURL(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	s.Cfg.BaseURL = ""
	bearer := mintPasskeyBearer(t, s, passkeyTestUserId, "writer")

	rec := drivePasskey(t, s, "/auth/webauthn/register/begin", bearer,
		WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Equal(t, "webauthn_unconfigured", decodeBegin(t, rec).ErrorCode)
}

// The routes are mounted.
func TestMount_RegistersWebAuthnRoutes(t *testing.T) {
	s := newPasskeyTestServer(t, &passkeyStubEngine{})
	mux := http.NewServeMux()
	s.Mount(mux)

	for _, path := range []string{"/auth/webauthn/register/begin", "/auth/webauthn/register/finish"} {
		req := httptest.NewRequest(http.MethodPost, "http://identity.test"+path, strings.NewReader("{}"))
		handler, pattern := mux.Handler(req)
		require.NotEmpty(t, pattern, "POST %s is not mounted", path)
		require.NotNil(t, handler)
	}
}

// ---------------------------------------------------------------------
// whoever has a passkey adds another one (identity.MayAddAnotherPasskey)
// ---------------------------------------------------------------------

// adding is a person who has a passkey and wants to add another one, at a node whose
// clock says how long ago they signed in.
type adding struct {
	*Server
	t      *testing.T
	engine *passkeyStubEngine
	audit  *recordingAudit
	log    *logLines
	bearer string
	ago    time.Duration
}

func newAdding(t *testing.T) *adding {
	t.Helper()
	signedIn := time.Now().UTC()
	a := &adding{t: t, audit: &recordingAudit{}, log: &logLines{}, engine: &passkeyStubEngine{
		forSelf: []map[string]any{passkeyRow("v1:identity:identity:pk-1", passkeyTestUserId, "Y3JlZC1vbmU", true)},
	}}
	a.engine.signedInWith("v1:identity:identity:pk-1", signedIn)
	a.Server = newPasskeyTestServer(t, a.engine)
	a.Audit, a.Logger = a.audit, a.log.logger()
	a.Now = func() time.Time { return signedIn.Add(a.ago) }
	a.bearer = mintPasskeyBearer(t, a.Server, passkeyTestUserId, "writer")
	return a
}

// begins asks for a challenge, that long after the sign-in.
func (a *adding) begins(ago time.Duration) (*httptest.ResponseRecorder, WebAuthnRegisterBeginResponse) {
	a.t.Helper()
	a.ago = ago
	return drivePasskeyBegin(a.t, a.Server, a.bearer)
}

// finishes answers a challenge with a new passkey, that long after the sign-in.
func (a *adding) finishes(ago time.Duration, begun WebAuthnRegisterBeginResponse) *httptest.ResponseRecorder {
	a.t.Helper()
	a.ago = ago
	require.NotNil(a.t, begun.CreationOptions)
	return drivePasskey(a.t, a.Server, "/auth/webauthn/register/finish", a.bearer, WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId,
		Credential:  newHTTPSoftwareAuthenticator(a.t).create(begun.CreationOptions.Response.Challenge.String()),
	}, a.handleWebAuthnRegisterFinish)
}

// THE CEREMONY STARTS WITHIN FIVE MINUTES OF THE SIGN-IN, and one that did may end
// after them, as long as its challenge lives. The person takes that time: they pick
// where the new passkey goes and touch it.
func TestAnotherPasskeyIsRegisteredRightAfterSigningIn(t *testing.T) {
	for name, at := range map[string]struct{ begun, finished time.Duration }{
		"at once":                       {time.Second, 10 * time.Second},
		"begun in time, finished after": {4*time.Minute + 50*time.Second, 5*time.Minute + 20*time.Second},
		"at the last moment of both":    {5 * time.Minute, 10 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAdding(t)
			rec, begun := a.begins(at.begun)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			rec = a.finishes(at.finished, begun)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Len(t, a.engine.mutations, 1)
			require.Contains(t, a.engine.mutations[0], "createPasskeyIdentity")
		})
	}
}

// AN OLDER SESSION ADDS NONE. The caller gets a code to act on, the node's log says
// what to do about it, and the attempt is on the audit trail like every refusal of
// this ceremony. Nothing is issued and nothing is written, at either step.
func TestAnotherPasskeyIsNotRegisteredFromAnOldSession(t *testing.T) {
	refused := func(t *testing.T, a *adding, rec *httptest.ResponseRecorder, action string) {
		t.Helper()
		ref := answered(t, rec, http.StatusForbidden, codedShape, "fresh_sign_in_required", "sign in again")
		line := loggedOnce(t, a.log, ref, "sign in again with a passkey you have, or with a sign-in letter, and try this again within five minutes")
		require.Equal(t, []any{passkeyTestUserId, passkeyTestSession}, []any{line["subject"], line["session_id"]})
		require.NotContains(t, rec.Body.String(), "challengeId")
		var blocked []identity.AuditEvent
		for _, ev := range a.audit.snapshot() {
			if ev.Outcome == identity.AuditOutcomeBlocked {
				blocked = append(blocked, ev)
			}
		}
		require.Len(t, blocked, 1)
		require.Equal(t, []string{action, "fresh_sign_in_required", passkeyTestUserId},
			[]string{blocked[0].Action, blocked[0].FailureReason, blocked[0].ActorUserId})
		require.Empty(t, a.engine.mutations)
	}
	t.Run("begun too late", func(t *testing.T) {
		a := newAdding(t)
		rec, _ := a.begins(5*time.Minute + time.Second)
		refused(t, a, rec, "passkey_registration_challenge_denied")
	})
	t.Run("finished too late", func(t *testing.T) {
		a := newAdding(t)
		rec, begun := a.begins(4*time.Minute + 50*time.Second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		refused(t, a, a.finishes(10*time.Minute+time.Second, begun), "passkey_registration_denied")
	})
}

// THE FIRST PASSKEY comes from any session that stands, however old it is and however
// it was opened: there is no other one yet to sign in with.
func TestTheFirstPasskeyIsRegisteredFromAnOldSession(t *testing.T) {
	a := newAdding(t)
	a.engine.forSelf = nil
	a.engine.signInRoutes = []map[string]any{{"id": "v1:identity:identity:letter", "userId": passkeyTestUserId, "identityType": "magic_link", "active": true}}
	delete(a.engine.signedIn, "identityId")
	rec, begun := a.begins(24 * time.Hour)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = a.finishes(24*time.Hour+time.Minute, begun)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// A SIGN-IN THAT CANNOT BE CHECKED IS NOT TOO OLD. The caller is told to try again, and
// nothing is recorded as blocked, because nothing was decided. Nothing goes ahead
// either.
func TestASignInThatCannotBeCheckedIsNeitherTakenNorRefused(t *testing.T) {
	a := newAdding(t)
	rec, begun := a.begins(time.Minute)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	a.Store = &identity.Store{Engine: failing{a.engine, "signInIdentitiesForUser"}}

	again, _ := a.begins(time.Minute)
	for step, rec := range map[string]*httptest.ResponseRecorder{"begin": again, "finish": a.finishes(time.Minute, begun)} {
		ref := answered(t, rec, http.StatusServiceUnavailable, codedShape, "session_check_unavailable", "the statement failed")
		loggedOnce(t, a.log, ref, "the statement failed")
		require.Equal(t, "1", rec.Header().Get("Retry-After"), step)
	}
	for _, ev := range a.audit.snapshot() {
		require.NotEqual(t, identity.AuditOutcomeBlocked, ev.Outcome, "%s: %s", ev.Action, ev.FailureReason)
	}
	require.Empty(t, a.engine.mutations)
}
