package http

// setup_test.go -- a local instance is claimed from outside it. POST /setup
// begins the owner's passkey enrolment, as the setup page's form did, and
// answers the token the passkey routes take. See setup.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ownerDetails is a complete claim of a fresh instance.
var ownerDetails = SetupRequest{
	Domain:         "test",
	BrandName:      "Example Organization",
	OwnerEmail:     "owner@example.test",
	OwnerFirstName: "Ada",
	OwnerLastName:  "Owner",
}

func postSetup(t *testing.T, s *Server, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, ok := body.([]byte)
	if !ok {
		var err error
		raw, err = json.Marshal(body)
		require.NoError(t, err)
	}
	r := httptest.NewRequest(http.MethodPost, target+"/setup", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handleSetup(w, r)
	return w
}

// enrolmentRows counts the owner enrolments begun on the instance.
func enrolmentRows(t *testing.T, s *Server) int {
	t.Helper()
	var n int
	require.NoError(t, s.Store.DirectDB().QueryRowContext(context.Background(), `SELECT count(*) FROM identity_bootstrap_enrollment`).Scan(&n))
	return n
}

func TestALocalInstanceIsClaimedFromOutsideThroughSetup(t *testing.T) {
	first, second, e := bootstrapServers(t, "docker-local")
	w := postSetup(t, first, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var answer SetupResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	require.NotEmpty(t, answer.BootstrapToken)

	// The token is the one the passkey routes take, on any server.
	begin := bootstrapRegister(t, second, answer.BootstrapToken, false, map[string]string{})
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	done := bootstrapRegister(t, first, answer.BootstrapToken, true, WebAuthnRegisterFinishRequest{
		ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String()),
	})
	require.Equal(t, http.StatusOK, done.Code, done.Body.String())
	require.Equal(t, 1, e.users, "the claim made one owner")
	require.Equal(t, "Example Organization", e.organization, "the claim set up the owner's organization")

	// Claimed: setup is gone, for whoever asks next.
	again := postSetup(t, second, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusNotFound, again.Code, again.Body.String())
}

func TestSetupServesOnlyALocalInstance(t *testing.T) {
	// Elsewhere the owner's address is verified by mail before a passkey is
	// enrolled, and the engine keeps no mail sender: nothing is begun.
	for _, provider := range []string{"", "hosted"} {
		s, _, _ := bootstrapServers(t, provider)
		w := postSetup(t, s, "https://identity.test", ownerDetails)
		require.Equal(t, http.StatusNotFound, w.Code, "provider %q: %s", provider, w.Body.String())
		require.Zero(t, enrolmentRows(t, s), "provider %q began an enrolment", provider)
	}
}

func TestSetupAnswersOnlyOverASecureRequest(t *testing.T) {
	s, _, _ := bootstrapServers(t, "docker-local")
	w := postSetup(t, s, "http://identity.test", ownerDetails)
	require.Equal(t, http.StatusForbidden, w.Code, "the token travels in the answer, so plain HTTP is refused")
	require.Zero(t, enrolmentRows(t, s))

	// Behind the proxy that ends TLS, the forwarded scheme says so.
	raw, err := json.Marshal(ownerDetails)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "http://identity.test/setup", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handleSetup(rec, r)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestSetupRefusesIncompleteOwnerDetails(t *testing.T) {
	s, _, _ := bootstrapServers(t, "docker-local")
	with := func(change func(*SetupRequest)) SetupRequest {
		d := ownerDetails
		change(&d)
		return d
	}
	for name, body := range map[string]any{
		"no organization name":             with(func(d *SetupRequest) { d.BrandName = " " }),
		"an organization name too long":    with(func(d *SetupRequest) { d.BrandName = strings.Repeat("a", 201) }),
		"no domain":                        with(func(d *SetupRequest) { d.Domain = "" }),
		"no owner address":                 with(func(d *SetupRequest) { d.OwnerEmail = "" }),
		"an owner address that is not one": with(func(d *SetupRequest) { d.OwnerEmail = "Ada <owner@example.test>" }),
		"no first name":                    with(func(d *SetupRequest) { d.OwnerFirstName = "" }),
		"no last name":                     with(func(d *SetupRequest) { d.OwnerLastName = "" }),
		"an unknown registration mode":     with(func(d *SetupRequest) { d.RegistrationMode = "everyone" }),
		"a body that is not JSON":          []byte("domain=test"),
		"a field setup does not know":      []byte(`{"domain":"test","brandName":"Example Organization","ownerEmail":"owner@example.test","ownerFirstName":"Ada","ownerLastName":"Owner","role":"owner"}`),
	} {
		w := postSetup(t, s, "https://identity.test", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
	}
	require.Zero(t, enrolmentRows(t, s), "a refused claim began an enrolment")
}

func TestSetupIsSealedUnlessTheInstanceIsProvablyUnclaimed(t *testing.T) {
	// An owner already named, with no bootstrap stamp: sealed.
	s, _, e := bootstrapServers(t, "docker-local")
	e.user = map[string]any{"id": "v1:identity:user:named", "primaryEmail": "owner@example.test", "role": "owner", "active": true}
	w := postSetup(t, s, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

	// The owner signal unreadable: sealed, because unknown is not unclaimed.
	s, _, e = bootstrapServers(t, "docker-local")
	e.fail = "activeUsers("
	w = postSetup(t, s, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	require.Zero(t, enrolmentRows(t, s))

	// The instance's settings unreadable: the pending check that comes first
	// cannot be made, and nothing is begun.
	s, _, e = bootstrapServers(t, "docker-local")
	e.fail = "clusterSettingsCurrent("
	w = postSetup(t, s, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.Zero(t, enrolmentRows(t, s))

	// An owner already named for the instance and not yet enrolled: that
	// setup is resumed, not replaced by a new claim.
	s, _, e = bootstrapServers(t, "docker-local")
	e.settings = map[string]any{"id": "cluster", "bootstrapEmail": "named@example.test", "bootstrapFirstName": "Ada", "bootstrapLastName": "Owner", "clusterDomain": "test", "brandName": "Example Organization", "bootstrappedAt": ""}
	w = postSetup(t, s, "https://identity.test", ownerDetails)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Zero(t, enrolmentRows(t, s))
}

// TestSetupFailuresCarryTheFixedMessageAndALoggedReference: a refused claim
// and one the instance could not take answer as every identity route does,
// and what each would have said is on the one log line under the reference.
func TestSetupFailuresCarryTheFixedMessageAndALoggedReference(t *testing.T) {
	log := &logLines{}
	s, _, _ := bootstrapServers(t, "docker-local")
	s.Logger = log.logger()
	details := ownerDetails
	details.Domain = ""
	ref := answered(t, postSetup(t, s, "https://identity.test", details), http.StatusBadRequest, jsonErrorShape, "invalid_request", "Domain is required.")
	if line := loggedOnce(t, log, ref, "Domain is required."); line["level"] != "INFO" {
		t.Errorf("a refusal logs at Info: %v", line)
	}

	log = &logLines{}
	s, _, e := bootstrapServers(t, "docker-local")
	s.Logger = log.logger()
	e.fail = "clusterSettingsCurrent("
	ref = answered(t, postSetup(t, s, "https://identity.test", ownerDetails), http.StatusServiceUnavailable, jsonErrorShape, "setup_unavailable", "injected persistence failure")
	if line := loggedOnce(t, log, ref, "injected persistence failure"); line["level"] != "ERROR" {
		t.Errorf("a failure logs at Error: %v", line)
	}
}

func TestSetupIsMountedOnTheSignInNode(t *testing.T) {
	s, _, _ := bootstrapServers(t, "docker-local")
	mux := http.NewServeMux()
	s.Mount(mux)
	r := httptest.NewRequest(http.MethodPost, "https://identity.test/setup", strings.NewReader("not json"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	require.Equal(t, http.StatusBadRequest, w.Code, "POST /setup did not reach setup: %s", w.Body.String())
}
