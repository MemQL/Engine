package http

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/core/publicerror"
)

// public_error_test.go -- every identity answer to a failed request carries
// the fixed message and a reference, in the field its shape already had, and
// the reference names the one line of the node's log that holds what the
// answer used to say.

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// callerRef is a reference a caller made up. It is never the one they get.
const callerRef = "ERR-ffffffffffffffffffffffffffffffff"

type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// publicLines is every "public error" line, in order.
func (l *logLines) publicLines(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(l.buf.String()), "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(raw), &line) == nil && line["msg"] == "public error" {
			lines = append(lines, line)
		}
	}
	return lines
}

// shape is where a body shape keeps its code, message and reference.
type shape struct {
	name                  string
	code, message, refKey string
	extra                 []string // other keys the shape may carry
}

var (
	// writeJSONError's shape: {error: code, message, errorId}.
	jsonErrorShape = shape{"writeJSONError", "error", "message", "errorId", nil}
	// The device grant's: {error, error_description, interval, errorId}.
	deviceShape = shape{"device grant", "error", "error_description", "errorId", []string{"interval"}}
	// The passkey, badge, node bootstrap and bearer routes':
	// {success:false, error, errorCode, errorId}.
	codedShape = shape{"coded", "errorCode", "error", "errorId", []string{"success"}}
	// The server's envelope: {code, message, error_id}.
	envelopeShape = shape{"envelope", "code", "message", "error_id", nil}
)

// answered checks a failure body against its shape and returns its
// reference: the status, the code, the fixed message, a reference no caller
// chose, no key the shape does not have, and no trace of raw.
func answered(t *testing.T, rec *httptest.ResponseRecorder, status int, sh shape, code, raw string) string {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, status, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the body is not JSON: %q", rec.Body.String())
	}
	allowed := map[string]bool{sh.code: true, sh.message: true, sh.refKey: true}
	for _, key := range sh.extra {
		allowed[key] = true
	}
	for key := range body {
		if !allowed[key] {
			t.Errorf("the %s body carries %q: %v", sh.name, key, body)
		}
	}
	if success, ok := body["success"]; ok && success != false {
		t.Errorf("success = %v on a failure", success)
	}
	if body[sh.code] != code {
		t.Errorf("%s = %v, want %q", sh.code, body[sh.code], code)
	}
	if body[sh.message] != publicerror.Message {
		t.Errorf("%s = %v, want the fixed message", sh.message, body[sh.message])
	}
	ref, _ := body[sh.refKey].(string)
	if !publicRef.MatchString(ref) || ref == callerRef {
		t.Fatalf("%s = %q, want a reference the server minted", sh.refKey, ref)
	}
	if raw != "" && strings.Contains(rec.Body.String(), raw) {
		t.Fatalf("the body carries %q: %s", raw, rec.Body.String())
	}
	return ref
}

// loggedOnce checks that exactly one line names ref and that it holds raw.
func loggedOnce(t *testing.T, log *logLines, ref, raw string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, line := range log.publicLines(t) {
		if line["error_id"] == ref {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d lines name %s, want 1:\n%s", len(found), ref, log.buf.String())
	}
	text, _ := json.Marshal(found[0])
	if raw != "" && !strings.Contains(string(text), raw) {
		t.Fatalf("the line under %s does not hold %q: %s", ref, raw, text)
	}
	return found[0]
}

// TestTheTokenEndpointLogsTheParseErrorItUsedToSend: token.go answered a body
// it could not parse with the parser's own words.
func TestTheTokenEndpointLogsTheParseErrorItUsedToSend(t *testing.T) {
	log := &logLines{}
	s := &Server{Logger: log.logger()}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Id", callerRef)
	rec := httptest.NewRecorder()
	s.handleToken(rec, req)

	ref := answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_request", "invalid URL escape")
	if line := loggedOnce(t, log, ref, "invalid URL escape"); line["level"] != "INFO" {
		t.Errorf("a refusal logs at Info: %v", line)
	}
}

// TestTheDeviceEndpointLogsTheParseErrorItUsedToSend: device.go did the same.
func TestTheDeviceEndpointLogsTheParseErrorItUsedToSend(t *testing.T) {
	log := &logLines{}
	s, _ := newDeviceTestServer(t)
	s.Logger = log.logger()
	req := httptest.NewRequest(http.MethodPost, "/device/code", strings.NewReader("client_id=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handleDeviceCode(rec, req)

	ref := answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_request", "invalid URL escape")
	loggedOnce(t, log, ref, "invalid URL escape")
}

// TestRegistrationLogsTheAddressItUsedToEcho: register.go repeated the
// redirect URI it refused.
func TestRegistrationLogsTheAddressItUsedToEcho(t *testing.T) {
	log := &logLines{}
	s, _ := newRegisterTestServer(true)
	s.Logger = log.logger()
	rec := postRegister(t, s, `{"redirect_uris":["http://sentinel-host.example/cb"]}`)

	ref := answered(t, rec, http.StatusBadRequest, jsonErrorShape, "invalid_redirect_uri", "sentinel-host")
	loggedOnce(t, log, ref, "sentinel-host")
}

// TestAServerFailureCarriesTheReferenceItLogged: the handler logged one
// reference and put it in the sentence, and the body's errorId was a second
// one no line held.
func TestAServerFailureCarriesTheReferenceItLogged(t *testing.T) {
	log := &logLines{}
	s := &Server{Logger: log.logger()}
	rec := postTokenForm(t, s, "grant_type=refresh_token&refresh_token=x")

	ref := answered(t, rec, http.StatusInternalServerError, jsonErrorShape, "internal_error", "refresh unavailable")
	if line := loggedOnce(t, log, ref, "refresh unavailable"); line["level"] != "ERROR" {
		t.Errorf("a failure logs at Error: %v", line)
	}
	if n := len(log.publicLines(t)); n != 1 {
		t.Fatalf("%d lines for one failure, want 1:\n%s", n, log.buf.String())
	}
}

// TestADeviceGrantRefusalCarriesTheReferenceItLogged: the device grant's
// errorId was minted and never written anywhere.
func TestADeviceGrantRefusalCarriesTheReferenceItLogged(t *testing.T) {
	log := &logLines{}
	s, _ := newDeviceTestServer(t)
	s.Logger = log.logger()
	issued := requestDeviceCode(t, s, "")
	rec := pollToken(t, s, issued.DeviceCode, "")

	ref := answered(t, rec, http.StatusBadRequest, deviceShape, "authorization_pending", "")
	loggedOnce(t, log, ref, "not yet approved")
}

// TestPasskeySignInLogsTheBodyItCouldNotRead: the passkey routes sent the
// JSON decoder's words.
func TestPasskeySignInLogsTheBodyItCouldNotRead(t *testing.T) {
	log := &logLines{}
	s, _ := newPasskeyLoginServer(t)
	s.Logger = log.logger()
	t.Setenv(envAllowInsecurePair, "1")
	req := httptest.NewRequest(http.MethodPost, "http://identity.test/auth/webauthn/login/begin", strings.NewReader("{not json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleWebAuthnLoginBegin(rec, req)

	ref := answered(t, rec, http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	loggedOnce(t, log, ref, "invalid character")
}

// TestBadgeGrantLogsTheBodyItCouldNotRead: so did the badge grant.
func TestBadgeGrantLogsTheBodyItCouldNotRead(t *testing.T) {
	log := &logLines{}
	s := newBadgeGrantTestServer(t, &badgeStubEngine{rows: map[string]map[string]any{}})
	s.Logger = log.logger()
	t.Setenv(envAllowInsecurePair, "1")
	req := httptest.NewRequest(http.MethodPost, "http://identity.test/auth/badge/grant", strings.NewReader("{not json"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+mintTerminalBearer(t, s, "writer"))
	rec := httptest.NewRecorder()
	s.handleBadgeGrant(rec, req)

	ref := answered(t, rec, http.StatusBadRequest, codedShape, "bad_request", "invalid character")
	loggedOnce(t, log, ref, "invalid character")
}

// TestNodeBootstrapLogsTheClassItUsedToEcho: node bootstrap repeated the
// token class it refused. The node's client reads errorCode and the status,
// which stay.
func TestNodeBootstrapLogsTheClassItUsedToEcho(t *testing.T) {
	log := &logLines{}
	s := newBootstrapTestServer(t, "secret")
	s.Logger = log.logger()
	rec := driveBootstrapRequest(t, s, "secret", `{"tokenClass":"sentinel-class","nodeId":"x","nodeType":"bff"}`)

	ref := answered(t, rec, http.StatusBadRequest, codedShape, "bad_request", "sentinel-class")
	loggedOnce(t, log, ref, "sentinel-class")
}

// TestABearerRouteLogsWhyItRejectedTheToken: requireBearer sent the
// verifier's error, unlogged.
func TestABearerRouteLogsWhyItRejectedTheToken(t *testing.T) {
	log := &logLines{}
	s, _, _ := standingServer(t)
	s.Logger = log.logger()
	rec, _ := readStandingOn(t, s, "Bearer not-a-token")

	ref := answered(t, rec, http.StatusUnauthorized, codedShape, "unauthenticated", "token rejected")
	loggedOnce(t, log, ref, "token rejected")
}

// failingTransport is an upstream sign-in service nobody can reach.
type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: lookup sentinel-idp.invalid: no such host")
}

// TestFederatedSignInLogsTheAddressItCouldNotReach: oidc_start.go sent the
// upstream's address and the dial error.
func TestFederatedSignInLogsTheAddressItCouldNotReach(t *testing.T) {
	log := &logLines{}
	s := &Server{
		Cfg:      identity.Config{OIDC: oidc.Config{Enabled: true, Issuer: "https://sentinel-idp.invalid", ClientID: "x"}},
		Logger:   log.logger(),
		oidcHTTP: &http.Client{Transport: failingTransport{}},
	}
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc/start", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handleOIDCStart(rec, req)

	ref := answered(t, rec, http.StatusBadGateway, jsonErrorShape, "temporarily_unavailable", "sentinel-idp")
	loggedOnce(t, log, ref, "sentinel-idp")
}

// TestThePlainTextAnswersAreTheEnvelope: the routes that answered with bare
// text answer with the server's envelope.
func TestThePlainTextAnswersAreTheEnvelope(t *testing.T) {
	t.Run("federated sign-in where passkeys are the only way in", func(t *testing.T) {
		log := &logLines{}
		s := &Server{Cfg: identity.Config{DeployProvider: "docker-local"}, Logger: log.logger()}
		for _, handler := range []http.HandlerFunc{s.handleOIDCStart, s.handleOIDCCallback} {
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodGet, "/auth/oidc/start", nil))
			ref := answered(t, rec, http.StatusForbidden, envelopeShape, "passkeys_only", "")
			loggedOnce(t, log, ref, "passkeys only")
		}
	})
	t.Run("no request", func(t *testing.T) {
		log := &logLines{}
		s := &Server{Logger: log.logger()}
		rec := httptest.NewRecorder()
		if s.requireSecureRequest(rec, nil) {
			t.Fatal("a missing request was admitted")
		}
		ref := answered(t, rec, http.StatusBadRequest, envelopeShape, "bad_request", "")
		loggedOnce(t, log, ref, "no request")
	})
}
