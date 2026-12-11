package verifier_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/core/publicerror"
)

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// envelopeFrom checks that a refusal is the server's envelope -- the code,
// the fixed message, a reference -- and returns the reference.
func envelopeFrom(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) string {
	t.Helper()
	if rec.Code != status || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q, body %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the body is not the envelope: %q", rec.Body.String())
	}
	ref, _ := body["error_id"].(string)
	if len(body) != 3 || body["code"] != code || body["message"] != publicerror.Message || !publicRef.MatchString(ref) {
		t.Fatalf("body = %v, want code %q, the fixed message and a reference", body, code)
	}
	return ref
}

// lineUnder is the one log line under ref.
func lineUnder(t *testing.T, log *bytes.Buffer, ref string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(raw), &line) == nil && line["error_id"] == ref {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d lines under %s, want 1:\n%s", len(found), ref, log.String())
	}
	return found[0]
}

// TestTheMiddlewareRefusesWithTheEnvelope: the middleware answered in plain
// text, the standing refusals with their sentence. It answers with a code,
// the fixed message and a reference, and the sentence is on the log line.
func TestTheMiddlewareRefusesWithTheEnvelope(t *testing.T) {
	serve := func(v *verifier.Verifier, log *bytes.Buffer, authorization string, opts verifier.MiddlewareOptions) *httptest.ResponseRecorder {
		opts.Logger = slog.New(slog.NewJSONHandler(log, nil))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/memql/query", nil)
		req.Header.Set("X-Request-Id", "ERR-ffffffffffffffffffffffffffffffff")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		verifier.HTTPMiddleware(v, opts)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("a refused request reached the handler")
		})).ServeHTTP(rec, req)
		return rec
	}

	t.Run("no credential", func(t *testing.T) {
		var log bytes.Buffer
		ref := envelopeFrom(t, serve(newStandingFixture(t).v, &log, "", verifier.MiddlewareOptions{}), http.StatusUnauthorized, "unauthenticated")
		if line := lineUnder(t, &log, ref); !strings.Contains(line["error"].(string), "no authentication token") || line["level"] != "INFO" {
			t.Fatalf("line = %v", line)
		}
	})
	t.Run("a credential that does not verify", func(t *testing.T) {
		var log bytes.Buffer
		ref := envelopeFrom(t, serve(newStandingFixture(t).v, &log, "Bearer not-a-token", verifier.MiddlewareOptions{}), http.StatusUnauthorized, "unauthenticated")
		lineUnder(t, &log, ref)
	})
	for _, tc := range []struct {
		name    string
		arrange func(*standingRows)
		status  int
		code    string
		why     string
	}{
		{"session revoked", func(r *standingRows) { r.revoked[standingSession] = true }, http.StatusUnauthorized, "session_revoked", "session revoked"},
		{"session unknown", func(r *standingRows) { delete(r.revoked, standingSession) }, http.StatusUnauthorized, "session_not_found", "session not found"},
		{"person not active", func(r *standingRows) { delete(r.epochs, standingUser) }, http.StatusUnauthorized, "account_not_active", "account not active"},
		{"role changed since the mint", func(r *standingRows) { r.epochs[standingUser] = 4 }, http.StatusUnauthorized, "token_revoked", "token revoked"},
		{"rows unreadable", func(r *standingRows) { r.sessionErr = errorString("connection refused by sentinel-db") }, http.StatusServiceUnavailable, "session_check_unavailable", "sentinel-db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			f := newStandingFixture(t)
			tc.arrange(f.rows)
			rec := serve(f.v, &log, "Bearer "+f.session(t, 0), verifier.MiddlewareOptions{})
			ref := envelopeFrom(t, rec, tc.status, tc.code)
			if strings.Contains(rec.Body.String(), tc.why) {
				t.Fatalf("the body says %q: %s", tc.why, rec.Body.String())
			}
			line := lineUnder(t, &log, ref)
			text, _ := json.Marshal(line)
			if !strings.Contains(string(text), tc.why) {
				t.Fatalf("the line under %s does not say %q: %s", ref, tc.why, text)
			}
		})
	}
	t.Run("no checker", func(t *testing.T) {
		var log bytes.Buffer
		f := newStandingFixture(t)
		f.v.SetStanding(nil)
		ref := envelopeFrom(t, serve(f.v, &log, "Bearer "+f.session(t, 0), verifier.MiddlewareOptions{}), http.StatusInternalServerError, "session_check_unconfigured")
		lineUnder(t, &log, ref)
	})
	t.Run("no verifier", func(t *testing.T) {
		var log bytes.Buffer
		ref := envelopeFrom(t, serve(nil, &log, "", verifier.MiddlewareOptions{}), http.StatusInternalServerError, "verifier_unconfigured")
		if line := lineUnder(t, &log, ref); line["level"] != "ERROR" {
			t.Fatalf("line = %v", line)
		}
	})
	t.Run("the unauthorized handler set in the options is handed the reference", func(t *testing.T) {
		var log bytes.Buffer
		var seen string
		f := newStandingFixture(t)
		f.rows.revoked[standingSession] = true
		serve(f.v, &log, "Bearer "+f.session(t, 0), verifier.MiddlewareOptions{
			UnauthorizedHandler: func(w http.ResponseWriter, r *http.Request) {
				seen = publicerror.RefFrom(r.Context())
				w.WriteHeader(http.StatusUnauthorized)
			},
		})
		if !publicRef.MatchString(seen) {
			t.Fatalf("the handler saw %q", seen)
		}
		lineUnder(t, &log, seen)
	})
}

type errorString string

func (e errorString) Error() string { return string(e) }

// A failed check ends a stream with its code as the status's ErrorInfo reason,
// so the code survives when the server's outermost layer puts the fixed
// message in place of the sentence. The sentence stays for that layer's log.
func TestAStreamRefusalCarriesItsCodeAsTheReason(t *testing.T) {
	for _, tc := range []struct {
		refusal  error
		code     codes.Code
		sentence string
	}{
		{verifier.ErrSessionRevoked, codes.Unauthenticated, "session revoked"},
		{verifier.ErrSessionUnknown, codes.Unauthenticated, "session not found"},
		{verifier.ErrPersonInactive, codes.Unauthenticated, "account not active"},
		{verifier.ErrTokenSuperseded, codes.Unauthenticated, "token revoked"},
		{identity.ErrNotAPersonsSession, codes.Unauthenticated, identity.ErrNotAPersonsSession.Error()},
		{verifier.ErrStandingNotConfigured, codes.Internal, verifier.ErrStandingNotConfigured.Error()},
		{errors.New("sentinel-db: connection refused"), codes.Unavailable, "session check unavailable"},
	} {
		st, ok := status.FromError(verifier.StandingStatus(tc.refusal))
		if !ok || st.Code() != tc.code || st.Message() != tc.sentence {
			t.Errorf("%v: status = %v, want %s %q", tc.refusal, st, tc.code, tc.sentence)
			continue
		}
		details := st.Details()
		info, _ := firstErrorInfo(details)
		if len(details) != 1 || info == nil || info.GetReason() != verifier.StandingCode(tc.refusal) || len(info.GetMetadata()) != 0 {
			t.Errorf("%v: details = %v, want one ErrorInfo with reason %q", tc.refusal, details, verifier.StandingCode(tc.refusal))
		}
	}
}

func firstErrorInfo(details []any) (*errdetails.ErrorInfo, bool) {
	for _, d := range details {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			return info, true
		}
	}
	return nil, false
}
