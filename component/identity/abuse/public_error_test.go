package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/core/publicerror"
)

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

type auditCapture struct{ events []identity.AuditEvent }

func (a *auditCapture) Log(_ context.Context, ev identity.AuditEvent) {
	a.events = append(a.events, ev)
}

// TestARefusalIsReferencedOnTheLogAndInTheAudit: the refusal's reference was
// six hex digits kept only in the audit row's detail. It is now the shared
// reference, on one line of the node's log and in the audit detail, and the
// body says the fixed message.
func TestARefusalIsReferencedOnTheLogAndInTheAudit(t *testing.T) {
	var log bytes.Buffer
	audit := &auditCapture{}
	m := &Middleware{Logger: slog.New(slog.NewJSONHandler(&log, nil)), Audit: audit}
	req := httptest.NewRequest(http.MethodPost, "/auth/magic-link", strings.NewReader(""))
	req.Header.Set("X-Request-Id", "ERR-ffffffffffffffffffffffffffffffff")
	rec := httptest.NewRecorder()
	m.reject(rec, req, http.StatusBadRequest, FailureDisposableDomain, "203.0.113.1", "a@b.test", nil)

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	ref, _ := body["errorId"].(string)
	if len(body) != 3 || body["error"] != "request_blocked" || body["message"] != publicerror.Message ||
		!publicRef.MatchString(ref) || ref == "ERR-ffffffffffffffffffffffffffffffff" {
		t.Fatalf("body = %v", body)
	}
	if strings.Contains(rec.Body.String(), FailureDisposableDomain) {
		t.Fatalf("the body names the control that fired: %s", rec.Body.String())
	}
	if len(audit.events) != 1 || audit.events[0].Detail["errorId"] != ref {
		t.Fatalf("the audit event does not carry the reference: %+v", audit.events)
	}
	var line map[string]any
	if err := json.Unmarshal(log.Bytes(), &line); err != nil {
		t.Fatalf("want one JSON line, got %q", log.String())
	}
	if line["error_id"] != ref || line["reason"] != FailureDisposableDomain || line["level"] != "INFO" {
		t.Fatalf("line = %v", line)
	}
	if strings.Contains(log.String(), "a@b.test") {
		t.Fatalf("the log line carries the address the audit row keeps: %s", log.String())
	}
}

// TestTheBrowserRendererIsHandedTheReference: the page that answers POST
// /login can show the reference the log line holds.
func TestTheBrowserRendererIsHandedTheReference(t *testing.T) {
	var log bytes.Buffer
	var seen string
	m := &Middleware{
		Logger: slog.New(slog.NewJSONHandler(&log, nil)),
		RenderReject: func(w http.ResponseWriter, r *http.Request, status int, _ string) {
			seen = publicerror.RefFrom(r.Context())
			w.WriteHeader(status)
		},
	}
	m.reject(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("")),
		http.StatusTooManyRequests, FailureRateLimited, "203.0.113.1", "", nil)
	if !publicRef.MatchString(seen) || !strings.Contains(log.String(), seen) {
		t.Fatalf("the renderer saw %q; log %q", seen, log.String())
	}
}
