package identity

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

	"github.com/MemQL/Engine/core/publicerror"
)

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// TestWriteHTTPErrorAnswersWithTheEnvelopeAndLogsUnderItsReference: the body
// is the server's envelope with the fixed message; the sentence and the error
// are on the one log line that names the body's reference.
func TestWriteHTTPErrorAnswersWithTheEnvelopeAndLogsUnderItsReference(t *testing.T) {
	var log bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	req.Header.Set("X-Request-Id", "ERR-ffffffffffffffffffffffffffffffff")
	rec := httptest.NewRecorder()

	ref := WriteHTTPError(rec, req, logger, http.StatusInternalServerError, "internal", "marshal jwks", "error", "SENTINEL-raw")

	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 3 || body["code"] != "internal" || body["message"] != publicerror.Message || body["error_id"] != ref {
		t.Fatalf("body = %v, want {code, message, error_id} with the fixed message and %s", body, ref)
	}
	if !publicRef.MatchString(ref) || ref == "ERR-ffffffffffffffffffffffffffffffff" {
		t.Fatalf("reference %q", ref)
	}
	if strings.Contains(rec.Body.String(), "SENTINEL") || strings.Contains(rec.Body.String(), "marshal jwks") {
		t.Fatalf("the body carries the diagnosis: %s", rec.Body.String())
	}
	var line map[string]any
	if err := json.Unmarshal(log.Bytes(), &line); err != nil {
		t.Fatalf("want one JSON line, got %q", log.String())
	}
	if line["error_id"] != ref || line["level"] != "ERROR" || line["message"] != "marshal jwks" ||
		line["error"] != "SENTINEL-raw" || line["path"] != "/.well-known/jwks.json" || line["code"] != "internal" {
		t.Fatalf("line = %v", line)
	}
}

// TestRecordHTTPErrorLogsARefusalAtInfoAndToTheDefaultLogger: a 4xx is a
// refusal, and a nil logger is the process default.
func TestRecordHTTPErrorLogsARefusalAtInfoAndToTheDefaultLogger(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	ref := RecordHTTPError(httptest.NewRequest(http.MethodPost, "/x", nil), nil, http.StatusUnauthorized, "unauthenticated", "no credential")
	if !strings.Contains(log.String(), `"error_id":"`+ref+`"`) || !strings.Contains(log.String(), `"level":"INFO"`) {
		t.Fatalf("log = %q", log.String())
	}
}

// TestRecordHTTPErrorReusesAReferenceTheServerSet: a layer that minted a
// reference and put it on the request (publicerror.WithRef) is answered under
// it, not a second one.
func TestRecordHTTPErrorReusesAReferenceTheServerSet(t *testing.T) {
	ref := publicerror.NewRef()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(publicerror.WithRef(context.Background(), ref))
	if got := RecordHTTPError(req, slog.New(slog.DiscardHandler), http.StatusBadRequest, "bad_request", "x"); got != ref {
		t.Fatalf("reference = %q, want the one on the request %q", got, ref)
	}
}
