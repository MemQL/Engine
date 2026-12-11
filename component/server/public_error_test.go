package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/MemQL/Engine/core/publicerror"
)

// public_error_test.go -- every failure this server answers carries the fixed
// message and a reference, and the reference names one line of the node's log
// that holds what went wrong (core/publicerror).

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// callerRef is a reference a caller made up. It is never the one they get.
const callerRef = "ERR-ffffffffffffffffffffffffffffffff"

// sentinel stands for a raw error's words: a table, a driver, a panic value.
const sentinel = "SENTINEL-raw-detail-from-the-store"

// logLines is a log a test can read back, line by line.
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

// withRef returns the lines that name ref.
func (l *logLines) withRef(t *testing.T, ref string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var found []map[string]any
	for _, raw := range strings.Split(l.buf.String(), "\n") {
		if !strings.Contains(raw, ref) {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("a log line is not JSON: %q", raw)
		}
		if line["error_id"] == ref {
			found = append(found, line)
		}
	}
	return found
}

// defaultLog points slog.Default at a log the test reads, for the test.
func defaultLog(t *testing.T) *logLines {
	t.Helper()
	log := &logLines{}
	previous := slog.Default()
	slog.SetDefault(log.logger())
	t.Cleanup(func() { slog.SetDefault(previous) })
	return log
}

// envelopeOf decodes the server envelope and checks what every one carries.
func envelopeOf(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) errorEnvelope {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, status, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	var fields map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("the body is not one JSON envelope: %q", rec.Body.String())
	}
	if len(fields) != 3 {
		t.Fatalf("the envelope carries %v, want code, message and error_id only", fields)
	}
	var body errorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != code || body.Message != publicerror.Message || !publicRef.MatchString(body.ErrorId) {
		t.Fatalf("envelope = %+v, want code %q, the fixed message and a reference", body, code)
	}
	if body.ErrorId == callerRef {
		t.Fatal("the caller's own ERR- value became the reference")
	}
	if strings.Contains(rec.Body.String(), sentinel) {
		t.Fatalf("the body leaks the raw error: %q", rec.Body.String())
	}
	return body
}

// oneLine is the one log line under ref.
func oneLine(t *testing.T, log *logLines, ref string) map[string]any {
	t.Helper()
	lines := log.withRef(t, ref)
	if len(lines) != 1 {
		t.Fatalf("%d log lines name %s, want 1:\n%s", len(lines), ref, log.buf.String())
	}
	return lines[0]
}

func TestWriteSafeErrorSendsTheMessageAndLogsTheErrorUnderItsReference(t *testing.T) {
	log := &logLines{}
	req := httptest.NewRequest(http.MethodPost, "/some/path", nil)
	req.Header.Set("X-Request-Id", callerRef)
	rec := httptest.NewRecorder()

	WriteSafeError(rec, req, log.logger(), http.StatusBadRequest, "bad_request", "invalid request", errors.New(sentinel))

	body := envelopeOf(t, rec, http.StatusBadRequest, "bad_request")
	line := oneLine(t, log, body.ErrorId)
	if line["level"] != "INFO" || line["failure_kind"] != "refusal" {
		t.Errorf("a 400 is a refusal at Info: %v", line)
	}
	if !strings.Contains(line["error"].(string), sentinel) || line["message"] != "invalid request" || line["path"] != "/some/path" {
		t.Errorf("the line does not hold the diagnosis: %v", line)
	}
}

func TestWriteSafeErrorWithoutALoggerLogsToTheDefault(t *testing.T) {
	log := defaultLog(t)
	rec := httptest.NewRecorder()

	WriteSafeError(rec, httptest.NewRequest(http.MethodGet, "/", nil), nil, http.StatusInternalServerError, "internal", "internal server error", errors.New(sentinel))

	body := envelopeOf(t, rec, http.StatusInternalServerError, "internal")
	if line := oneLine(t, log, body.ErrorId); line["level"] != "ERROR" || line["failure_kind"] != "failure" {
		t.Errorf("a 500 is a failure at Error: %v", line)
	}
}

// failingHealth is a strict server whose one operation fails.
type failingHealth struct{}

func (failingHealth) GetHealthz(context.Context, GetHealthzRequestObject) (GetHealthzResponseObject, error) {
	return nil, errors.New(sentinel)
}

// servedBy prepares the server as Start does and returns what it serves,
// without listening.
func servedBy(t *testing.T, s *NetHTTP) http.Handler {
	t.Helper()
	_, cancel, err := s.prepareForRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return s.server.Handler
}

// TestTheStrictHandlersLogUnderTheServersLogger: a failed operation used to be
// answered with a reference no line held, because the strict handlers were
// given no logger.
func TestTheStrictHandlersLogUnderTheServersLogger(t *testing.T) {
	log := &logLines{}
	s, err := NewNetHTTP("public-error-test", WithStrictServer(failingHealth{}), WithLoggerWriter(log), WithBaseRouter(http.NewServeMux()))
	if err != nil {
		t.Fatal(err)
	}
	SetDraining(false)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-Id", callerRef)
	servedBy(t, s).ServeHTTP(rec, req)

	body := envelopeOf(t, rec, http.StatusInternalServerError, "internal")
	if line := oneLine(t, log, body.ErrorId); !strings.Contains(line["error"].(string), sentinel) {
		t.Errorf("the line does not hold the error: %v", line)
	}
}

// TestAStrictHandlerBuiltWithoutAServerLogsToTheDefault: NewStrictHandler on
// its own has no server logger; its answers are still logged.
func TestAStrictHandlerBuiltWithoutAServerLogsToTheDefault(t *testing.T) {
	log := defaultLog(t)
	SetDraining(false)
	handler := HandlerWithOptions(NewStrictHandler(failingHealth{}, nil), StdHTTPServerOptions{})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	body := envelopeOf(t, rec, http.StatusInternalServerError, "internal")
	oneLine(t, log, body.ErrorId)
}

func TestAPanicBeforeAnyOutputIsAnsweredWithTheEnvelope(t *testing.T) {
	log := &logLines{}
	handler := PanicRecoveryMiddleware(log.logger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(sentinel)
	}))
	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	req.Header.Set("X-Request-Id", callerRef)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := envelopeOf(t, rec, http.StatusInternalServerError, "internal")
	line := oneLine(t, log, body.ErrorId)
	if line["failure_kind"] != "panic" || line["panic"] != sentinel || !strings.Contains(line["stack"].(string), "goroutine") {
		t.Errorf("the line does not hold the panic and its stack: %v", line)
	}
}

// TestAPanicAfterPartOfTheAnswerAbortsIt: an envelope appended to a body that
// had started would make a partial answer read as a whole one. The response is
// aborted instead, and the panic is still logged under a reference.
func TestAPanicAfterPartOfTheAnswerAbortsIt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start func(http.ResponseWriter)
	}{
		{"after a write", func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"rows":[1,2`)) }},
		{"after the status", func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }},
		{"after a flush", func(w http.ResponseWriter) { w.(http.Flusher).Flush() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &logLines{}
			handler := PanicRecoveryMiddleware(log.logger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tc.start(w)
				panic(sentinel)
			}))
			rec := httptest.NewRecorder()
			var aborted any
			func() {
				defer func() { aborted = recover() }()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/rows", nil))
			}()
			if aborted != http.ErrAbortHandler {
				t.Fatalf("the middleware ended with %v, want http.ErrAbortHandler", aborted)
			}
			if strings.Contains(rec.Body.String(), "error_id") || strings.Contains(rec.Body.String(), sentinel) {
				t.Fatalf("an envelope followed the partial answer: %q", rec.Body.String())
			}
			found := 0
			for _, raw := range strings.Split(log.buf.String(), "\n") {
				var line map[string]any
				if json.Unmarshal([]byte(raw), &line) == nil && line["failure_kind"] == "panic" && line["panic"] == sentinel && publicRef.MatchString(line["error_id"].(string)) {
					found++
				}
			}
			if found != 1 {
				t.Fatalf("want one panic line under a reference:\n%s", log.buf.String())
			}
		})
	}
}

// TestPanicNilIsRecoveredToo: with GODEBUG=panicnil=1 recover returns nil for
// panic(nil), which a check of recover's value alone lets through.
func TestPanicNilIsRecoveredToo(t *testing.T) {
	t.Setenv("GODEBUG", "panicnil=1")
	log := &logLines{}
	handler := PanicRecoveryMiddleware(log.logger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(nil)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	body := envelopeOf(t, rec, http.StatusInternalServerError, "internal")
	oneLine(t, log, body.ErrorId)
}

// hijackable is a ResponseWriter that can be taken over, as net/http's is.
type hijackable struct {
	*httptest.ResponseRecorder
	hijacked bool
}

func (h *hijackable) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, nil
}

// TestTheRecoveryWriterKeepsWhatAHandlerNeeds: the WebSocket bridge takes the
// connection over, and a streaming answer flushes. Wrapping the writer to see
// whether an answer started must not take either away.
func TestTheRecoveryWriterKeepsWhatAHandlerNeeds(t *testing.T) {
	under := &hijackable{ResponseRecorder: httptest.NewRecorder()}
	handler := PanicRecoveryMiddleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("the writer a handler sees cannot be hijacked")
		}
		if _, _, err := hj.Hijack(); err != nil {
			t.Fatal(err)
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatalf("flush through the response controller: %v", err)
		}
	}))
	handler.ServeHTTP(under, httptest.NewRequest(http.MethodGet, "/memql/ws", nil))
	if !under.hijacked {
		t.Fatal("the hijack did not reach the server's writer")
	}
}

func TestReadyzSaysWhichCheckFailedAndKeepsWhyInTheLog(t *testing.T) {
	ResetReadinessChecks()
	t.Cleanup(func() { ResetReadinessChecks(); SetDraining(false) })
	SetDraining(false)
	RegisterReadinessCheck("critical-schema", func(context.Context) error {
		return errors.New(`schema check for "session_account" failed: ` + sentinel)
	})
	RegisterReadinessCheck("other", func(context.Context) error { return nil })

	log := &logLines{}
	s, err := NewNetHTTP("public-error-test", WithStrictServer(failingHealth{}), WithLoggerWriter(log), WithBaseRouter(http.NewServeMux()))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	servedBy(t, s).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), sentinel) || strings.Contains(rec.Body.String(), "session_account") {
		t.Fatalf("the body leaks the check's error: %q", rec.Body.String())
	}
	var body struct {
		Status  string           `json:"status"`
		Checks  []map[string]any `json:"checks"`
		ErrorId string           `json:"error_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "not_ready" || !publicRef.MatchString(body.ErrorId) || len(body.Checks) != 2 {
		t.Fatalf("body = %+v", body)
	}
	for _, check := range body.Checks {
		if len(check) != 2 || check["name"] == nil || check["ready"] == nil {
			t.Errorf("a check carries %v, want its name and whether it is ready", check)
		}
	}
	line := oneLine(t, log, body.ErrorId)
	if line["level"] != "WARN" || line["check"] != "critical-schema" || !strings.Contains(line["error"].(string), sentinel) {
		t.Errorf("the line does not hold the failed check: %v", line)
	}
}

func TestANamedRouteMethodRefusalUsesItsPrivateLog(t *testing.T) {
	log := &logLines{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /operation/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	s, err := NewNetHTTP("public-error-test", WithStrictServer(failingHealth{}), WithBaseRouter(mux), WithLoggerWriter(log))
	if err != nil {
		t.Fatal(err)
	}
	h := servedBy(t, s)
	for _, path := range []string{"/healthz", "/readyz", "/livez", "/operation/entry"} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodDelete, path, nil)
			h.ServeHTTP(rec, req)
			if rec.Header().Get("Allow") == "" {
				t.Fatal("method refusal lost Allow")
			}
			env := envelopeOf(t, rec, http.StatusMethodNotAllowed, "method_not_allowed")
			if lines := log.withRef(t, env.ErrorId); len(lines) != 1 {
				t.Fatalf("private log has %d records for the reference", len(lines))
			}
		})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/no-such-route", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path got %d", rec.Code)
	}
}

// The router exposes method matching to CORS so an operation with its own
// preflight keeps that policy when method refusals are mapped to public errors.
func TestAMappedMethodRefusalPreservesTheRoutesPreflight(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("OPTIONS /operation", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Headers", "X-Operation")
		w.WriteHeader(http.StatusNoContent)
	})
	s, err := NewNetHTTP("public-error-test", WithStrictServer(failingHealth{}), WithBaseRouter(mux))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodOptions, "/operation", nil)
	req.Header.Set("Origin", "https://example.test")
	rec := httptest.NewRecorder()
	servedBy(t, s).ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "X-Operation" {
		t.Fatalf("route preflight headers = %q", got)
	}
}
