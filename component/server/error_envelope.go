package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"

	"github.com/MemQL/Engine/core/publicerror"
)

// errorEnvelope is the shape MemQL writes for an HTTP error: a short stable
// code, publicerror.Message and the reference. What went wrong is logged under
// the reference, never sent (core/publicerror).
type errorEnvelope struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	ErrorId string `json:"error_id"`
}

// WriteSafeError answers a failed request with the envelope: statusCode, code,
// publicerror.Message and a reference. Before it writes, it logs err and
// message, the sentence a caller used to be sent, on one line under that
// reference: at Error for a 5xx, at Info for a refusal. A nil logger logs to
// slog.Default(); the line is never dropped.
//
// The reference is the one server code put on the request's context
// (publicerror.WithRef), or a new one. Nothing the caller sent is read for it.
func WriteSafeError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, statusCode int, code, message string, err error) {
	ctx := context.Background()
	path, method := "", ""
	if r != nil {
		ctx, path, method = r.Context(), r.URL.Path, r.Method
	}
	ref := publicerror.RefFrom(ctx)
	if ref == "" {
		ref = publicerror.NewRef()
	}
	kind := publicerror.Refusal
	if statusCode >= http.StatusInternalServerError {
		kind = publicerror.Failure
	}
	publicerror.Record(ctx, logger, ref, kind,
		"status", statusCode,
		"code", code,
		"message", message,
		"error", fmt.Sprint(err),
		"path", path,
		"method", method,
	)
	writeEnvelope(w, statusCode, code, ref)
}

func writeEnvelope(w http.ResponseWriter, statusCode int, code, ref string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(&errorEnvelope{Code: code, Message: publicerror.Message, ErrorId: ref})
}

// PanicRecoveryMiddleware wraps next so that a panic in any handler beneath it
// is recovered and logged, with its value and stack, under a reference. The
// panic value never reaches the wire.
//
// A panic before the answer started is answered with the 500 envelope. One
// after it started -- a status written, a byte sent, a flush, a hijacked
// connection -- is not: an envelope appended to part of an answer would read
// as the end of it. The middleware panics with http.ErrAbortHandler instead,
// which net/http answers by cutting the connection, so the caller sees a
// broken answer rather than a partial one made to look whole.
//
// panic(nil) is recovered too, including under GODEBUG=panicnil=1, where
// recover returns nil for it.
//
// The recovery layer is the outermost concern in the chain. Place it before
// auth + CORS so a panic in any inner layer is still caught.
func PanicRecoveryMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tracked := &startedWriter{ResponseWriter: w}
			returned := false
			defer func() {
				if returned {
					return
				}
				rec := recover()
				// ReverseProxy uses this sentinel to abort a partial response.
				// net/http must close/reset it; appending a JSON envelope would
				// corrupt the download and hide the transport failure.
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				ref := publicerror.RefFrom(r.Context())
				if ref == "" {
					ref = publicerror.NewRef()
				}
				publicerror.Record(r.Context(), logger, ref, publicerror.Panic,
					"panic", fmt.Sprint(rec),
					"path", r.URL.Path,
					"method", r.Method,
					"response_started", tracked.started,
					"stack", string(debug.Stack()),
				)
				if tracked.started {
					panic(http.ErrAbortHandler)
				}
				writeEnvelope(w, http.StatusInternalServerError, "internal", ref)
			}()
			next.ServeHTTP(tracked, r)
			returned = true
		})
	}
}

// startedWriter notes whether an answer has started, and passes everything
// else to the writer it wraps: a handler beneath it can still flush, take the
// connection over (the WebSocket bridge) and reach the server's own writer
// through http.ResponseController.
type startedWriter struct {
	http.ResponseWriter
	started bool
}

func (w *startedWriter) WriteHeader(statusCode int) {
	// A 1xx is informational: the answer's own status is still to come.
	if statusCode >= http.StatusOK || statusCode == http.StatusSwitchingProtocols {
		w.started = true
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *startedWriter) Write(p []byte) (int, error) {
	w.started = true
	return w.ResponseWriter.Write(p)
}

func (w *startedWriter) Flush() { _ = w.FlushError() }

func (w *startedWriter) FlushError() error {
	w.started = true
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *startedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.started = true
	}
	return conn, rw, err
}

func (w *startedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
