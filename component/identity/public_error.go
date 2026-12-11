package identity

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/MemQL/Engine/core/publicerror"
)

// public_error.go -- what identity's HTTP surfaces answer a failed request
// with (core/publicerror): the status, a protocol code, the fixed message and
// a reference. What went wrong is on one line of the node's log under that
// reference, written before the answer.

// RecordHTTPError writes the log line for a request this node fails or
// refuses and returns the reference the answer must carry.
//
// The line holds the status, the code, diagnosis (the sentence a caller used
// to be sent), the request's path and method, and attrs: key and value pairs
// such as "error", err.Error(). A 5xx is a failure and logs at Error; anything
// else is a refusal and logs at Info. A nil logger logs to slog.Default().
//
// The reference is the one server code put on the request's context
// (publicerror.WithRef), or a new one. Nothing the caller sent is read for it.
func RecordHTTPError(r *http.Request, logger *slog.Logger, status int, code, diagnosis string, attrs ...any) string {
	ctx := context.Background()
	path, method := "", ""
	if r != nil {
		ctx, method = r.Context(), r.Method
		if r.URL != nil {
			path = r.URL.Path
		}
	}
	ref := publicerror.RefFrom(ctx)
	if ref == "" {
		ref = publicerror.NewRef()
	}
	kind := publicerror.Refusal
	if status >= http.StatusInternalServerError {
		kind = publicerror.Failure
	}
	line := make([]any, 0, len(attrs)+10)
	line = append(line, "status", status, "code", code, "message", diagnosis, "path", path, "method", method)
	line = append(line, attrs...)
	publicerror.Record(ctx, logger, ref, kind, line...)
	return ref
}

// errorEnvelope is the server's HTTP error shape (component/server):
// {code, message, error_id}. A route with no body shape of its own answers
// with it.
type errorEnvelope struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	ErrorId string `json:"error_id"`
}

// WriteErrorEnvelope writes the server's envelope for a reference that is
// already on a log line.
func WriteErrorEnvelope(w http.ResponseWriter, status int, code, ref string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(&errorEnvelope{Code: code, Message: publicerror.Message, ErrorId: ref})
}

// WriteHTTPError logs a failed request (RecordHTTPError) and answers it with
// the server's envelope. It returns the reference.
func WriteHTTPError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, status int, code, diagnosis string, attrs ...any) string {
	ref := RecordHTTPError(r, logger, status, code, diagnosis, attrs...)
	WriteErrorEnvelope(w, status, code, ref)
	return ref
}
