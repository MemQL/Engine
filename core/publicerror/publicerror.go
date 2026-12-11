// Package publicerror is what a public transport of the engine answers a
// failure with, and what it keeps for whoever runs the node.
//
// A caller is told four things: the transport's status, a protocol code where
// one exists, Message, and a reference. The reference is minted here and
// nowhere else, from random bytes; it is never read from a request, whatever
// a header, a field or a query holds.
//
// Everything else is diagnosis: the Go error, the sentence a caller used to be
// sent, sizes, roles, requirements, query fragments, the words of a dependency
// or a driver. It goes to the node's log, on one line under the reference,
// before the answer is written (Record). Only whoever can read that log can
// read it.
package publicerror

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"runtime"
	"time"
)

// Message is the one text a caller is told about any failure, on every
// transport. It is the text the platform's interface boundary sends, word for
// word, so an interface shows one message whichever side of the platform
// failed.
const Message = "Something went wrong. Contact an administrator with this reference."

// refPrefix leads every reference; 32 lowercase hex digits follow it.
const refPrefix = "ERR-"

// NewRef returns a new reference: "ERR-" and 128 random bits as 32 lowercase
// hex digits. It reads no input, so no caller can choose it.
func NewRef() string {
	var b [16]byte
	// crypto/rand.Read never returns an error: since Go 1.24 it fills the
	// buffer or ends the program.
	_, _ = rand.Read(b[:])
	return refPrefix + hex.EncodeToString(b[:])
}

// IsRef reports whether s is a reference in the form NewRef makes, and
// nothing more. A reference this node's own listener sent, relayed by a
// bridge on the same node, is checked with it before it is passed on. Text
// from a caller is never a reference, whatever its form.
func IsRef(s string) bool {
	if len(s) != len(refPrefix)+32 || s[:len(refPrefix)] != refPrefix {
		return false
	}
	for _, c := range s[len(refPrefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type refKey struct{}

// WithRef returns ctx carrying ref, a reference server code minted, so that
// the code answering the caller on that request reuses it instead of minting
// a second one. Only server code calls it; a value that is not a reference is
// not carried.
func WithRef(ctx context.Context, ref string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !IsRef(ref) {
		return ctx
	}
	return context.WithValue(ctx, refKey{}, ref)
}

// RefFrom returns the reference WithRef put on ctx, or "".
func RefFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ref, _ := ctx.Value(refKey{}).(string)
	return ref
}

// Kind says what kind of failure a line records, and so its level.
type Kind string

const (
	// Failure is the node's own fault: a store that did not answer, a
	// dependency that failed. Error.
	Failure Kind = "failure"
	// Panic is a recovered panic. Error.
	Panic Kind = "panic"
	// Refusal is a request the node turned down on purpose: malformed
	// input, no credential, a capability the caller does not hold. Info.
	Refusal Kind = "refusal"
	// NotReady is a readiness check that did not hold. Warn: it is polled.
	NotReady Kind = "not_ready"
)

func (k Kind) level() slog.Level {
	switch k {
	case Refusal:
		return slog.LevelInfo
	case NotReady:
		return slog.LevelWarn
	default:
		return slog.LevelError
	}
}

type recordingKey struct{}

// Recording reports whether Record is delivering a private incident line. A
// handler with independent output filters uses it to retain the diagnostic.
func Recording(ctx context.Context) bool {
	return ctx != nil && ctx.Value(recordingKey{}) != nil
}

// Record writes the one line a public error leaves in the node's log: the
// message "public error", error_id, failure_kind and the attributes the caller
// approved (key and value pairs or slog.Attr values). Upstream ids, such as an
// audit event's, are linked here.
//
// A nil logger writes to slog.Default(): a line is never dropped.
func Record(ctx context.Context, logger *slog.Logger, ref string, kind Kind, attrs ...any) {
	if logger == nil {
		logger = slog.Default()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// An operator must be able to look up a reference even when ordinary
	// messages at this level are filtered. Handle through the same logger so
	// its bound attributes and redaction still apply at the original severity.
	var pc [1]uintptr
	runtime.Callers(2, pc[:])
	rec := slog.NewRecord(time.Now(), kind.level(), "public error", pc[0])
	rec.AddAttrs(slog.String("error_id", ref), slog.String("failure_kind", string(kind)))
	rec.Add(attrs...)
	_ = logger.Handler().Handle(context.WithValue(ctx, recordingKey{}, true), rec)
}
