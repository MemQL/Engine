package memql

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

// captureHandler is a minimal slog.Handler that records every WARN+
// log record in memory. Records below WARN are dropped -- the
// "skipping" / "failed" surfaces every loader uses are all at WARN
// or ERROR.
type captureHandler struct {
	mu      sync.Mutex
	records []capturedRecord
	attrs   []slog.Attr
}

type capturedRecord struct {
	Level   slog.Level
	Message string
	Attrs   map[string]any
}

func newCaptureHandler() *captureHandler {
	return &captureHandler{}
}

func (h *captureHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]any{}
	for _, a := range h.attrs {
		attrs[a.Key] = a.Value.Any()
	}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedRecord{
		Level:   r.Level,
		Message: r.Message,
		Attrs:   attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &captureHandler{records: h.records, attrs: merged}
}

func (h *captureHandler) WithGroup(_ string) slog.Handler { return h }

// skipLike returns the subset of captured records whose message
// names a loader-side skip / parse fail / compile fail / upsert
// fail. The match is intentionally broad: any new loader that
// invents a "couldn't register" phrase is caught next time it
// fires.
func (h *captureHandler) skipLike() []capturedRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []capturedRecord
	for _, rec := range h.records {
		msg := strings.ToLower(rec.Message)
		// "expression-only" / "single-statement form" / similar
		// don't indicate a skipped slice, only a fallback path -- so
		// the matcher requires one of these load-skipping verbs.
		//
		// The per-construct parse/convert/register failures in
		// baseloader + the unified spec/kinds/policy loaders log at Warn
		// with the trailing-verb shapes "<loader>: parse failed" /
		// "convert failed" / "register failed" / "compile failed", so the
		// matcher recognises them explicitly -- a malformed
		// spec/trait/shape/builtin/policy trips this gate instead of
		// hiding.
		if strings.Contains(msg, "skip") ||
			strings.Contains(msg, "failed to parse") ||
			strings.Contains(msg, "failed to compile") ||
			strings.Contains(msg, "failed to build") ||
			strings.Contains(msg, "function skipped") ||
			strings.Contains(msg, "parse failed") ||
			strings.Contains(msg, "convert failed") ||
			strings.Contains(msg, "register failed") ||
			strings.Contains(msg, "compile failed") ||
			strings.Contains(msg, "upsert failed") ||
			strings.Contains(msg, "rejected") {
			out = append(out, rec)
		}
	}
	return out
}

func (r capturedRecord) format() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s] %s", r.Level, r.Message))
	if file, ok := r.Attrs["file"].(string); ok && file != "" {
		sb.WriteString(" file=" + file)
	}
	for _, key := range []string{"function", "concept", "shape", "spec", "seed", "kind", "name", "error"} {
		if v, ok := r.Attrs[key]; ok {
			sb.WriteString(fmt.Sprintf(" %s=%v", key, v))
		}
	}
	return sb.String()
}
