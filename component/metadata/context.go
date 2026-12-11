// Package metadata carries the request context a node stamps on the work it
// runs: the transport a request came in on and what triggered a mutation.
package metadata

import "context"

// --- Request metadata ---

type requestMetaKey struct{}

// RequestMeta carries transport-level request context.
type RequestMeta struct {
	RequestId     string // gRPC message ID or generated UUID
	CorrelationId string // Distributed trace ID
	Protocol      string // "grpc", "ws", "http"
	Method        string // gRPC message type (e.g., "ExecuteQuery")
	UserAgent     string // Client user-agent string
	ClientIP      string // Client IP address (from peer or X-Forwarded-For)
	Platform      string // Client-reported platform type (e.g., "web", "mobile")
	AppVersion    string // Client application version
}

// ContextWithRequestMeta injects RequestMeta into the context.
func ContextWithRequestMeta(ctx context.Context, rm *RequestMeta) context.Context {
	if rm == nil {
		return ctx
	}
	return context.WithValue(ctx, requestMetaKey{}, rm)
}

// RequestMetaFromContext extracts RequestMeta from the context.
func RequestMetaFromContext(ctx context.Context) *RequestMeta {
	rm, _ := ctx.Value(requestMetaKey{}).(*RequestMeta)
	return rm
}

// --- Source metadata ---

type sourceMetaKey struct{}

// SourceMeta describes what triggered a mutation (automation, API call, etc.).
type SourceMeta struct {
	System         string // "api", "automation", "system"
	Component      string // "engine", "integration"
	AutomationName string // Name of the automation (if triggered by one)
	FunctionName   string // Name of the function (if triggered by one)
	Trigger        string // Event topic that triggered the automation
}

// ContextWithSourceMeta injects SourceMeta into the context.
func ContextWithSourceMeta(ctx context.Context, sm *SourceMeta) context.Context {
	if sm == nil {
		return ctx
	}
	return context.WithValue(ctx, sourceMetaKey{}, sm)
}

// SourceMetaFromContext extracts SourceMeta from the context.
func SourceMetaFromContext(ctx context.Context) *SourceMeta {
	sm, _ := ctx.Value(sourceMetaKey{}).(*SourceMeta)
	return sm
}
