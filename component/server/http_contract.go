package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
)

type (
	StrictServerInterface interface {
		GetHealthz(ctx context.Context, request GetHealthzRequestObject) (GetHealthzResponseObject, error)
	}

	StrictHandlerFunc    func(ctx context.Context, w http.ResponseWriter, r *http.Request, request interface{}) (interface{}, error)
	StrictMiddlewareFunc func(StrictHandlerFunc, string) StrictHandlerFunc
	MiddlewareFunc       func(http.Handler) http.Handler

	ServeMux interface {
		http.Handler
		HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
	}

	ServerInterface = *strictHandler
)

type strictHandler struct {
	server               StrictServerInterface
	middlewares          []StrictMiddlewareFunc
	requestErrorHandler  func(http.ResponseWriter, *http.Request, error)
	responseErrorHandler func(http.ResponseWriter, *http.Request, error)
}

type StrictHTTPServerOptions struct {
	RequestErrorHandlerFunc  func(http.ResponseWriter, *http.Request, error)
	ResponseErrorHandlerFunc func(http.ResponseWriter, *http.Request, error)
}

type StdHTTPServerOptions struct {
	BaseURL          string
	BaseRouter       ServeMux
	Middlewares      []MiddlewareFunc
	ErrorHandlerFunc func(http.ResponseWriter, *http.Request, error)
	// Logger is where /readyz logs a check that failed. Nil logs to
	// slog.Default().
	Logger *slog.Logger
}

type (
	GetHealthzRequestObject  struct{}
	GetHealthzResponseObject interface {
		VisitGetHealthzResponse(http.ResponseWriter) error
	}
	GetHealthz200JSONResponse struct {
		Status string `json:"status"`
		NodeId string `json:"nodeId,omitempty"`
		// Version is the release this binary was cut from (buildinfo.Version):
		// what verify-rollout compares from outside, through the front door, to
		// say a deployment is the release it claims (epic memql#5480). Public
		// like the rest of this body; the repository and its tags are public.
		Version string `json:"version,omitempty"`
		// Commit is the short revision it was built from, "" when unknown.
		Commit string `json:"commit,omitempty"`
		// ActiveStreams: open MemqlService.Stream sessions on this pod.
		// Always serialized (including 0) so the blue/green cutover (#616)
		// can poll it to know when an OLD-color pod has drained.
		ActiveStreams int64                    `json:"activeStreams"`
		NodeType      string                   `json:"nodeType,omitempty"`
		Flavor        string                   `json:"flavor,omitempty"`
		GRPCAddress   string                   `json:"grpcAddress,omitempty"`
		Dependencies  []dependencyHealthStatus `json:"dependencies"`
	}
	GetHealthz503JSONResponse struct {
		Status string `json:"status"`
		NodeId string `json:"nodeId,omitempty"`
		// Version and Commit: see GetHealthz200JSONResponse. A draining or
		// degraded node still says which release it runs; a rollout is judged
		// while nodes come and go.
		Version string `json:"version,omitempty"`
		Commit  string `json:"commit,omitempty"`
		// ActiveStreams: see GetHealthz200JSONResponse. A draining OLD-color
		// pod reports 503 here while activeStreams winds down toward 0 (#616).
		ActiveStreams int64                    `json:"activeStreams"`
		NodeType      string                   `json:"nodeType,omitempty"`
		Flavor        string                   `json:"flavor,omitempty"`
		GRPCAddress   string                   `json:"grpcAddress,omitempty"`
		Dependencies  []dependencyHealthStatus `json:"dependencies"`
	}
)

func (resp GetHealthz200JSONResponse) VisitGetHealthzResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(resp)
}

func (resp GetHealthz503JSONResponse) VisitGetHealthzResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	return json.NewEncoder(w).Encode(resp)
}

func NewStrictHandler(si StrictServerInterface, middlewares []StrictMiddlewareFunc) ServerInterface {
	return NewStrictHandlerWithOptions(si, middlewares, StrictHTTPServerOptions{})
}

func NewStrictHandlerWithOptions(si StrictServerInterface, middlewares []StrictMiddlewareFunc, opts StrictHTTPServerOptions) ServerInterface {
	handler := &strictHandler{
		server:               si,
		middlewares:          append([]StrictMiddlewareFunc(nil), middlewares...),
		requestErrorHandler:  strictRequestErrorHandler(nil),
		responseErrorHandler: strictResponseErrorHandler(nil),
	}
	if opts.RequestErrorHandlerFunc != nil {
		handler.requestErrorHandler = opts.RequestErrorHandlerFunc
	}
	if opts.ResponseErrorHandlerFunc != nil {
		handler.responseErrorHandler = opts.ResponseErrorHandlerFunc
	}
	return handler
}

func HandlerWithOptions(handler ServerInterface, options StdHTTPServerOptions) http.Handler {
	if handler == nil || handler.server == nil {
		return http.NewServeMux()
	}

	baseRouter := options.BaseRouter
	if baseRouter == nil {
		baseRouter = http.NewServeMux()
	}

	basePath := strings.TrimSuffix(strings.TrimSpace(options.BaseURL), "/")

	registerRoute(baseRouter, http.MethodGet, joinPath(basePath, "/healthz"), handler.getHealthz(), options.Logger)
	// /readyz asserts critical schema presence (#657); plain handler, outside
	// the OpenAPI strict surface, public + unauthenticated (see PublicPaths).
	registerRoute(baseRouter, http.MethodGet, joinPath(basePath, "/readyz"), readyzHandler(options.Logger), options.Logger)
	// /livez is a pure process-liveness probe (#1117): 200 while the process
	// can serve HTTP, independent of dependency health AND draining, so a
	// transient mesh/dep blip never liveness-kills an otherwise-alive pod.
	registerRoute(baseRouter, http.MethodGet, joinPath(basePath, "/livez"), LivezHandler(), options.Logger)

	var final http.Handler = baseRouter
	if mux, ok := baseRouter.(*http.ServeMux); ok {
		final = &publicErrorMux{ServeMux: mux, logger: options.Logger}
	}
	for i := len(options.Middlewares) - 1; i >= 0; i-- {
		if mw := options.Middlewares[i]; mw != nil {
			final = mw(final)
		}
	}
	return final
}

func (h *strictHandler) applyMiddlewares(final StrictHandlerFunc, operationId string) StrictHandlerFunc {
	wrapped := final
	for i := len(h.middlewares) - 1; i >= 0; i-- {
		wrapped = h.middlewares[i](wrapped, operationId)
	}
	return wrapped
}

func (h *strictHandler) getHealthz() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, r, http.MethodGet, nil)
			return
		}
		handler := h.applyMiddlewares(func(ctx context.Context, _ http.ResponseWriter, _ *http.Request, _ interface{}) (interface{}, error) {
			return h.server.GetHealthz(ctx, GetHealthzRequestObject{})
		}, "GetHealthz")
		resp, err := handler(r.Context(), w, r, GetHealthzRequestObject{})
		h.writeResponse(w, r, resp, err, func(w http.ResponseWriter, resp interface{}) error {
			return resp.(GetHealthzResponseObject).VisitGetHealthzResponse(w)
		})
	}
}

func (h *strictHandler) writeResponse(w http.ResponseWriter, r *http.Request, resp interface{}, err error, visit func(http.ResponseWriter, interface{}) error) {
	if err != nil {
		h.responseErrorHandler(w, r, err)
		return
	}
	if resp == nil {
		return
	}
	if err := visit(w, resp); err != nil {
		h.responseErrorHandler(w, r, err)
	}
}

func registerRoute(m ServeMux, method, path string, handler http.HandlerFunc, logger *slog.Logger) {
	if path == "" {
		path = "/"
	}
	m.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			methodNotAllowed(w, r, method, logger)
			return
		}
		handler(w, r)
	})
}

func joinPath(base, suffix string) string {
	if base == "" || base == "/" {
		return suffix
	}
	return strings.TrimRight(base, "/") + suffix
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request, allowed string, logger *slog.Logger) {
	w.Header().Set("Allow", allowed)
	WriteSafeError(w, r, logger, http.StatusMethodNotAllowed, "method_not_allowed", "request method is not allowed", nil)
}

// Embed the mux so consumers such as route-specific CORS can inspect its
// registered method and path patterns.
type publicErrorMux struct {
	*http.ServeMux
	logger *slog.Logger
}

func (m *publicErrorMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A ServeMux generates its own 405 when a route matches only another
	// method. Registered handlers, including streaming ones, receive the
	// original writer. Only the built-in route fallback needs adapting.
	if _, pattern := m.Handler(r); pattern == "" {
		w = &routeFallbackWriter{ResponseWriter: w, request: r, logger: m.logger}
	}
	m.ServeMux.ServeHTTP(w, r)
}

// routeFallbackWriter preserves the mux's status and Allow header and replaces
// the built-in plain-text 405 with the standard public failure. Its other
// fallback responses pass through unchanged.
type routeFallbackWriter struct {
	http.ResponseWriter
	request *http.Request
	logger  *slog.Logger
	refused bool
}

func (w *routeFallbackWriter) WriteHeader(status int) {
	if status != http.StatusMethodNotAllowed {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.refused = true
	methodNotAllowed(w.ResponseWriter, w.request, w.Header().Get("Allow"), w.logger)
}

func (w *routeFallbackWriter) Write(body []byte) (int, error) {
	if w.refused {
		return len(body), nil
	}
	return w.ResponseWriter.Write(body)
}
