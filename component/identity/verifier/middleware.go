package verifier

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/publicerror"
)

// MiddlewareOptions configures HTTPMiddleware.
type MiddlewareOptions struct {
	Logger      *slog.Logger
	PublicPaths []string
	// SelfAuthenticatedPaths are routes this middleware must SKIP even on a
	// verifier-consuming node, because they authenticate themselves with a
	// credential that is not a MemQL identity -- today a per-source vendor
	// HMAC over the request body (memql#2957, memql#3062).
	//
	// Deliberately NOT PublicPaths, and the difference is a security boundary
	// rather than bookkeeping. That set is matched with an OPEN PREFIX WALK
	// (shouldBypassAuth below), so putting "/inbound/" there would exempt
	// everything mounted under it later, including routes nobody has written
	// yet. This set is matched exactly, or at most ONE further path segment
	// under a trailing-slash entry -- never deeper -- and only on a path that
	// arrives already normalized. The bound is the point: "/inbound/store"
	// is exempt; "/inbound/store/anything", "/inbound/store/" and
	// "/inbound/store%20" are not.
	//
	// Skipping the middleware is not the same as being unauthenticated. The
	// handler still has to fail closed with no credentials, which is the bar
	// server.HandlerAuthorizedPaths() states and which the inbound receiver
	// meets twice over: an unlisted source is 404, and a listed one without a
	// matching signature is 401. That holds for every source configured with a
	// signature scheme; a source configured SIGNATURE_SCHEME=none accepts an
	// unsigned request by design, which is an operator decision this middleware
	// cannot see and does not certify.
	SelfAuthenticatedPaths []string
	// NoOpenPaths has the middleware let nothing past without a session: not
	// the paths above, and not the probes', which are open otherwise. It is for
	// routes that were told apart before they come here, by the route and not
	// by the path.
	NoOpenPaths         bool
	UnauthorizedHandler func(http.ResponseWriter, *http.Request)
	// AssistantDoor is set only for the door, the address outside assistants
	// call. It returns the address the request arrived at, as a token issued
	// for it names it, or false where there is no door, which is answered 404.
	//
	// It turns the middleware round: an assistant whose token was issued for
	// that address is let in, and nobody else is. PublicPaths and
	// SelfAuthenticatedPaths let nothing past it (assistantDoor).
	AssistantDoor func(r *http.Request) (resource string, ok bool)
}

// OpenPaths are the paths HTTPMiddleware lets past with no credential under
// these options, each with what lies under it: the public ones, the
// self-authenticated ones, and the probes', which it adds itself. There are
// none under NoOpenPaths.
func (o MiddlewareOptions) OpenPaths() []string {
	public, selfAuthenticated := o.openPathSets()
	return slices.Concat(slices.Sorted(maps.Keys(public)), slices.Sorted(maps.Keys(selfAuthenticated)))
}

func (o MiddlewareOptions) openPathSets() (public map[string]struct{}, selfAuthenticated map[string]bool) {
	if o.NoOpenPaths {
		return nil, nil
	}
	return normalizePublicPathSet(o.PublicPaths), normalizeSelfAuthSet(o.SelfAuthenticatedPaths)
}

// HTTPMiddleware wraps an HTTP handler with bearer-token verification.
// Public paths bypass; everything else requires a valid bearer token
// (Authorization header; the bearer Sec-WebSocket-Protocol entry for
// browser WebSocket upgrades, #2511; the memql_auth cookie; or the
// deprecated `?bearer_token=` / `?token=` query params). An assistant's
// token is not one, nor is a token of a class this node does not know: either
// is refused with a 401 caller_class_rejected. The door
// (MiddlewareOptions.AssistantDoor) is the one place that differs, in all of
// this.
//
// A refused request is answered with the server's envelope, {code, message,
// error_id}: the protocol code (unauthenticated, a standing code, or
// verifier_unconfigured), the fixed message and a reference. Why it was
// refused is on one line of the log under that reference (refuse).
func HTTPMiddleware(v *Verifier, opts MiddlewareOptions) func(http.Handler) http.Handler {
	logger := opts.Logger
	if v == nil {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				identity.WriteHTTPError(w, r, logger, http.StatusInternalServerError, "verifier_unconfigured", "verifier not configured")
			})
		}
	}
	if opts.AssistantDoor != nil {
		return func(next http.Handler) http.Handler { return assistantDoor(v, opts, next) }
	}
	publicPaths, selfAuthPaths := opts.openPathSets()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if shouldBypassAuth(r, publicPaths) || isSelfAuthenticated(r, selfAuthPaths) {
				next.ServeHTTP(w, r)
				return
			}
			token, source, err := extractTokenHTTP(r)
			if err != nil {
				metrics.AuthReject(metrics.SurfaceHTTP, metrics.ReasonMissingToken, metrics.CodeUnauthenticated)
				refuse(w, r, logger, http.StatusUnauthorized, "unauthenticated", "http auth failed", opts.UnauthorizedHandler,
					"error", err.Error(), "source", source)
				return
			}
			vc, err := v.VerifyBearer(r.Context(), token)
			if errors.Is(err, identity.ErrNotAPersonsSession) {
				RecordStandingReject(metrics.SurfaceHTTP, err)
				respondStanding(w, r, logger, err, opts.UnauthorizedHandler, "error", err.Error(), "source", source)
				return
			}
			if err != nil {
				metrics.AuthReject(metrics.SurfaceHTTP, RejectReason(err), metrics.CodeUnauthenticated)
				refuse(w, r, logger, http.StatusUnauthorized, "unauthenticated", "http auth failed", opts.UnauthorizedHandler,
					"error", err.Error(), "source", source)
				return
			}
			// After the signature, before the claims are attached: a
			// credential that no longer stands must not reach a handler as an
			// identity. Every HTTP route built from this function gets this,
			// because each asks the verifier it was given.
			//
			// It runs on every request the verifier accepts, and only on
			// those: a public or self-authenticated path returned above
			// before any token was read, so a bearer nobody verified still
			// costs no database read.
			if serr := v.CheckStanding(r.Context(), vc); serr != nil {
				RecordStandingReject(metrics.SurfaceHTTP, serr)
				respondStanding(w, r, logger, serr, opts.UnauthorizedHandler,
					"subject", vc.UserId,
					"session_id", vc.SessionId,
					"reason", describeStanding(serr),
					"source", source)
				return
			}
			if logger != nil {
				logger.Debug("http auth: success",
					"subject", vc.UserId,
					"role", vc.Role,
					"source", string(vc.Source),
					"path", r.URL.Path)
			}
			ctx := AttachToContext(r.Context(), vc)
			if vc.Source == SourceRoleTest {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, vc.ExpiresAt)
				defer cancel()
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// assistantDoor is HTTPMiddleware for the door (MiddlewareOptions.AssistantDoor).
//
// It has no bypass, and it reads the token from the Authorization header alone:
// an assistant sends it there, and what a browser adds by itself or a link
// carries (a cookie, a URL parameter, a WebSocket offer) is not looked at.
//
// Whatever is wrong with the token or its session, the answer is a 401 through
// the UnauthorizedHandler, and the reason is on the log line. Rows that cannot
// be read are answered as everywhere else (respondStanding).
func assistantDoor(v *Verifier, opts MiddlewareOptions, next http.Handler) http.Handler {
	logger := opts.Logger
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resource, ok := opts.AssistantDoor(r)
		if !ok {
			refuse(w, r, logger, http.StatusNotFound, "not_found", "no door for assistants at this host", nil, "host", r.Host)
			return
		}
		unauthenticated := func(reason string, attrs ...any) {
			metrics.AuthReject(metrics.SurfaceHTTP, reason, metrics.CodeUnauthenticated)
			refuse(w, r, logger, http.StatusUnauthorized, "unauthenticated", "refused at the door for assistants", opts.UnauthorizedHandler, attrs...)
		}
		token, err := extractBearer(r.Header.Get("Authorization"))
		if err != nil {
			unauthenticated(metrics.ReasonMissingToken, "error", err.Error())
			return
		}
		vc, err := v.VerifyAssistant(r.Context(), token)
		if err != nil {
			unauthenticated(RejectReason(err), "error", err.Error())
			return
		}
		if vc.Door != resource {
			unauthenticated(metrics.ReasonInvalidToken, "error", "the token was issued for another door",
				"subject", vc.UserId, "session_id", vc.SessionId, "door", vc.Door, "resource", resource)
			return
		}
		if serr := v.CheckStanding(r.Context(), vc); serr != nil {
			RecordStandingReject(metrics.SurfaceHTTP, serr)
			respondStanding(w, r, logger, serr, opts.UnauthorizedHandler,
				"subject", vc.UserId, "session_id", vc.SessionId, "reason", describeStanding(serr))
			return
		}
		if logger != nil {
			logger.Debug("http auth: assistant admitted",
				"subject", vc.UserId, "session_id", vc.SessionId, "assistant", vc.Assistant, "path", r.URL.Path)
		}
		next.ServeHTTP(w, r.WithContext(AttachToContext(r.Context(), vc)))
	})
}

// authCookieName matches the cookie set by the legacy auth path. The
// identity-issued JWTs ride the same cookie name so existing browser
// sessions continue to work after the cutover.
const authCookieName = "memql_auth"

func extractTokenHTTP(r *http.Request) (string, string, error) {
	if header := r.Header.Get("Authorization"); header != "" {
		tok, err := extractBearer(header)
		if err == nil {
			return tok, "header", nil
		}
	}
	// Browsers can't set headers on the WebSocket upgrade; the SDK carries
	// the bearer JWT as the second Sec-WebSocket-Protocol entry
	// (`new WebSocket(url, ["bearer", token])`, #2511). Beats the cookie:
	// an explicit dial credential wins over an ambient (possibly stale)
	// browser session cookie.
	if scheme, cred := auth.WebSocketSubprotocolCredential(r); scheme == auth.WSCredentialSchemeBearer && cred != "" {
		return cred, "ws-subprotocol", nil
	}
	if c, err := r.Cookie(authCookieName); err == nil && c != nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value), "cookie", nil
	}
	if r.URL != nil {
		// DEPRECATED (#2511): query-param token carry predates the
		// subprotocol channel and leaks the credential into request-line
		// access logs. Kept working until downstream clients migrate
		// (memql-project#16); ?token= is the older legacy alias.
		if v := strings.TrimSpace(r.URL.Query().Get("bearer_token")); v != "" {
			return v, "query", nil
		}
		if v := strings.TrimSpace(r.URL.Query().Get("token")); v != "" {
			return v, "query", nil
		}
	}
	return "", "", errors.New("no authentication token found")
}

func extractBearer(header string) (string, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", errors.New("authorization header empty")
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid authorization header format")
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", errors.New("bearer token empty")
	}
	return tok, nil
}

func shouldBypassAuth(r *http.Request, publicPaths map[string]struct{}) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := normalizePath(r.URL.Path)
	if _, ok := publicPaths[path]; ok {
		return true
	}
	for allowed := range publicPaths {
		if allowed == "" || allowed == "/" || allowed == path {
			continue
		}
		if strings.HasPrefix(path, allowed+"/") {
			return true
		}
	}
	return false
}

// isSelfAuthenticated reports whether the request is one of the routes that
// carries its own non-MemQL credential, and is therefore exempt from bearer
// verification on a verifier-consuming node.
//
// The matching rule is the entire security argument, so it is written out
// rather than shared with shouldBypassAuth:
//
//   - an exact match, or
//   - EXACTLY ONE further path segment under a trailing-slash entry,
//   - and the request's path must arrive in its already-normalized form.
//
// "/inbound/store" matches "/inbound/". "/inbound/store/anything" does
// NOT, and neither does "/inbound/" itself -- an empty source is not a route.
// That is what makes this safe where an open prefix walk is not: a route
// mounted deeper later cannot inherit the exemption, so adding one stays an
// explicit act rather than a silent consequence.
//
// The third clause is the second half of the argument: an exemption is only
// sound on a path the mux will actually route to the exempting handler, so
// wherever this function's view of the request and the mux's can diverge --
// an encoded separator, or any spelling normalizePath would rewrite -- the
// request is not exempted (memql#3128).
func isSelfAuthenticated(r *http.Request, selfAuthPaths map[string]bool) bool {
	if r == nil || r.URL == nil || len(selfAuthPaths) == 0 {
		return false
	}
	// This decision is made on the DECODED path (r.URL.Path); the mux routes on
	// the ESCAPED one. Where the two differ, refuse to exempt rather than reason
	// about which way the difference cuts.
	//
	// Decoding only ever ADDS separators, so for a segment-counting rule the
	// decoded view is the stricter one and every %2F-inside-a-segment case
	// already fails closed. The inverted case is an encoded separator in the
	// MOUNT segment: "/inbound%2Fx" decodes to the one-segment "/inbound/x" and
	// would be exempted, while the mux sees the single literal segment
	// "inbound%2Fx" and dispatches elsewhere. Today that 404s because no binary
	// registers a "/" catch-all -- but that is a property of the current route
	// table, not of this function, and nobody re-checks it when the next route
	// lands. Closing it here makes the exemption depend on nothing external.
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		return false
	}
	// Same argument, generalised: NORMALIZATION is the other way the two views
	// diverge. The entries below are normalized, so matching a request means
	// normalizing it too -- and every rewrite normalizePath performs is a
	// difference between the path this function judged and the path the mux will
	// route. "/inbound/store/" reduces to the one-segment "/inbound/store"
	// and satisfies the rule below, while `POST /inbound/{source}` does not match
	// a path ending in "/" and the mux dispatches elsewhere.
	//
	// The refusal is on the general property rather than on the trailing slash,
	// because the slash is only the first spelling. normalizePath TrimSpace's
	// BEFORE it TrimSuffix's the slash, so "/inbound/store/%20" reduces the
	// same way while its path does NOT end in "/" -- a HasSuffix guard closes
	// the repro and leaves the class open. Requiring the path to arrive already
	// normalized closes every rewrite at once, including ones nobody has thought
	// of, and costs nothing: a real request to an exempt route is already in that
	// form.
	//
	// Refused here rather than left to the handler's own parsing, for the reason
	// the paragraph above gives: what the route table and splitSource happen to
	// reject today is not this function's invariant to lean on. memql#3128.
	path := normalizePath(r.URL.Path)
	if path != r.URL.Path {
		return false
	}
	for allowed, isMount := range selfAuthPaths {
		if allowed == "" || allowed == "/" {
			continue
		}
		if !isMount {
			// Declared without a trailing slash: an exact route, matched exactly.
			if allowed == path {
				return true
			}
			continue
		}
		// Declared WITH a trailing slash: a mount taking exactly one segment.
		//
		// The bare form is deliberately not a match. normalizePath strips the
		// trailing slash, so "/inbound/" and the entry "/inbound/" both reduce
		// to "/inbound" and an exact-match arm would admit a request naming no
		// source at all. The handler 404s that, but the middleware should not
		// be the layer that waves it through -- and a test asserting the bound
		// would pass for the wrong reason.
		if allowed == path {
			continue
		}
		prefix := allowed + "/"
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		// Exactly one further segment, and it must be non-empty.
		if rest := path[len(prefix):]; rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

// normalizeSelfAuthSet keeps what normalizePath throws away: whether an entry
// was declared as a MOUNT (trailing slash, takes one segment) or as an exact
// route. The distinction decides the matching rule, so it cannot be recovered
// after normalization.
func normalizeSelfAuthSet(paths []string) map[string]bool {
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		isMount := strings.HasSuffix(strings.TrimSpace(p), "/")
		if n := normalizePath(p); n != "" {
			// A path declared both ways stays a mount: the wider of the two
			// readings is still bounded to one segment, and silently dropping
			// the mount form would gate a live route.
			set[n] = set[n] || isMount
		}
	}
	return set
}

func normalizePublicPathSet(paths []string) map[string]struct{} {
	set := make(map[string]struct{}, len(paths)+2)
	for _, p := range paths {
		if n := normalizePath(p); n != "" {
			set[n] = struct{}{}
		}
	}
	set["/health"] = struct{}{}
	set["/healthz"] = struct{}{}
	set["/readyz"] = struct{}{} // schema-assertion readiness probe (#657), unauthenticated
	return set
}

func normalizePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// refuse answers a request this middleware turns down. It writes the log line
// first -- diagnosis and attrs under a reference -- then the server's envelope
// with the code, the fixed message and that reference. A 401 goes through
// MiddlewareOptions.UnauthorizedHandler when one is set, which finds the
// reference on the request (publicerror.RefFrom) to answer with.
func refuse(w http.ResponseWriter, r *http.Request, logger *slog.Logger, status int, code, diagnosis string,
	unauthorized func(http.ResponseWriter, *http.Request), attrs ...any) {
	ref := identity.RecordHTTPError(r, logger, status, code, diagnosis, attrs...)
	if status == http.StatusUnauthorized && unauthorized != nil {
		unauthorized(w, r.WithContext(publicerror.WithRef(r.Context(), ref)))
		return
	}
	identity.WriteErrorEnvelope(w, status, code, ref)
}

// respondStanding answers a request whose credential verified and then
// failed the standing check.
//
// A REFUSAL is a 401, through the installer's own unauthorized handler when
// it has one: an OAuth-protected endpoint's adds the WWW-Authenticate hint
// its clients re-authorize from, and a revoked session is exactly when they
// should.
// Otherwise the body is the envelope with the refusal's code
// (StandingCode: "session_revoked" and so on); the refusal's sentence is on
// the log line.
//
// A check that could not be MADE is a 503 with Retry-After, never a 401. A
// 401 tells a client its session is gone, and it would discard a session
// nothing is wrong with because the database was slow for a moment.
func respondStanding(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error,
	unauthorized func(http.ResponseWriter, *http.Request), attrs ...any) {
	status, sentence := StandingHTTPStatus(err)
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	refuse(w, r, logger, status, StandingCode(err), sentence, unauthorized, attrs...)
}
