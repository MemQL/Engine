// Package http hosts the HTTP handlers identity binaries serve. The
// package is named generically so callers import it as
// httpidentity "github.com/MemQL/Engine/component/identity/http".
//
// Routes mounted by Server.Mount:
//
//	POST /auth/magic-link  -- issue a magic link (or access request); application/json bodies only
//	POST /auth/email/*     -- ask for a sign-in letter in the browser and complete it there (browser_email.go)
//	POST /oauth/token      -- redeem auth code for tokens
//	POST /register         -- RFC 7591 dynamic client registration (public clients)
//	POST /auth/refresh     -- rotate refresh token
//	POST /auth/logout      -- revoke current session
//	POST /auth/badge/grant -- exchange a registered badge id for a short-lived operator grant (Bearer auth; memql#2513)
//	POST /auth/webauthn/register/begin  -- issue a passkey registration challenge (Bearer auth; memql#3406)
//	POST /auth/webauthn/register/finish -- verify the attestation and persist the credential (Bearer auth; memql#3406)
//	POST /auth/webauthn/login/begin     -- issue a usernameless passkey assertion challenge (unauthenticated; memql#3407)
//	POST /auth/webauthn/login/finish    -- verify the assertion and mint an OAuth auth code (unauthenticated; memql#3407)
//	POST /authorize/approve             -- finish an assistant's approval in the account the person picked (by its ticket)
//	POST /connections/end               -- end one of a person's assistant connections (by the ticket of the page that lists them)
//	POST /passkeys/find                 -- show the owner of the instance somebody's passkeys (by the ticket of the page that lists them)
//	POST /passkeys/remove               -- remove a passkey (by the same ticket)
//	POST /approve/decline               -- decline what an app asks a person to approve (by the id in its page's address)
//	POST /invitation/accept             -- let the person in whom an invitation is for (by the code in its link)
//	POST /device/code      -- RFC 8628 device authorization request (memql#3410)
//
// /.well-known/jwks.json is mounted by component/identity.Service
// directly; Server only owns the auth flow.
package http

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/refresh"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// Server bundles the dependencies the handlers need. Constructed once
// in app/integrations_identity.go and shared across requests; safe for
// concurrent use because every dependency is concurrency-safe.
type Server struct {
	FirstOwner    *FirstOwner
	HandOver      *Ownership // hands the instance on where places decide and FirstOwner is nil
	BrowserOrigin string
	BrowserIssuer *magiclink.Issuer
	Cfg           identity.Config
	Store         *identity.Store
	Issuer        *identity.JWTIssuer
	MLIssuer      *magiclink.Issuer
	MLVerifier    *magiclink.Verifier
	HostedOwner   *magiclink.OwnerClaim
	Rotator       *refresh.Rotator
	Audit         identity.AuditLogger
	Logger        *slog.Logger

	// ChallengeBackend overrides shared Postgres persistence for an isolated
	// embedding or test harness. Nil uses Store.DirectDB, never local memory.
	ChallengeBackend webauthn.ChallengeBackend

	// OnUserProvisioned fires once, immediately after a user row is created
	// on FIRST sign-in through an upstream provider (epic memql#5165,
	// section G) -- what places an arriving person into the group of the
	// account whose verified domain matches their address.
	//
	// OIDC and hosted bootstrap pass true only after email verification.
	// Local passkey bootstrap passes false: its contact email is unverified. Nil on a node with no groups plug-in wired, and it
	// returns nothing: it must never fail a sign-in that has succeeded.
	OnUserProvisioned func(ctx context.Context, userId, email string, emailVerified bool)

	// ArrivalPlaced answers, BEFORE a user row exists, whether a person the
	// registration mode admits with no invitation is placed in an account by
	// arriving (client approval design, step 4). provisionOidcUser asks it
	// after the mode's verdict and before CreateUserOnFirstLogin: false files
	// an access request through MLIssuer and answers ErrAwaitingPlacement, and
	// an error refuses with nothing written. The identity node installs the
	// check it installs on the magic-link issuer (app/groups_placement.go,
	// pinned by TestTheArrivalCheckIsInstalled). Nil admits as before, which
	// is what a test's server is.
	ArrivalPlaced func(ctx context.Context, email, role string) (bool, error)

	// OnOwnerClaimed fires after an ownership claim completes -- the first owner
	// passkey is registered and the cluster is stamped claimed. The app wires
	// the recovery-key invariant here (memql#3965): it otherwise ran only when
	// the identity node STARTED, so a cluster claimed by passkey had no
	// break-glass key, and `memql recovery-key claim` answered "restart the
	// identity node", until the next restart. Idempotent, called on every
	// completed finish; nil on a harness with nothing to mint, and it must
	// never fail a claim that has succeeded. A handover of an owner role that was
	// accepted calls it too, on the same terms: it ends the key that the program
	// had made for whoever took the role over.
	OnOwnerClaimed func(ctx context.Context)

	// RecoveryLetters sends a letter that somebody came with a recovery key which waits
	// (SendLetters). Nil where this instance has nothing to send letters with.
	RecoveryLetters func(context.Context, magiclink.RecoveryLetter) error

	// Access resolves the revision of a person's access that the standing
	// read answers for a sign-in that stands (standing_read.go). The node
	// wires its engine. Nil answers every such read as one that could not be
	// made: never as a sign-out, never with a revision.
	Access AccessResolver

	// Accounts lists the accounts a person is in. An assistant is approved for
	// one of them (assistant_connect.go), so a server without it connects none.
	// The node wires its engine's.
	Accounts identity.AccountsFunc

	// Invitations accepts an invitation on the page of its link (invitation.go).
	// Nil accepts none, and there is no route for it.
	Invitations Invitations

	// Now is the clock the codes of an assistant's approval, and the tickets of
	// this node's own pages, expire by, and by which a sign-in is fresh enough to
	// add another passkey. Nil is time.Now.
	Now func() time.Time

	// SignInNotifier delivers the new-sign-in email (memql#4305), fired
	// from createSessionRow -- the one place a v1:identity:authSession row
	// is created, so every factor is covered by one hook. Nil disables the
	// message; a delivery failure is logged and audited and NEVER blocks a
	// sign-in, because a mail outage must not lock people out.
	SignInNotifier identity.SignInNotifier

	// LegalDocuments answers, per sign-in, which legal-document versions are
	// in force, so createSessionRow can record the ones the account has not
	// yet accepted (component/identity/legal_acceptance.go). Asked at every
	// sign-in rather than copied at boot because the web server owns the
	// documents (override path included) and this package must not import
	// it; app/integrations_identity.go wires it to the web server's
	// LegalDocumentsInForce. Nil records nothing, which is what an
	// engine-less harness gets; a failed record is logged and audited and
	// NEVER blocks a sign-in -- the terms make signing in the acceptance, and
	// the record is evidence of it that the next sign-in writes if this one
	// could not.
	LegalDocuments func() []identity.LegalDocumentVersion

	// Abuse is the anti-abuse middleware stack. When
	// non-nil, it wraps POST /auth/magic-link and emits audit events
	// for blocked requests. Nil keeps the legacy "no abuse layer"
	// behavior — useful for tests and for code paths that already
	// have a higher-level limiter.
	Abuse *abuse.Middleware

	// LiveTokenSettings is the runtime-tunable knob hook. When
	// non-nil, the handlers consult it on every issuance to pick
	// up admin-edited TTLs and cookie SameSite policy without an
	// identity restart. Nil falls back to s.Cfg + env-derived
	// defaults — the legacy boot-time-only behaviour.
	//
	// Returns the currently effective values by reading the
	// singleton clusterSettings row, with field-level fallbacks
	// (a row with accessTokenTTLSeconds=0 uses the env / built-in
	// default; a row missing the field entirely behaves the same).
	// See identity.LiveTokenSettings for the contract.
	LiveTokenSettings func(ctx context.Context) identity.LiveTokenSettings

	// badgeGrantLimiter is the per-IP token bucket for the badge
	// operator-grant exchange (memql#2513), lazily built per-Server on
	// first use. Server-scoped rather than a package global so each
	// Server (and each test) gets its own bucket map + captures its own
	// logger, matching the anti-abuse pattern above.
	badgeGrantLimiter     *abuse.IPRateLimiter
	badgeGrantLimiterOnce sync.Once

	// passkeyLimiter is the per-IP token bucket for the WebAuthn
	// registration ceremony (memql#3406), lazily built per-Server on
	// first use for the same reason badgeGrantLimiter is.
	passkeyLimiter     *abuse.IPRateLimiter
	passkeyLimiterOnce sync.Once

	// passkeyLoginLimiter is the per-IP token bucket for the WebAuthn
	// LOGIN ceremony (memql#3407). Separate from the registration bucket
	// above because the two have different natural rates -- signing in is
	// routine, enrolling is rare -- and because the login pair is
	// UNAUTHENTICATED, so its bucket is the only thing standing between a
	// script and an unbounded stream of challenges.
	passkeyLoginLimiter     *abuse.IPRateLimiter
	passkeyLoginLimiterOnce sync.Once

	// approvalLinkLimiter is the per-IP token bucket for reading the link that an
	// approved change left (approvals.go). The page asks again and again while it waits,
	// which would use up the bucket above for whoever signs in from the same address.
	approvalLinkLimiter     *abuse.IPRateLimiter
	approvalLinkLimiterOnce sync.Once

	// registerLimiter is the per-IP token bucket for RFC 7591 dynamic
	// client registration (memql#3793), lazily built per-Server for the
	// same reason the three above are.
	//
	// POST /register is UNAUTHENTICATED by design -- the whole point is
	// completing the flow with no human present -- and each success writes
	// a v1:identity:oauthClient row. Nothing bounded how often. The cost is
	// not only storage: those rows are an input OTHER trust decisions read
	// (ClientAllowsRedirectURI consults them alongside the static list, and
	// memql#3716 had to be designed so a registered row could not grant
	// itself credentialed CORS), so unbounded growth makes the table harder
	// to audit at exactly the moment an operator needs to.
	registerLimiter     *abuse.IPRateLimiter
	registerLimiterOnce sync.Once

	// webauthnCeremonyValue is the relying party + challenge store the
	// passkey routes use, derived once from Cfg.BaseURL. Built lazily
	// rather than injected so the RP ID has exactly one source and cannot
	// drift from the Config the rest of the service reads. The derivation
	// error is cached alongside it: a base URL that yields no usable RP ID
	// is a boot-time misconfiguration, and the routes refuse rather than
	// falling back to the request Host.
	webauthnCeremonyValue *webauthn.Ceremony
	webauthnCeremonyErr   error
	webauthnCeremonyOnce  sync.Once

	// Doors resolves a request Host to an account's LIVE reserved front
	// door (epic memql#5168, design G). Nil on a node with no graph
	// handle, which resolves nothing and leaves every request on the
	// cluster's own relying party and redirect set -- the correct
	// degradation, since a door that cannot be verified must not be
	// honoured.
	Doors *identity.DoorResolver

	// doorCeremonies caches one Ceremony per reserved name. A ceremony is
	// immutable once built and a door's RP id never changes while it is
	// live, so this is a build-once-per-name cache rather than a mutable
	// registry; a torn-down door simply stops being asked for.
	doorCeremonies sync.Map

	// DeviceCodes backs the RFC 8628 device authorization grant
	// (memql#3410): POST /device/code here and the device_code grant on
	// /oauth/token. Between the two a person answers for the device, on
	// a page that nothing in this repository serves
	// (DeviceVerificationPath). Nil leaves /device/code returning
	// temporarily_unavailable and the grant refusing -- binaries
	// without an engine do not half-serve the flow.
	DeviceCodes *devicecode.Store

	// deviceCodeLimiterVal is the per-IP limiter on POST /device/code,
	// lazily built per-Server on first use for the same reason
	// badgeGrantLimiter is server-scoped rather than a package global.
	deviceCodeLimiterVal  *abuse.IPRateLimiter
	deviceCodeLimiterOnce sync.Once

	// corsGrants is the short window over the ADMIN-GRANTED half of the CORS
	// allowlist (memql#3716): the origins an owner/admin put on a
	// v1:identity:oauthClient row, as opposed to the boot-time
	// MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS list on Cfg. Read live so a grant
	// takes effect without an identity restart -- and read live rather than
	// invalidated on a change feed because the grant may be executed on a
	// different node entirely. See grantedOrigins in cors.go for the measured
	// reasons.
	//
	// Lazily built per-Server on first use, for the same reason
	// badgeGrantLimiter is server-scoped rather than a package global.
	corsGrants     *grantedOrigins
	corsGrantsOnce sync.Once

	// oidcOnce / oidcDisc hold the upstream provider's discovery cache
	// (memql#4611). One per Server so a test gets its own, and lazily built so
	// a cluster with no provider never allocates it.
	oidcOnce sync.Once
	oidcDisc *oidc.Discoverer

	// oidcHTTP is the HTTP client the upstream sign-in uses for the
	// provider's discovery document, its token endpoint and its keys. Nil
	// means each of those builds its own client with its own timeout, which
	// is the shipped configuration; it is a field only so a test can drive
	// the whole callback against a stand-in provider's certificate. There is
	// no configuration path that sets it.
	oidcHTTP *http.Client

	// OIDCLookup / OIDCSignIn are the upstream-federation seams (memql#4611).
	// Nil on a cluster with no provider, and nil-safe: an unwired lookup reads
	// as "nobody matched", so nothing is ever linked to a row that was not
	// checked for.
	OIDCLookup func(ctx context.Context, c oidc.Claims) oidc.LinkLookup
	OIDCSignIn OIDCSignInHook
}

// effectiveTokenSettings returns the live TTL + cookie settings for
// this request, merged with config-side fallbacks. Boot-time s.Cfg
// values backstop every field so a nil hook (or a freshly bootstrapped
// cluster with no admin row yet) still produces a usable result.
func (s *Server) effectiveTokenSettings(ctx context.Context) identity.LiveTokenSettings {
	out := identity.LiveTokenSettings{
		AccessTokenTTL:  s.Cfg.AccessTokenTTL,
		RefreshTokenTTL: s.Cfg.RefreshTokenTTL,
		MagicLinkTTL:    s.Cfg.MagicLinkTTL,
		InvitationTTL:   s.Cfg.InvitationTTL,
		// SameSite empty here means "let the cookie helper read the
		// env directly" -- preserves the old behaviour when there's
		// no live row.
		RefreshCookieSameSite: "",
	}
	if s.LiveTokenSettings == nil {
		return out
	}
	live := s.LiveTokenSettings(ctx)
	if live.AccessTokenTTL > 0 {
		out.AccessTokenTTL = live.AccessTokenTTL
	}
	if live.RefreshTokenTTL > 0 {
		out.RefreshTokenTTL = live.RefreshTokenTTL
	}
	if live.MagicLinkTTL > 0 {
		out.MagicLinkTTL = live.MagicLinkTTL
	}
	if live.InvitationTTL > 0 {
		out.InvitationTTL = live.InvitationTTL
	}
	if live.RefreshCookieSameSite != "" {
		out.RefreshCookieSameSite = live.RefreshCookieSameSite
	}
	return out
}

// Mount registers the auth-flow routes on the supplied mux.
//
// Every handler is wrapped in the security-headers middleware so the
// JSON-API surface always carries HSTS / nosniff / DENY-frame /
// strict-origin-when-cross-origin / restrictive Permissions-Policy,
// matching the baseline the web UI sets via web.SecurityHeaders*.
//
// POST /auth/magic-link is additionally wrapped in s.Abuse when one is
// configured: per-IP rate limit, disposable-email blocklist, MX-record
// validation, and risk scoring. See component/identity/abuse for the
// per-defense breakdown. Its media-type check (requireJSONBody) runs before
// that stack, and both run inside cors(), so an allowlisted client can read
// their refusals.
func (s *Server) Mount(mux *http.ServeMux) {
	if s == nil || mux == nil {
		return
	}

	// SystemActor stamps "system:identity-svc" when no upstream
	// auth has attached a TokenInfo. Identity's API surface (magic
	// link issue, magic link consume, token exchange, refresh,
	// logout) is unauthenticated by design -- those endpoints
	// EXIST to bootstrap a session, so the engine's actor-required
	// check needs a system fallback. See identity/middleware.go.
	wrap := func(h http.HandlerFunc) http.HandlerFunc {
		return identity.SystemActorHandlerFunc(abuse.SecurityHeadersHandlerFunc(s.ownerGate(h)))
	}
	wrapHandler := func(h http.Handler) http.Handler {
		return identity.SystemActorMiddleware(abuse.SecurityHeadersMiddleware(s.ownerGate(h.ServeHTTP)))
	}
	mux.HandleFunc("GET /.well-known/webauthn", wrap(s.handleWebAuthnOrigins))
	s.mountFirstOwner(mux, wrap)
	mux.HandleFunc("OPTIONS /auth/way-back", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/way-back", wrap(s.cors(s.wayBackRequest)))
	s.mountBrowserEmail(mux, wrap)

	// POST /auth/magic-link, outside in: cors(), the media-type check, the
	// anti-abuse stack, the handler.
	//
	// EVERY ANSWER THE ROUTE GIVES IS WRITTEN INSIDE cors() (2026-12-06;
	// TestAnAllowlistedClientCanReadTheAntiAbuseRefusals): the handler's, the
	// type check's refusal and the stack's. The stack used to wrap
	// cors(handleMagicLink), so its refusals carried no CORS headers and the
	// browser kept them from an allowlisted client, which saw a failed fetch
	// where the API had refused. cors() adds headers and refuses nothing, so
	// running it first costs a request the stack refuses at most the granted-
	// origins read, which is cached (cors.go).
	//
	// The type check goes outside the anti-abuse stack, so a request it
	// refuses spends nothing of its IP address's budget (magic_link.go).
	var magicLink http.Handler = http.HandlerFunc(s.handleMagicLink)
	if s.Abuse != nil {
		magicLink = s.Abuse.Wrap(magicLink)
	}
	magicLink = s.requireJSONBody(magicLink)

	mux.Handle("POST /auth/magic-link", wrapHandler(http.HandlerFunc(s.cors(magicLink.ServeHTTP))))
	mux.HandleFunc("OPTIONS /auth/magic-link", wrap(s.cors(s.handleOptions)))
	// UPSTREAM SIGN-IN (memql#4611). Two documented HTTP exceptions of the kind
	// the identity service already carries: the other party is a BROWSER
	// performing an OAuth redirect, and there is no gRPC form of "the user was
	// sent to the provider and came back". Both are GETs because that is what a
	// redirect is; neither consumes anything before its state cookie is
	// checked. Registered unconditionally and 404 when no provider is
	// configured, so the route table does not vary with configuration.
	mux.HandleFunc("GET /auth/oidc/start", wrap(s.handleOIDCStart))
	mux.HandleFunc("GET /auth/oidc/callback", wrap(s.handleOIDCCallback))
	mux.HandleFunc("POST /oauth/token", wrap(s.cors(s.handleToken)))
	mux.HandleFunc("OPTIONS /oauth/token", wrap(s.cors(s.handleOptions)))

	// RFC 7591 dynamic client registration. Intentionally
	// UNAUTHENTICATED (public clients self-register) and NOT behind any
	// auth middleware -- the SystemActor wrap only stamps a system actor
	// when no upstream auth attached one, same as /oauth/token. Gated at
	// the handler on Cfg.OAuthDCREnabled (env MEMQL_IDENTITY_OAUTH_DCR_ENABLED,
	// default true). Bounded body + JSON-only + POST-only at the handler.
	mux.HandleFunc("POST /register", wrap(s.cors(s.handleRegister)))
	mux.HandleFunc("OPTIONS /register", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/refresh", wrap(s.cors(s.handleRefresh)))
	mux.HandleFunc("OPTIONS /auth/refresh", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/logout", wrap(s.cors(s.handleLogout)))
	mux.HandleFunc("OPTIONS /auth/logout", wrap(s.cors(s.handleOptions)))

	// Leaving the team, with a passkey, on the shell's page (leaving.go).
	mux.HandleFunc("POST /auth/leave", wrap(s.cors(s.leavingRequest)))
	mux.HandleFunc("OPTIONS /auth/leave", wrap(s.cors(s.handleOptions)))

	// Who is the Manager, with passkeys, on the shell's page (manager.go).
	mux.HandleFunc("POST /auth/manager", wrap(s.cors(s.managerRequest)))
	mux.HandleFunc("OPTIONS /auth/manager", wrap(s.cors(s.handleOptions)))

	// Whether a sign-in still stands, and its person's access revision while
	// it does: asked by a server holding the sign-in's token, never by a
	// page, so it has no CORS (standing_read.go).
	mux.HandleFunc("GET "+StandingPath, wrap(s.handleStandingRead))

	// Shared-terminal operator grant exchange (memql#2513): an
	// authenticated terminal bearer + a registered badge id mint a
	// short-lived class="badge" JWT for the badge's owner. HTTPS-
	// required + per-IP rate-limited inside the handler.
	mux.HandleFunc("POST /auth/badge/grant", wrap(s.cors(s.handleBadgeGrant)))
	mux.HandleFunc("OPTIONS /auth/badge/grant", wrap(s.cors(s.handleOptions)))

	// RFC 8628 device authorization request (memql#3410). Public by
	// design -- the requesting device has no credential yet; the
	// client_id must resolve and the per-IP limiter bounds the rest.
	// The redemption is a grant on /oauth/token above.
	mux.HandleFunc("POST /device/code", wrap(s.cors(s.handleDeviceCode)))
	mux.HandleFunc("OPTIONS /device/code", wrap(s.cors(s.handleOptions)))

	// Node bootstrap -- self-mint a class="node" JWT for cluster
	// binaries that boot with MEMQL_NODE_TOKEN empty. Authenticates via
	// Authorization: Bootstrap <secret>. Disabled by default;
	// enabled when MEMQL_NODE_BOOTSTRAP_TOKEN is set on the
	// identity service. memql#338.
	mux.HandleFunc("POST /node/bootstrap", wrap(s.cors(s.handleNodeBootstrap)))
	mux.HandleFunc("OPTIONS /node/bootstrap", wrap(s.cors(s.handleOptions)))

	// WebAuthn passkey registration (memql#3406). Both steps require an
	// authenticated user-class bearer; the RP id comes from Cfg.BaseURL,
	// never from the request Host. Login is memql#3407.
	// A local instance is claimed from outside it: setup.go.
	mux.HandleFunc("POST /setup", wrap(s.cors(s.handleSetup)))
	mux.HandleFunc("POST /setup/claim", wrap(s.handleHostedOwner))
	mux.HandleFunc("OPTIONS /setup", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/webauthn/register/begin", wrap(s.cors(s.handleWebAuthnRegisterBegin)))
	mux.HandleFunc("OPTIONS /auth/webauthn/register/begin", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/webauthn/register/finish", wrap(s.cors(s.handleWebAuthnRegisterFinish)))
	mux.HandleFunc("OPTIONS /auth/webauthn/register/finish", wrap(s.cors(s.handleOptions)))

	// WebAuthn passkey login (memql#3407). UNAUTHENTICATED by nature --
	// this pair IS the authentication -- and it ends in an auth code for
	// /oauth/token, which does not ask which factor ran. Per-IP
	// rate-limited and HTTPS-required inside the handlers.
	mux.HandleFunc("POST /auth/webauthn/login/begin", wrap(s.cors(s.handleWebAuthnLoginBegin)))
	mux.HandleFunc("OPTIONS /auth/webauthn/login/begin", wrap(s.cors(s.handleOptions)))
	mux.HandleFunc("POST /auth/webauthn/login/finish", wrap(s.cors(s.handleWebAuthnLoginFinish)))
	mux.HandleFunc("OPTIONS /auth/webauthn/login/finish", wrap(s.cors(s.handleOptions)))

	// The page on which a person removes a passkey (passkeys.go). As for the ones below,
	// only that page sends these, from this node's own origin, so they have no CORS. Every
	// instance has them.
	mux.HandleFunc("POST /passkeys/find", wrap(s.handleFindPasskeys))
	mux.HandleFunc("POST /passkeys/remove", wrap(s.handleRemovePasskey))

	// The connect page's last request, from a person in several accounts
	// (assistant_connect.go), those of a letter to somebody without a passkey
	// (connect_letter.go), the one that ends a connection
	// (assistant_connections.go), the one that declines a request, the one
	// that reads the link an approved one left (approvals.go) and the one that
	// accepts an invitation (invitation.go). Only this node's
	// own pages send them, from its own origin, so they have no CORS. Like those
	// pages, they are there only when the instance accepts an assistant. The
	// sign-in page for a tool, which is there without one too, sends none of them.
	if s.Cfg.AssistantsOn() {
		mux.HandleFunc("POST /authorize/approve", wrap(s.handleAssistantApprove))
		s.mountConnectLetter(mux, wrap)
		mux.HandleFunc("POST /connections/end", wrap(s.handleEndConnection))
		mux.HandleFunc("POST /approve/decline", wrap(s.handleDecline))
		mux.HandleFunc("POST /approve/link", wrap(s.handleApprovalLink))
		if s.Invitations != nil {
			mux.HandleFunc("POST /invitation/accept", wrap(s.invitationHandler()))
		}
	}

	if s.Logger != nil {
		s.Logger.Info("identity HTTP routes mounted",
			slog.String("base_url", s.Cfg.BaseURL),
			slog.Bool("abuse_layer", s.Abuse != nil),
		)
	}
}

// now is the time by the server's clock (Server.Now).
func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// doors is what this server knows of the accounts' live front doors: its own
// resolver, or the process's.
func (s *Server) doors() *identity.DoorResolver {
	if s.Doors != nil {
		return s.Doors
	}
	return identity.Doors()
}

// recordFailure writes the log line of a request this server fails or
// refuses and returns the reference the answer carries
// (identity.RecordHTTPError): diagnosis is the sentence the route used to
// send, attrs the details that go with it, such as "error", err.Error(). A
// failed request leaves this line and no other under its reference.
func (s *Server) recordFailure(r *http.Request, status int, code, diagnosis string, attrs ...any) string {
	var logger *slog.Logger
	if s != nil {
		logger = s.Logger
	}
	return identity.RecordHTTPError(r, logger, status, code, diagnosis, attrs...)
}

// writeEnvelopeError answers a route with no body shape of its own with the
// server's envelope, {code, message, error_id}.
func (s *Server) writeEnvelopeError(w http.ResponseWriter, r *http.Request, status int, code, diagnosis string, attrs ...any) {
	identity.WriteErrorEnvelope(w, status, code, s.recordFailure(r, status, code, diagnosis, attrs...))
}

// audit nil-guards the audit logger so handlers stay readable.
func (s *Server) audit(r *http.Request, ev identity.AuditEvent) {
	if s == nil || s.Audit == nil {
		return
	}
	if r != nil {
		if ev.SourceIP == "" {
			ev.SourceIP = clientIP(r)
		}
		if ev.UserAgent == "" {
			ev.UserAgent = r.Header.Get("User-Agent")
		}
	}
	s.Audit.Log(r.Context(), ev)
}

// clientIP pulls the originating IP off the request, honoring common
// proxy headers when set. Best-effort — we don't trust the headers
// for security decisions, only for audit metadata.
func clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		// First entry in the comma-separated list is the original
		// client.
		for i := 0; i < len(v); i++ {
			if v[i] == ',' {
				return trim(v[:i])
			}
		}
		return trim(v)
	}
	if v := r.Header.Get("X-Real-IP"); v != "" {
		return trim(v)
	}
	return r.RemoteAddr
}

// trim is a tiny helper to avoid pulling in strings just for
// TrimSpace in this leaf.
func trim(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}
