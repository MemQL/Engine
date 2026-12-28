package verifier

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/core/num"
)

// Source identifies which credential family produced the claims.
// Mirrors pat.Source but exists here so callers don't have to import
// the pat package just to switch on it.
type Source string

const (
	SourceJWT      Source = "jwt"
	SourcePAT      Source = "pat"
	SourceRoleTest Source = "role_test"
)

// ErrUnknownKID is returned by VerifyBearer/verifyJWT when the token's
// kid header names a signing key absent from the (just-refreshed) JWKS
// cache. This is the distinguishing symptom of JWKS incoherence /
// signing-key skew (memql#1523): interceptors classify it as the
// metrics ReasonUnknownKID so the auth-reject-rate alert can name it.
var ErrUnknownKID = errors.New("verifier: unknown kid")

// errNotAnAssistant is VerifyAssistant's answer to a good token of another
// class.
var errNotAnAssistant = errors.New("verifier: not an assistant's token")

// TokenLeeway is how long after its end a token is still taken, because the
// clocks of the node that issued it and of the one that reads it may differ. A
// stream that ends with its token ends then too
// (component/grpc/stream_standing.go).
const TokenLeeway = 30 * time.Second

// JWT `class` claim values, as component/identity.Class* mints them.
// Repeated here so a per-node reader can switch on a class without
// importing the issuer. See #105 / #109.
const (
	ClassUser           = "user"
	ClassNode           = "node"
	ClassServiceAccount = "service_account"
	// ClassAppSession is a delegated app run's back-channel credential
	// (memql#4857). Its `sub` is a real user's id, which is what separates it
	// from every other machine class. See component/identity.ClassAppSession
	// for the full reason.
	ClassAppSession = "app_session"
	// ClassAssistant is a named assistant's token. VerifyBearer refuses it and
	// VerifyAssistant accepts no other. See component/identity.ClassAssistant.
	ClassAssistant = "assistant"
)

// VerifiedClaims is the unified shape both the JWT and PAT paths
// produce. Mirrors pat.Claims plus a precomputed claims map for the
// auth-context bridge.
type VerifiedClaims struct {
	UserId     string
	Email      string
	Name       string
	Role       string
	Internal   bool
	Partitions map[string]string // empty for cluster owners + PATs
	SessionId  string            // empty for PATs
	PATID      string            // empty for JWTs
	ExpiresAt  time.Time
	Source     Source

	// RevocationEpoch is the per-user counter snapshot the token was
	// minted at. Populated from the JWT `revocation_epoch` claim;
	// always 0 for PATs (PAT revocation is row-state, not claim-state).
	// The standing check (standing.go) refuses a person's token whose
	// value is below the counter on the person's row, which the store
	// raises when their role changes. See memql#106.
	RevocationEpoch int64

	// OverAtEpoch is the `over_at_epoch` claim: the counter at which the token
	// of an app's run is over, or zero for one that no counter ends.
	OverAtEpoch int64

	// Class identifies the credential family the token was minted
	// for. Populated from the JWT `class` claim; empty claim is
	// treated as ClassUser for backward compatibility. PATs surface
	// as a distinct Source (SourcePAT) so they don't need a class
	// claim. Surface-pinned filters read this to keep cross-class
	// tokens off the wrong wire (e.g. NodeService.Stream requires
	// ClassNode). See memql#105.
	Class string
	// NodeId / NodeType are populated for Class == ClassNode tokens.
	// Empty for any other class. The NodeService interceptor
	// cross-checks NodeHello.NodeId / NodeType against these so a
	// node-class token minted for one cluster node can't be replayed
	// to impersonate another.
	NodeId   string
	NodeType string
	// Door, Assistant, Account and AccountName are populated for
	// Class == ClassAssistant tokens: the one address that honours the token,
	// the assistant's label, and the one account the connection works in.
	// Empty for any other class.
	Door        string
	Assistant   string
	Account     string
	AccountName string

	// ClaimsMap is the value handed to auth.ContextWithClaims +
	// auth.BuildTokenInfo. Reflects the original JWT body for the
	// JWT path; synthesized for the PAT path so downstream RBAC
	// checks behave identically.
	ClaimsMap map[string]any
}

// PATVerifier is the narrow interface the verifier uses for the
// mql_pat_<...> path. Identity nodes wire a *pat.Verifier; nodes
// without PAT support pass nil and tokens with the prefix are
// rejected outright.
type PATVerifier interface {
	VerifyToken(ctx context.Context, token string) (*pat.Claims, error)
}

type RoleTestVerifier interface {
	VerifyRoleTest(context.Context, string) (*VerifiedClaims, error)
}

// SetRoleTestVerifier is bootstrap wiring, installed before serving requests.
func (v *Verifier) SetRoleTestVerifier(r RoleTestVerifier) { v.roleTests = r }

// SetStanding installs the check that a credential this verifier accepted
// still stands (standing.go). Bootstrap wiring, installed before serving
// requests.
//
// ON THE VERIFIER, so that it is wired ONCE. Every place a node accepts a
// person's token already holds this object -- the stream interceptor, the
// HTTP middleware, in-stream rotation -- and each asks it
// through CheckStanding. A check wired per seam is a check one seam can be
// built without, which is what happened: the variant that compared the
// revocation counter existed and no node installed it.
func (v *Verifier) SetStanding(s StandingChecker) { v.standing = s }

// CheckStanding reports whether a credential this verifier accepted still
// stands. Nil means admit it. An error satisfying StandingRefused is a
// verdict; any other error means the check could not be made.
//
// A VERIFIER WITH NO CHECKER REFUSES EVERY PERSON (ErrStandingNotConfigured).
// It does not skip the check. A node that forgets SetStanding therefore
// admits nobody, which the first request on any cluster or in any test shows,
// instead of admitting everybody whose signature verifies, which nothing
// shows. A test of something else installs StandingUnchecked and so says, in
// its own source, that it leaves the check out.
func (v *Verifier) CheckStanding(ctx context.Context, vc *VerifiedClaims) error {
	if v == nil {
		return ErrStandingNotConfigured
	}
	return checkStanding(ctx, v.standing, vc)
}

// Verifier is the per-node JWT+PAT verifier. Reads from a JWKSCache
// to validate JWTs; delegates to PATVerifier for mql_pat_* tokens.
//
// The verifier itself is a stateless logic object — JWKSCache and
// PATVerifier are the only state it depends on.
type Verifier struct {
	cache     *JWKSCache
	cfg       Config
	pat       PATVerifier
	logger    *slog.Logger
	issuer    string
	audience  string
	roleTests RoleTestVerifier
	standing  StandingChecker
}

// New constructs a Verifier. cache must be non-nil and already
// performed its initial fetch. patVerifier is optional — pass nil
// on nodes that don't support PATs (the identity service is the
// authority that does).
func New(cfg Config, cache *JWKSCache, patVerifier PATVerifier, logger *slog.Logger) (*Verifier, error) {
	if cache == nil {
		return nil, errors.New("verifier.New: cache is required")
	}
	if !cfg.Enabled() {
		return nil, errors.New("verifier.New: config not enabled (MEMQL_IDENTITY_VERIFIER_BASE_URL not set)")
	}
	return &Verifier{
		cache:    cache,
		cfg:      cfg,
		pat:      patVerifier,
		logger:   logger,
		issuer:   cfg.EffectiveIssuer(),
		audience: cfg.EffectiveAudience(),
	}, nil
}

// VerifyBearer validates a bearer token and returns the unified
// claims shape. PAT tokens (mql_pat_*) route through PATVerifier;
// everything else is treated as a JWT.
//
// IT TAKES THE CLASSES OF TOKEN IT NAMES, AND NO OTHER: a person's (a token that
// names no class is one), a node's, a service account's, an app session's and a
// badge grant's. An assistant's token is refused. So is one of a class this node
// does not know: a newer sign-in node signed it, and what its holder may do is
// not known here. The refusal is identity.ErrNotAPersonsSession, so no place
// that asks who is calling has to remember to refuse such a token.
//
// A token is told so only once its signature, issuer, audience and times are
// good. Any other gets the error every bad token gets, an assistant's for the
// instance's own audience too (identity.CheckAudience). The error names the
// token's class, person and session, for the log of the place that asked: it
// gets no claims to read them from. VerifyAssistant is the one function that
// accepts an assistant's.
func (v *Verifier) VerifyBearer(ctx context.Context, token string) (*VerifiedClaims, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("verifier: empty bearer token")
	}
	if strings.HasPrefix(token, "mql_test_") {
		if v.roleTests == nil || auth.PlacesDecide() {
			return nil, errors.New("verifier: role testing is not configured")
		}
		return v.roleTests.VerifyRoleTest(ctx, token)
	}
	if pat.IsPATToken(token) {
		return v.verifyPAT(ctx, token)
	}
	vc, err := v.verifyJWT(ctx, token)
	if err != nil {
		return nil, err
	}
	switch vc.Class {
	case ClassUser, ClassNode, ClassServiceAccount, ClassAppSession, identity.ClassBadge:
		return vc, nil
	}
	return nil, fmt.Errorf("verifier: a token of class %q is not accepted here (person %s, session %s): %w",
		vc.Class, vc.UserId, vc.SessionId, identity.ErrNotAPersonsSession)
}

// VerifyAssistant validates an assistant's token (ClassAssistant) and accepts
// no other credential. It is for the one door that takes such a token, and it
// is the caller's to check that the token names that door, and that its
// session still stands (CheckStanding).
//
// A token that leaves out its door, label, account, person or session is
// refused, so whoever is handed these claims never meets an empty one.
func (v *Verifier) VerifyAssistant(ctx context.Context, token string) (*VerifiedClaims, error) {
	vc, err := v.verifyJWT(ctx, strings.TrimSpace(token))
	if err != nil {
		return nil, err
	}
	if vc.Class != ClassAssistant {
		return nil, errNotAnAssistant
	}
	// stringClaim reads an empty, blank or non-string claim as "".
	for _, part := range []struct{ name, value string }{
		{"door", vc.Door}, {"label", vc.Assistant}, {"account", vc.Account}, {"person", vc.UserId}, {"session", vc.SessionId},
	} {
		if part.value == "" {
			return nil, fmt.Errorf("verifier: the assistant's token names no %s", part.name)
		}
	}
	return vc, nil
}

func (v *Verifier) verifyPAT(ctx context.Context, token string) (*VerifiedClaims, error) {
	if v.pat == nil {
		return nil, errors.New("verifier: PAT path not wired on this node")
	}
	c, err := v.pat.VerifyToken(ctx, token)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("verifier: PAT verifier returned nil claims")
	}
	if auth.IsRoleTestUser(c.UserId) {
		return nil, errors.New("verifier: test personas require a role-test session")
	}
	cm := map[string]any{
		"sub":      c.UserId,
		"email":    c.Email,
		"name":     c.Name,
		"role":     c.Role,
		"internal": c.Internal,
		"pat_id":   c.PATID,
	}
	return &VerifiedClaims{
		UserId:    c.UserId,
		Email:     c.Email,
		Name:      c.Name,
		Role:      c.Role,
		Internal:  c.Internal,
		PATID:     c.PATID,
		ExpiresAt: c.ExpiresAt,
		Source:    SourcePAT,
		ClaimsMap: cm,
	}, nil
}

func (v *Verifier) verifyJWT(ctx context.Context, token string) (*VerifiedClaims, error) {
	now := time.Now().UTC()

	// Pre-parse to extract the kid header so we can pick the right
	// key (or trigger a force-refresh if the kid isn't cached yet).
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA"}))
	unverified, _, err := parser.ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("verifier: parse token header: %w", err)
	}
	kid, _ := unverified.Header["kid"].(string)
	if kid == "" {
		return nil, errors.New("verifier: token missing kid header")
	}

	pub, ok := v.cache.PublicKey(kid)
	if !ok {
		// Rotation overlap: identity may have just published a key
		// that hasn't propagated to our cache yet. Force-refresh
		// once and try again.
		if err := v.cache.ForceRefresh(ctx); err != nil {
			v.warn("verifier: force-refresh after unknown kid failed", "kid", kid, "error", err)
		}
		pub, ok = v.cache.PublicKey(kid)
		if !ok {
			return nil, fmt.Errorf("%w %q", ErrUnknownKID, kid)
		}
	}

	parsed, err := jwt.Parse(token, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method %v (expected EdDSA)", t.Method.Alg())
		}
		return ed25519.PublicKey(pub), nil
	},
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience, identity.AssistantAudience(v.audience)),
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithLeeway(TokenLeeway),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil {
		return nil, fmt.Errorf("verifier: validate token: %w", err)
	}
	if !parsed.Valid {
		return nil, errors.New("verifier: token marked invalid by parser")
	}

	mc, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("verifier: unexpected claims type")
	}
	cm := map[string]any(mc)

	// Resolve the class claim with the backward-compat fallback:
	// missing -> ClassUser. Centralized so downstream filters can
	// switch on it without re-applying the fallback. A class that is not a
	// string is not a missing one: the token is malformed.
	if _, isString := cm["class"].(string); !isString && cm["class"] != nil {
		return nil, errors.New("verifier: the class claim is not a string")
	}
	class := stringClaim(cm, "class")
	if class == "" {
		class = ClassUser
	}
	audience, _ := mc.GetAudience() // the parser has read it: it refuses one it cannot read
	if err := identity.CheckAudience(class, audience, v.audience); err != nil {
		return nil, fmt.Errorf("verifier: validate token: %w", err)
	}
	out := &VerifiedClaims{
		UserId:          stringClaim(cm, "sub"),
		Email:           stringClaim(cm, "email"),
		Name:            stringClaim(cm, "name"),
		Role:            stringClaim(cm, "role"),
		Internal:        boolClaim(cm, "internal"),
		SessionId:       stringClaim(cm, "sid"),
		RevocationEpoch: int64Claim(cm, "revocation_epoch"),
		OverAtEpoch:     int64Claim(cm, "over_at_epoch"),
		Class:           class,
		NodeId:          stringClaim(cm, "node_id"),
		NodeType:        stringClaim(cm, "node_type"),
		Door:            stringClaim(cm, "door"),
		Assistant:       stringClaim(cm, "assistant"),
		Account:         stringClaim(cm, "account"),
		AccountName:     stringClaim(cm, "account_name"),
		Source:          SourceJWT,
		ClaimsMap:       cm,
	}
	if exp, ok := numericDate(cm, "exp"); ok {
		out.ExpiresAt = exp
	}
	if parts, ok := cm["partitions"].(map[string]any); ok {
		out.Partitions = make(map[string]string, len(parts))
		for k, v := range parts {
			if s, ok := v.(string); ok {
				out.Partitions[k] = s
			}
		}
	}
	if auth.IsRoleTestUser(out.UserId) || out.Class == auth.RoleTestClass {
		return nil, errors.New("verifier: test personas require a role-test session")
	}
	return out, nil
}

// AttachToContext stamps the verified claims onto the context using
// the existing component/auth helpers. The returned context carries
// both the claims map and the structured TokenInfo so RBAC, identity
// resolution, and the security helpers all work without changes.
func AttachToContext(ctx context.Context, vc *VerifiedClaims) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if vc == nil {
		return ctx
	}
	ctx = auth.ContextWithClaims(ctx, vc.ClaimsMap)
	ctx = auth.ContextWithToken(ctx, auth.BuildTokenInfo(vc.ClaimsMap))
	return context.WithValue(ctx, verifiedClaimsKey{}, vc)
}

type verifiedClaimsKey struct{}

// VerifiedFromContext returns the credential the verifier admitted this
// request under, as it verified it.
//
// The claims map on the context is what authorization reads. This is for
// whoever goes by the typed credential. A long-lived stream re-checks whether
// its credential still stands (standing.go), and that question is about the
// credential's source and class: they decide whether it carries a session at
// all, and neither is recoverable from the claims map for a credential that is
// not a JWT. Its class also decides whether a stream is a program's, which
// sends only what a program may
// (component/grpc/service_account_stream_interceptor.go).
//
// Absent on any context this package did not attach to: a stream admitted by
// the operator or the anonymous interceptor carries none, and there is nobody
// to ask about.
func VerifiedFromContext(ctx context.Context) (*VerifiedClaims, bool) {
	if ctx == nil {
		return nil, false
	}
	vc, ok := ctx.Value(verifiedClaimsKey{}).(*VerifiedClaims)
	return vc, ok && vc != nil
}

func (v *Verifier) warn(msg string, args ...any) {
	if v == nil || v.logger == nil {
		return
	}
	v.logger.Warn(msg, args...)
}

// ---------------------------------------------------------------------------
// claim extraction helpers — kept private to keep the package small
// ---------------------------------------------------------------------------

func stringClaim(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func boolClaim(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

// int64Claim extracts a JWT numeric claim into an int64. JSON numbers
// arrive as float64 on the jwt.MapClaims path; we fan out the integer
// types for completeness so a code path that hands us int / int64
// directly (synthesized claims maps in tests) still works.
func int64Claim(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		// narrowing: SATURATE -- a JWT is attacker-supplied JSON, so `exp`
		// arrives as a float64 the issuer chose. A bare conversion is
		// implementation-defined out of range and answers with the integer
		// indefinite value, which is a timestamp in 1754 -- fail-closed by
		// accident rather than by construction (memql#4779). Saturating keeps
		// the ordering every claim check reads.
		return num.ClampFloat64ToInt64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case int32:
		return int64(v)
	}
	return 0
}

func numericDate(m map[string]any, key string) (time.Time, bool) {
	if m == nil {
		return time.Time{}, false
	}
	switch v := m[key].(type) {
	case float64:
		// narrowing: SATURATE -- see int64Claim above; this is the same
		// attacker-supplied claim on its way to a time.Time.
		return time.Unix(num.ClampFloat64ToInt64(v), 0).UTC(), true
	case int64:
		return time.Unix(v, 0).UTC(), true
	case int:
		return time.Unix(int64(v), 0).UTC(), true
	}
	return time.Time{}, false
}
