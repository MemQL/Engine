package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/golang-jwt/jwt/v5"
)

// AccessTokenClaims is the JWT payload identity issues for every
// successful login. Keep this stable — every node in the cluster
// validates against this exact shape.
//
// Conventions:
//
//	sub          v1:identity:user.id (canonical user identifier)
//	email        the user's primary email at time of issue
//	name         display name (best-effort)
//	given_name   first name (OIDC-style claim) — the product profile
//	             shows this as "First name". Empty when the user row
//	             doesn't carry it yet.
//	family_name  last name (OIDC-style claim) — same lifecycle as
//	             given_name.
//	role         cluster-wide role: owner / admin / developer / writer / reader.
//	             external users have empty role here; their scoping
//	             lives in `partitions`.
//	internal     true if the user's email matched an internal-domain
//	             entry at registration. UI surfaces use this for the
//	             "employee" / "external" distinction.
//	partitions   per-partition role grants. Map of partition name to
//	             role. Cluster owners have empty map (they bypass
//	             the ACL check entirely).
//	jti          unique token id, useful for the future "blacklist
//	             this specific token" capability if we ever need it.
//	sid          v1:identity:authSession.id — every refresh keeps the
//	             same sid, so it is how a session is found: the check
//	             that a session is not revoked reads the row by it, for
//	             every token of the session. The first token carries the
//	             bare id; a refreshed one carries the id as the row reads
//	             back (canonical). Both resolve, and code that compares
//	             two of them compares their short ids.
//	revocation_epoch  monotonically-increasing per-user counter snapshot
//	             at issue time. Every node refuses a JWT whose claim is
//	             below the user's current revocationEpoch row value. The
//	             store raises the row on any change of the person's role,
//	             which invalidates every prior token: at once for a new
//	             stream, an HTTP request and an in-stream rotation, and at
//	             its next re-check for a stream that is already open. See
//	             memql#106 and verifier/standing.go.
type AccessTokenClaims struct {
	Email           string            `json:"email,omitempty"`
	Name            string            `json:"name,omitempty"`
	GivenName       string            `json:"given_name,omitempty"`
	FamilyName      string            `json:"family_name,omitempty"`
	Role            string            `json:"role,omitempty"`
	Internal        bool              `json:"internal,omitempty"`
	Partitions      map[string]string `json:"partitions,omitempty"`
	SessionId       string            `json:"sid,omitempty"`
	RevocationEpoch int64             `json:"revocation_epoch,omitempty"`
	// OverAtEpoch is the counter of the person at which the token of an app's run
	// is over. It is there while nobody has shown that the person's address is
	// theirs: that raises the counter and ends all from before it
	// (component/memql, address_shown.go). Zero for everybody else.
	OverAtEpoch int64 `json:"over_at_epoch,omitempty"`
	// Class identifies the credential family the JWT was minted for:
	// "user" (magic-link / OAuth interactive sessions; default when
	// the claim is omitted, for backwards compatibility) or "node"
	// (cluster-internal binary; minted via IssueNodeAccessToken).
	// Surface-pinned filters (NodeService.Stream requires
	// class="node"; the cockpit's user-facing surfaces reject
	// class="node") read this to keep cross-class tokens off the
	// wrong wire. See #105.
	Class string `json:"class,omitempty"`
	// NodeId binds a class="node" token to a specific v1:cluster:node.id.
	// The NodeService interceptor cross-checks NodeHello.NodeId
	// against this value -- a token minted for nodeId=A cannot drive
	// a stream that announces nodeId=B. Empty for any other class.
	NodeId string `json:"node_id,omitempty"`
	// NodeType is the build-tag-derived role the node binary serves
	// (for example "bff").
	// Cross-checked against NodeHello.NodeType the same way as
	// NodeId. Empty for any other class.
	NodeType string `json:"node_type,omitempty"`
	// RoleCeiling caps the effective role a class="badge" grant token
	// resolves to (memql#2513). Stamped at grant time from the
	// terminal's own role; the identity resolver clamps the operator's
	// row-resolved role to at most this value (auth.RoleAtMost), so a
	// privileged operator badging into a low-privilege kiosk never
	// elevates the stream. Never the owner's role, which limits nobody
	// (auth.UsableBadgeCeiling). Empty for every other class.
	RoleCeiling string `json:"role_ceiling,omitempty"`
	// Door, Assistant, Account and AccountName say what a
	// class="assistant" token is for: the one address that honours it, the
	// label the instance's settings give the assistant, and the one account
	// the connection works in, by id and by name. Empty for every other
	// class.
	Door        string `json:"door,omitempty"`
	Assistant   string `json:"assistant,omitempty"`
	Account     string `json:"account,omitempty"`
	AccountName string `json:"account_name,omitempty"`

	jwt.RegisteredClaims
}

// Class string constants for the `class` claim. Centralized so
// callers don't sprinkle bare string literals through the codebase.
const (
	// ClassUser is the default class for human-driven sessions
	// (magic-link, OAuth refresh). Empty class claim is treated as
	// ClassUser for backward compatibility.
	ClassUser = "user"
	// ClassNode marks a cluster-internal node service-account token
	// (#105). NodeService.Stream rejects every other class.
	ClassNode = "node"
	// ClassServiceAccount marks a machine identity for automation /
	// synthetic checks (#691). MemqlService.Stream's
	// service-account interceptor admits this class via the existing JWKS
	// per-node verifier (NO DB lookup -- unlike a PAT, which only verifies on
	// the identity node) and pins the call to a read/query surface
	// (ExecuteQuery / Subscribe + control frames). It can NOT mint
	// credentials, manage identities, or send invites. This is the credential the in-cluster deploy
	// gate (AnalysisTemplate) uses for its authenticated query; PATs stay the
	// human-CLI credential. An open stream takes no new token of this class and
	// ends with the one it was opened with, as an app's run does (below).
	ClassServiceAccount = "service_account"
	// ClassAppSession marks a delegated app run's back-channel
	// credential (memql#4857). It is NOT ClassServiceAccount, and the
	// distinction is the whole point of the class existing.
	//
	// Every other machine class names a MACHINE: a node token's subject is a
	// binary, an ordinary service-account's is whatever automation holds
	// it. This one's `sub` is
	// a HUMAN USER's id, because that is what makes row authz apply to a
	// delegated app exactly as it applies to that person's browser, with
	// their own role.
	//
	// The gRPC pin on the messages a stream may send applies to this class
	// exactly as it does to ClassServiceAccount, and says nothing of what a
	// statement among them may do (http/node_bootstrap.go
	// mintAppSessionCredential). What the class buys is the ability to SAY which
	// of the two a route means: one that serves a person's own bytes has
	// somebody to serve them to here, and resolving an actor for a machine
	// subject would invent a person to own them.
	//
	// It is what tells the program from its person, too. A program reads and
	// stores what they may, and what it stores names them as its author. It
	// changes nobody's rights, theirs included, as a badge does not: what is
	// decided about who may do what lasts longer than its token does
	// (auth.MayChangeAuthority).
	//
	// It cannot renew its token on an open stream. So its stream ends when the
	// token does, half a minute allowed for clocks that differ, and it opens a
	// new one with a new token (component/grpc/stream_standing.go).
	ClassAppSession = "app_session"
	// ClassBadge marks a short-lived shared-terminal operator grant
	// (memql#2513): a registered badge/device id presented at an
	// already-authenticated terminal exchanges (POST /auth/badge/grant)
	// into this token so writes during the operator's window carry
	// their identity. sub = the OPERATOR's v1:identity:user id; the
	// role_ceiling claim (stamped from the terminal's own role at grant
	// time, which stands below the owner) caps the resolved AccessContext
	// role so badging in never elevates the terminal's privileges; the
	// per-envelope expiry gate on streamSession stops an expired grant
	// from continuing to act as the operator mid-stream. NOT named
	// "operator" -- that scheme (Authorization: Operator) is taken by the
	// cluster operator's own key, MEMQL_OPERATOR_KEY (auth.EnvOperatorKey).
	ClassBadge = "badge"
	// ClassAssistant marks the token of a named assistant (assistant.go)
	// that works for a person in one of their accounts. sub and sid name
	// that person and the session of their connection, so ending the session
	// ends the token. It is NOT the person signed in: the verifier
	// (Verifier.VerifyBearer) and the sign-in node's bearer routes refuse it,
	// and Verifier.VerifyAssistant, which accepts it, accepts no other class.
	// It is for an audience of its own (AssistantAudience).
	ClassAssistant = "assistant"
)

// AssistantAudience is the audience of an assistant's token at an instance whose
// own audience is `instance`. Every other token is for the instance's. So a node
// that asks for that one alone refuses an assistant, also when it does not know
// the class.
func AssistantAudience(instance string) string { return instance + "/assistant" }

// CheckAudience holds the class of a token and its audience to each other, at an
// instance whose own audience is `instance`: an assistant's token is for
// AssistantAudience, every other for the instance's, and none is for both. A
// token of the wrong pair gets the error a wrong audience gets.
func CheckAudience(class string, audience []string, instance string) error {
	own, others := instance, AssistantAudience(instance)
	if strings.TrimSpace(class) == ClassAssistant {
		own, others = others, own
	}
	if !slices.Contains(audience, own) || slices.Contains(audience, others) {
		return fmt.Errorf("%w: %q for the class %q", jwt.ErrTokenInvalidAudience, audience, class)
	}
	return nil
}

// JWTIssuer mints access tokens. Wraps a KeyManager for signing-key
// material plus a Config for issuer / audience / TTL.
type JWTIssuer struct {
	keys     *KeyManager
	issuer   string
	audience string
	ttl      time.Duration
}

// NewJWTIssuer builds a JWTIssuer rooted at the given key manager
// and config. Returns an error if config doesn't have a usable issuer
// or audience.
func NewJWTIssuer(km *KeyManager, cfg Config) (*JWTIssuer, error) {
	if km == nil {
		return nil, errors.New("identity: nil KeyManager")
	}
	if cfg.BaseURL == "" {
		return nil, errors.New("identity: cfg.BaseURL required for JWT issuer (sets the iss claim)")
	}
	if cfg.JWTAudience == "" {
		return nil, errors.New("identity: cfg.JWTAudience required for JWT issuer")
	}
	ttl := cfg.AccessTokenTTL
	if ttl <= 0 {
		ttl = time.Duration(DefaultAccessTokenTTLSeconds) * time.Second
	}
	return &JWTIssuer{
		keys:     km,
		issuer:   cfg.BaseURL,
		audience: cfg.JWTAudience,
		ttl:      ttl,
	}, nil
}

// IssueInput is the per-call payload for IssueAccessToken. Caller
// supplies the user identity; the issuer fills in iat/exp/iss/aud/jti.
type IssueInput struct {
	UserId          string
	Email           string
	Name            string
	GivenName       string
	FamilyName      string
	Role            string
	Internal        bool
	Partitions      map[string]string
	SessionId       string
	RevocationEpoch int64
	// Class identifies the credential family this token is being
	// minted for. Defaults to ClassUser when empty -- existing
	// magic-link / OAuth-refresh mint sites don't need to set this
	// explicitly; node-token mints (IssueNodeAccessToken) stamp
	// ClassNode + the node id / type fields below.
	Class    string
	NodeId   string
	NodeType string
	// TTLOverride is the per-call access-token lifetime. When > 0,
	// it replaces the issuer's boot-time default for THIS issuance
	// only. The HTTP handlers read the runtime-tunable value from
	// ClusterSettings (LiveTokenSettings.AccessTokenTTL) and pass
	// it through here so admin-edited TTLs apply on the next mint
	// without an identity restart. 0 = use the issuer default.
	TTLOverride time.Duration
}

// IssueAccessToken signs a fresh JWT for the given input. Returns the
// signed compact-form string plus the absolute expiry time so the
// caller can stamp the right value into v1:identity:authSession.
func (j *JWTIssuer) IssueAccessToken(in IssueInput, now time.Time) (string, time.Time, error) {
	if auth.IsRoleTestUser(in.UserId) {
		return "", time.Time{}, errors.New("identity: test personas cannot acquire login credentials")
	}
	if in.UserId == "" {
		return "", time.Time{}, errors.New("identity: IssueInput.UserId required")
	}
	mat := j.keys.Current()
	if mat == nil {
		return "", time.Time{}, errors.New("identity: no current signing key (was KeyManager.Load() called?)")
	}
	ttl := j.ttl
	if in.TTLOverride > 0 {
		ttl = in.TTLOverride
	}
	expiresAt := now.Add(ttl)

	jti, err := newJTI()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: generate jti: %w", err)
	}

	// Normalize the class. Empty / "user" both serialize to the
	// omit-empty case, which keeps existing tokens unchanged. Node
	// tokens carry "node" explicitly + the bound nodeId / nodeType.
	class := strings.TrimSpace(in.Class)
	if class == ClassUser {
		class = ""
	}
	if class == ClassAssistant {
		// It has to name its connection, and IssueInput does not.
		return "", time.Time{}, errors.New("identity: an assistant's token is made by IssueAssistantAccessToken only")
	}
	claims := AccessTokenClaims{
		Email:           in.Email,
		Name:            in.Name,
		GivenName:       in.GivenName,
		FamilyName:      in.FamilyName,
		Role:            in.Role,
		Internal:        in.Internal,
		Partitions:      in.Partitions,
		SessionId:       in.SessionId,
		RevocationEpoch: in.RevocationEpoch,
		Class:           class,
		NodeId:          in.NodeId,
		NodeType:        in.NodeType,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    j.issuer,
			Subject:   in.UserId,
			Audience:  jwt.ClaimStrings{j.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = mat.KID

	signed, err := tok.SignedString(mat.Private)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: sign access token: %w", err)
	}
	return signed, expiresAt, nil
}

// VerifyAccessToken parses and validates a signed access token against
// the issuer's KeyManager. Returns the claims on success.
//
// Strict checks: signature with the kid'd key, iss match, the aud of the
// token's class (CheckAudience), exp/nbf bounds, EdDSA algorithm only
// (downgrade-attack-proof).
func (j *JWTIssuer) VerifyAccessToken(raw string, now time.Time) (*AccessTokenClaims, error) {
	parsed, err := jwt.ParseWithClaims(raw, &AccessTokenClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method %v (expected EdDSA)", t.Method.Alg())
		}
		kidIface, ok := t.Header["kid"]
		if !ok {
			return nil, errors.New("missing kid header")
		}
		kid, ok := kidIface.(string)
		if !ok {
			return nil, errors.New("kid header is not a string")
		}
		// Try current then previous (overlap window).
		if cur := j.keys.Current(); cur != nil && cur.KID == kid {
			return ed25519.PublicKey(cur.Public), nil
		}
		if prev := j.keys.Previous(); prev != nil && prev.KID == kid {
			return ed25519.PublicKey(prev.Public), nil
		}
		return nil, fmt.Errorf("unknown kid %q", kid)
	},
		jwt.WithIssuer(j.issuer),
		jwt.WithAudience(j.audience, AssistantAudience(j.audience)),
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil {
		return nil, err
	}
	if !parsed.Valid {
		return nil, errors.New("token marked invalid by parser")
	}
	claims, ok := parsed.Claims.(*AccessTokenClaims)
	if !ok {
		return nil, errors.New("unexpected claims type")
	}
	if err := CheckAudience(claims.Class, claims.Audience, j.audience); err != nil {
		return nil, err
	}
	return claims, nil
}

// NodeIssueInput is the per-call payload for IssueNodeAccessToken.
// Node tokens authenticate cluster-internal binaries on
// NodeService.Stream and carry no human-directory fields.
//
// Subject (the JWT `sub` claim) is the v1:identity:identity row id
// of the node_token credential -- NOT a v1:identity:user.id. The
// NodeService interceptor reads the bound NodeId / NodeType from
// the class-specific claims (NOT from sub).
//
// TTL: defaults to identity.DefaultNodeTokenTTLSeconds when zero.
// There's no refresh-token path for node tokens; ops rotates them
// out-of-band by minting a fresh one and restarting the target
// binary with the new MEMQL_NODE_TOKEN.
type NodeIssueInput struct {
	// IdentityId is the v1:identity:identity row carrying the
	// node_token credential. Used as the JWT subject so admin
	// tooling can correlate the token back to its credential row
	// for revoke / rotate.
	IdentityId string
	// NodeId is the v1:cluster:node row id the token binds to.
	// Stamped onto the `node_id` claim; the NodeService interceptor
	// cross-checks NodeHello.NodeId against it.
	NodeId string
	// NodeType is the build-tag-derived role (for example "bff"). Stamped onto
	// the `node_type` claim; cross-checked against NodeHello.NodeType.
	NodeType string
	// TTLOverride is the per-call lifetime. Zero falls back to
	// DefaultNodeTokenTTLSeconds.
	TTLOverride time.Duration
}

// IssueNodeAccessToken mints a class="node" JWT bound to the given
// v1:identity:identity row + v1:cluster:node id + node type. Same
// signing-key material as the user-token path -- the verifier
// validates both with the same JWKS-published EdDSA key.
func (j *JWTIssuer) IssueNodeAccessToken(in NodeIssueInput, now time.Time) (string, time.Time, error) {
	if strings.TrimSpace(in.IdentityId) == "" {
		return "", time.Time{}, errors.New("identity: NodeIssueInput.IdentityId required")
	}
	if strings.TrimSpace(in.NodeId) == "" {
		return "", time.Time{}, errors.New("identity: NodeIssueInput.NodeId required")
	}
	if strings.TrimSpace(in.NodeType) == "" {
		return "", time.Time{}, errors.New("identity: NodeIssueInput.NodeType required")
	}
	mat := j.keys.Current()
	if mat == nil {
		return "", time.Time{}, errors.New("identity: no current signing key (was KeyManager.Load() called?)")
	}
	ttl := in.TTLOverride
	if ttl <= 0 {
		ttl = time.Duration(DefaultNodeTokenTTLSeconds) * time.Second
	}
	expiresAt := now.Add(ttl)
	jti, err := newJTI()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: generate jti: %w", err)
	}
	claims := AccessTokenClaims{
		Class:    ClassNode,
		NodeId:   in.NodeId,
		NodeType: in.NodeType,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    j.issuer,
			Subject:   in.IdentityId,
			Audience:  jwt.ClaimStrings{j.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = mat.KID
	signed, err := tok.SignedString(mat.Private)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: sign node access token: %w", err)
	}
	return signed, expiresAt, nil
}

// ServiceAccountIssueInput is the per-call payload for
// IssueServiceAccountAccessToken (#691). The token
// authenticates a machine identity (the in-cluster deploy gate / automation)
// on MemqlService.Stream via the existing JWKS verifier; the service-account
// interceptor pins the surface to a read/query message set.
type ServiceAccountIssueInput struct {
	// Subject is the JWT `sub` -- a stable machine-principal id (e.g.
	// "system:deploy-gate"). Unlike a node token's this is NOT required
	// to be a persisted v1:identity:identity row: the verify path is DB-free
	// (JWKS only), and the token is short-lived + rotatable, so revoke = expiry
	// / signing-key rotation. Audit attributes traffic by this subject + label.
	Subject string
	// Label is an operator-chosen instance label (e.g. "deploy-gate-staging")
	// stamped onto the NodeId claim slot for audit attribution.
	Label string
	// TTLOverride is the per-call lifetime. Zero falls back to
	// DefaultServiceAccountTokenTTLSeconds (short by design).
	TTLOverride time.Duration
	// OverAtEpoch is the claim of that name, for an app's run. Zero is none.
	OverAtEpoch int64
}

// IssueAppSessionAccessToken mints a class="app_session" JWT for a delegated
// app run's back-channel (memql#4857). Same shape as the service-account
// mint below and deliberately sharing its body -- the ONLY difference is the
// class claim, and two copies of this would drift on the next field added.
//
// The class carries three narrowings on its own: the pin on what its stream may
// send, the end of that stream with the token, and the refusal of every change of
// who may do what. The caller is responsible for the others (the named user must
// exist and be active, the TTL is capped, the session id is the label); see
// mintAppSessionCredential (http/node_bootstrap.go).
func (j *JWTIssuer) IssueAppSessionAccessToken(in ServiceAccountIssueInput, now time.Time) (string, time.Time, error) {
	return j.issueLabelledAccessToken(ClassAppSession, in, now)
}

// IssueServiceAccountAccessToken mints a class="service_account" JWT for a
// machine principal (#691). The per-node JWKS verifier on the BFF/mesh admits
// it with no DB lookup; the service-account interceptor pins it to the
// read/query surface. Short-lived, and there is no refresh path: whoever goes on
// mints another one and opens a new stream with it.
func (j *JWTIssuer) IssueServiceAccountAccessToken(in ServiceAccountIssueInput, now time.Time) (string, time.Time, error) {
	return j.issueLabelledAccessToken(ClassServiceAccount, in, now)
}

// issueLabelledAccessToken is the body both labelled machine mints share.
// `class` is the only thing that varies between them.
func (j *JWTIssuer) issueLabelledAccessToken(class string, in ServiceAccountIssueInput, now time.Time) (string, time.Time, error) {
	if auth.IsRoleTestUser(in.Subject) {
		return "", time.Time{}, errors.New("identity: test personas cannot acquire login credentials")
	}
	if strings.TrimSpace(in.Subject) == "" {
		return "", time.Time{}, errors.New("identity: ServiceAccountIssueInput.Subject required")
	}
	if strings.TrimSpace(in.Label) == "" {
		return "", time.Time{}, errors.New("identity: ServiceAccountIssueInput.Label required")
	}
	mat := j.keys.Current()
	if mat == nil {
		return "", time.Time{}, errors.New("identity: no current signing key (was KeyManager.Load() called?)")
	}
	ttl := in.TTLOverride
	if ttl <= 0 {
		ttl = time.Duration(DefaultServiceAccountTokenTTLSeconds) * time.Second
	}
	expiresAt := now.Add(ttl)
	jti, err := newJTI()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: generate jti: %w", err)
	}
	// Reuse the NodeId claim slot for the label (the badge grant does the
	// same); the verifier reads it without interpretation and
	// the interceptor uses it for audit logging.
	claims := AccessTokenClaims{
		Class:       class,
		NodeId:      in.Label,
		OverAtEpoch: in.OverAtEpoch,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    j.issuer,
			Subject:   in.Subject,
			Audience:  jwt.ClaimStrings{j.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = mat.KID
	signed, err := tok.SignedString(mat.Private)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: sign service-account access token: %w", err)
	}
	return signed, expiresAt, nil
}

// BadgeGrantIssueInput is the per-call payload for
// IssueBadgeGrantToken (memql#2513): the short-lived shared-terminal
// operator grant minted by POST /auth/badge/grant.
type BadgeGrantIssueInput struct {
	// UserId is the OPERATOR's v1:identity:user id (the badge row's
	// owner). Becomes the JWT sub, and therefore actor.userId for
	// every write during the operator's window.
	UserId string
	// RoleCeiling is the terminal's own role at grant time. The
	// identity resolver clamps the operator's row-resolved role to at
	// most this value, so the grant is attribution-grade: it never
	// elevates the terminal's privileges. Required, and never a role that
	// stands as high as the owner: such a role limits nobody
	// (auth.UsableBadgeCeiling), so no grant is minted with it.
	RoleCeiling string
	// BadgeIdentityId is the v1:identity:identity row id of the badge
	// that authorized this grant, stamped onto the NodeId claim slot
	// for audit attribution (the same slot-reuse convention the
	// service-account path follows).
	BadgeIdentityId string
	// TTLOverride is the per-call lifetime. Zero falls back to
	// DefaultBadgeGrantTTLSeconds (short by design -- the grant covers
	// one operator window, renewed by instant re-tap).
	TTLOverride time.Duration
}

// IssueBadgeGrantToken mints a class="badge" JWT for a shared-terminal
// operator window (memql#2513). Verifies on every node via the
// standard JWKS path -- no DB lookup -- so bff/gRPC/WS all resolve
// actor.userId to the operator with zero engine changes. There is no
// refresh path: renewal is a fresh badge tap.
func (j *JWTIssuer) IssueBadgeGrantToken(in BadgeGrantIssueInput, now time.Time) (string, time.Time, error) {
	if auth.IsRoleTestUser(in.UserId) {
		return "", time.Time{}, errors.New("identity: test personas cannot acquire login credentials")
	}
	if strings.TrimSpace(in.UserId) == "" {
		return "", time.Time{}, errors.New("identity: BadgeGrantIssueInput.UserId required")
	}
	if strings.TrimSpace(in.RoleCeiling) == "" {
		return "", time.Time{}, errors.New("identity: BadgeGrantIssueInput.RoleCeiling required")
	}
	// A role that this node does not know is not refused here: every node that
	// reads the grant asks for itself (auth.UsableBadgeCeiling).
	if auth.NoTerminalLends(auth.Role(in.RoleCeiling)) {
		return "", time.Time{}, errors.New("identity: BadgeGrantIssueInput.RoleCeiling must stand below the owner")
	}
	mat := j.keys.Current()
	if mat == nil {
		return "", time.Time{}, errors.New("identity: no current signing key (was KeyManager.Load() called?)")
	}
	ttl := in.TTLOverride
	if ttl <= 0 {
		ttl = time.Duration(DefaultBadgeGrantTTLSeconds) * time.Second
	}
	expiresAt := now.Add(ttl)
	jti, err := newJTI()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: generate jti: %w", err)
	}
	claims := AccessTokenClaims{
		Class:       ClassBadge,
		NodeId:      strings.TrimSpace(in.BadgeIdentityId),
		RoleCeiling: strings.TrimSpace(in.RoleCeiling),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    j.issuer,
			Subject:   strings.TrimSpace(in.UserId),
			Audience:  jwt.ClaimStrings{j.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = mat.KID
	signed, err := tok.SignedString(mat.Private)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: sign badge grant token: %w", err)
	}
	return signed, expiresAt, nil
}

// AssistantIssueInput is the per-call payload for IssueAssistantAccessToken.
type AssistantIssueInput struct {
	// UserId, Email, Name and Role are those of the person who connected the
	// assistant. UserId becomes the JWT sub. Required: UserId.
	UserId, Email, Name, Role string
	// SessionId is the session of the connection. Required: without it the
	// token would name nothing that could be ended.
	SessionId string
	// RevocationEpoch is the person's counter at issue time, as in IssueInput.
	RevocationEpoch int64
	// Door is the one address that honours the token, Assistant the label the
	// instance's settings give the assistant, and Account the id of the one
	// account the connection works in. All three required.
	Door, Assistant, Account string
	// AccountName is that account's name, to show to a person.
	AccountName string
	// TTLOverride is this token's lifetime, as in IssueInput. 0 = use the
	// issuer default.
	TTLOverride time.Duration
}

// IssueAssistantAccessToken mints a class="assistant" JWT for one connection
// of a named assistant. It is signed with the same key as a person's own
// access token, for the same issuer, and lives as long. Its audience is its own
// (AssistantAudience).
func (j *JWTIssuer) IssueAssistantAccessToken(in AssistantIssueInput, now time.Time) (string, time.Time, error) {
	if auth.IsRoleTestUser(in.UserId) {
		return "", time.Time{}, errors.New("identity: test personas cannot acquire login credentials")
	}
	if strings.TrimSpace(in.UserId) == "" {
		return "", time.Time{}, errors.New("identity: AssistantIssueInput.UserId required")
	}
	if strings.TrimSpace(in.SessionId) == "" {
		return "", time.Time{}, errors.New("identity: AssistantIssueInput.SessionId required")
	}
	if strings.TrimSpace(in.Door) == "" {
		return "", time.Time{}, errors.New("identity: AssistantIssueInput.Door required")
	}
	if strings.TrimSpace(in.Assistant) == "" {
		return "", time.Time{}, errors.New("identity: AssistantIssueInput.Assistant required")
	}
	if strings.TrimSpace(in.Account) == "" {
		return "", time.Time{}, errors.New("identity: AssistantIssueInput.Account required")
	}
	mat := j.keys.Current()
	if mat == nil {
		return "", time.Time{}, errors.New("identity: no current signing key (was KeyManager.Load() called?)")
	}
	ttl := j.ttl
	if in.TTLOverride > 0 {
		ttl = in.TTLOverride
	}
	expiresAt := now.Add(ttl)
	jti, err := newJTI()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: generate jti: %w", err)
	}
	claims := AccessTokenClaims{
		Class:           ClassAssistant,
		Email:           in.Email,
		Name:            in.Name,
		Role:            in.Role,
		SessionId:       in.SessionId,
		RevocationEpoch: in.RevocationEpoch,
		Door:            in.Door,
		Assistant:       in.Assistant,
		Account:         in.Account,
		AccountName:     in.AccountName,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    j.issuer,
			Subject:   in.UserId,
			Audience:  jwt.ClaimStrings{AssistantAudience(j.audience)},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = mat.KID
	signed, err := tok.SignedString(mat.Private)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("identity: sign assistant access token: %w", err)
	}
	return signed, expiresAt, nil
}

// newJTI returns a 128-bit random hex id suitable for the JWT `jti`
// claim.
func newJTI() (string, error) {
	const jtiBytes = 16
	buf := make([]byte, jtiBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", buf), nil
}
