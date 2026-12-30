package webauthn

// The WebAuthn LOGIN ceremony (memql#3407) -- the half that turns a
// signature into "this is user X".
//
// It shares the relying party and the challenge store with registration
// rather than configuring its own: a login verified against a different
// RP id or origin than the one the credential was minted under would
// either fail every assertion or, worse, accept assertions scoped
// somewhere else. The one thing it does NOT share is the ceremony tag,
// so a registration challenge cannot be redeemed as a login assertion
// (see ChallengeStore.Take).
//
// The ceremony is USERNAMELESS: allowCredentials is empty, because no
// email has been typed when the button is pressed. That works only
// because registration mints residentKey=required credentials -- the
// authenticator holds the user handle itself and hands it back with the
// assertion. Which row that assertion belongs to is resolved by
// credential id alone, which is why registration refuses a duplicate one
// cluster-wide.
//
// What this file deliberately does NOT do: mint anything. It verifies a
// signature and reports which credential produced it. The auth code, the
// OAuth callback and the audit trail are the handler's business
// (component/identity/http/webauthn_login.go), the same split
// registration uses.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
)

// CeremonyLogin tags the challenge of a sign-in. A touch for anything else has a tag
// of its own (OAuthContext.ceremony).
const CeremonyLogin = "login"

var (
	// ErrCredentialUnknown is returned when the asserted credential id
	// matches no row. Deliberately does not distinguish "never
	// registered" from "registered elsewhere": the credential id is
	// public, so a caller who could tell the two apart would have an
	// oracle for whether an authenticator is enrolled on this cluster.
	ErrCredentialUnknown = errors.New("webauthn: no passkey matches the asserted credential")

	// ErrCredentialRevoked is separated from Unknown because the row
	// exists and the operator action that produced it was deliberate --
	// an audit trail that says "revoked" is worth more than one that
	// says "unknown", and the client-facing message collapses them
	// anyway.
	ErrCredentialRevoked = errors.New("webauthn: this passkey has been revoked")

	// ErrCredentialUnread is returned when the row of the asserted
	// credential could not be read. It says nothing of the passkey: the
	// same touch may be accepted at the next try.
	ErrCredentialUnread = errors.New("webauthn: credential lookup failed")

	// ErrSignCountRegression is the spec's cloned-authenticator signal:
	// the counter in this assertion is not greater than the one stored
	// from the last one. A credential's counter only ever moves forward
	// on a genuine authenticator, so a repeat or a decrease means at
	// least two copies of the private key are in use.
	//
	// A counter that is zero on BOTH sides is NOT this: most synced
	// passkeys never implement counters and report 0 forever,
	// so "0 again" is the normal state of a healthy passkey rather than
	// evidence of anything. That distinction lives in go-webauthn's
	// Authenticator.UpdateCounter, which raises CloneWarning only when
	// the new count is <= the stored one AND they are not both zero.
	ErrSignCountRegression = errors.New("webauthn: authenticator signature counter went backwards (possible cloned authenticator)")
)

// OAuthContext is the relying-party context a login challenge carries so
// the assertion can end in the SAME auth code a magic-link click
// produces.
//
// The first five fields are exactly the ones IssueMagicLink stamps onto a
// magic-link row's oauthCtx (component/identity/magiclink/issuer.go).
// Carrying the identical set is the entire point of the design: what
// reaches /oauth/token is an auth code, and no client can tell which
// factor minted it. The others are for what no magic link serves.
type OAuthContext struct {
	// ClientId is the registered OAuth client the code is minted for.
	ClientId string

	// RedirectURI is that client's callback. Validated against the
	// client's registration BEFORE the challenge is minted -- see the
	// handler -- so a challenge in flight can only ever deliver to a
	// place the operator already approved.
	RedirectURI string

	// State is the client's opaque CSRF value, echoed back on the
	// callback untouched.
	State string

	// CodeChallenge / CodeChallengeMethod are the PKCE binding
	// (RFC 7636). Stamped onto the auth code so /oauth/token demands the
	// matching verifier, exactly as it does for a magic-link code.
	CodeChallenge       string
	CodeChallengeMethod string

	// Resource is the address an assistant asked to work at (RFC 8707). Only
	// an assistant's challenge holds one, and its code is good for no other.
	Resource string `json:",omitempty"`

	// Purpose names what the touch is for when it is no sign-in and no approval.
	// A challenge that holds one names no client and ends in no code.
	Purpose string `json:",omitempty"`

	// Request is the one request that the touch answers, by the id of its row,
	// when the purpose is to answer one. It is here from begin, so that nothing
	// said at finish can have the touch answer another.
	Request string `json:",omitempty"`
}

// ceremony is the tag of a touch's challenge. A touch has the tag of a kind when it holds
// that kind's fields and nothing else, and any other touch has a tag that is no kind's.
//
// Nodes of two releases share the challenges while an instance is updated. A sign-in is
// kept in the one form that they all read, so any of them finishes it. A node leaves out
// a field that it does not know. Where the rest is of a kind, that kind's tag is not the
// challenge's, and the node finds nothing to finish. Touches of no kind share one tag, so
// a new field that comes into use needs a kind of its own here.
func (o OAuthContext) ceremony() string {
	signIn := OAuthContext{ClientId: o.ClientId, RedirectURI: o.RedirectURI, State: o.State,
		CodeChallenge: o.CodeChallenge, CodeChallengeMethod: o.CodeChallengeMethod}
	approval := signIn
	approval.Resource = o.Resource
	switch o {
	case signIn:
		return CeremonyLogin
	case approval:
		return "approval"
	case OAuthContext{Purpose: o.Purpose}:
		return "purpose:" + o.Purpose
	case OAuthContext{Purpose: o.Purpose, Request: o.Request}:
		return "request:" + o.Purpose
	}
	return "other"
}

// HasClient reports whether a relying party is in scope for this
// ceremony.
func (o OAuthContext) HasClient() bool {
	return strings.TrimSpace(o.ClientId) != "" && strings.TrimSpace(o.RedirectURI) != ""
}

// LoginChallenge is what /auth/webauthn/login/begin returns: the
// browser-ready request options plus the opaque handle the finish step
// must present.
type LoginChallenge struct {
	// ChallengeId is the handle for the stored challenge.
	ChallengeId string

	// ExpiresAt is when the stored challenge stops being redeemable.
	ExpiresAt time.Time

	// Options is the PublicKeyCredentialRequestOptions payload, ready to
	// be JSON-encoded and handed to navigator.credentials.get().
	Options *protocol.CredentialAssertion
}

// AssertedLogin is the verified outcome of a login ceremony.
type AssertedLogin struct {
	// Row is the passkey identity the assertion resolved to, as stored
	// BEFORE this ceremony. The caller needs the whole row rather than
	// just the ids because re-stamping the credential is a wholesale
	// merge (partial nested updates are unsupported), and every field it
	// does not change has to be re-passed from here rather than
	// re-derived from the assertion.
	Row Row

	// SignCount is the counter to persist: the assertion's value.
	SignCount uint32

	// BackupState is the BS flag as of THIS assertion. It legitimately
	// changes over a credential's life (the user turned on passkey
	// sync), so it is re-stamped. Its sibling BackupEligible is immutable
	// by spec and is deliberately absent here -- the library already
	// refuses an assertion whose BE flag disagrees with the stored row,
	// so there is nothing to re-stamp and offering the field would
	// invite overwriting it.
	BackupState bool

	// OAuth is the relying-party context the challenge was minted with.
	OAuth OAuthContext

	// Origin is the page the assertion was made on: the origin the browser
	// wrote into the client data and the authenticator signed over, in the
	// spelling this relying party was configured with. It is one of the
	// ceremony's accepted origins by the time it is set, and it is the one
	// statement about the asking page that a caller cannot write for itself;
	// the request's Origin header is whatever the sender typed.
	//
	// Empty only if the verified origin matched no configured one, which the
	// verification above it makes unreachable. A caller treats empty as no
	// page at all.
	Origin string
}

// CredentialResolver resolves a base64url credential id to its stored
// row, or (nil, nil) when nothing matches.
//
// A function rather than a *Store so the ceremony keeps no storage
// dependency, which is what lets the ceremony tests drive the real
// verifier against an in-memory row set.
type CredentialResolver func(credentialId string) (*Row, error)

// BeginLogin mints a discoverable-credential challenge.
//
// allowCredentials is EMPTY, and that is the acceptance criterion rather
// than an omission: nobody has typed an email, so there is no user whose
// credential ids we could list. The browser asks the platform which
// discoverable credentials it holds for this RP id and lets the user
// pick. userVerification=required is stated at the call site as well as
// in the RP config, because a discoverable assertion with no user
// gesture proves possession of a device and nothing about who is
// holding it.
func (c *Ceremony) BeginLogin(oauth OAuthContext) (*LoginChallenge, error) {
	return c.beginAssertion(ChallengeEntry{Ceremony: oauth.ceremony(), OAuth: oauth})
}

func (c *Ceremony) beginAssertion(entry ChallengeEntry) (*LoginChallenge, error) {
	if c == nil || c.rp == nil {
		return nil, errors.New("webauthn: ceremony not configured")
	}
	assertion, session, err := c.rp.BeginDiscoverableLogin(
		gowebauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin login: %w", err)
	}
	// The library builds a discoverable session with no allowed
	// credentials; assert it rather than trust it, because an
	// allowCredentials list leaking in here would quietly turn the
	// ceremony back into a username-first one.
	if len(session.AllowedCredentialIDs) != 0 || len(assertion.Response.AllowedCredentials) != 0 {
		return nil, errors.New("webauthn: discoverable login produced a non-empty allowCredentials list")
	}
	entry.Session = session
	challengeId, expiresAt, err := c.challenges.put(entry)
	if err != nil {
		return nil, err
	}
	return &LoginChallenge{
		ChallengeId: challengeId,
		ExpiresAt:   expiresAt,
		Options:     assertion,
	}, nil
}

// FinishLogin consumes the challenge and verifies the assertion against
// the credential it names.
//
// The challenge is consumed whatever the outcome (ChallengeStore.Take),
// so a captured assertion has nothing left to replay against.
//
// Order matters here. The credential is resolved from the PARSED
// response before the library is asked to validate, rather than inside
// go-webauthn's DiscoverableUserHandler callback, for one reason: the
// callback's errors come back wrapped in a generic protocol.ErrBadRequest,
// and "this credential was revoked" and "this signature is forged" are
// not the same event to an operator reading the audit trail.
func (c *Ceremony) FinishLogin(challengeId string, body io.Reader, resolve CredentialResolver) (*AssertedLogin, error) {
	if c == nil || c.rp == nil {
		return nil, errors.New("webauthn: ceremony not configured")
	}
	if resolve == nil {
		return nil, errors.New("webauthn: FinishLogin requires a credential resolver")
	}
	entry, err := c.challenges.take(challengeId, func(e *ChallengeEntry) string { return e.OAuth.ceremony() })
	if err != nil {
		return nil, err
	}
	return c.verifyAssertion(entry, body, resolve)
}

func (c *Ceremony) verifyAssertion(entry *ChallengeEntry, body io.Reader, resolve CredentialResolver) (*AssertedLogin, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return nil, fmt.Errorf("webauthn: assertion response rejected: %w", err)
	}

	credentialId := base64.RawURLEncoding.EncodeToString(parsed.RawID)
	row, err := resolve(credentialId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentialUnread, err)
	}
	if row == nil {
		return nil, ErrCredentialUnknown
	}
	stored, err := ToWebAuthnCredential(*row)
	if err != nil {
		return nil, err
	}

	// The user projection carries EXACTLY the one credential the
	// assertion named. The library re-checks that the response's user
	// handle equals this user's WebAuthnID, which is what binds the
	// signature to the account rather than merely to a key: a row whose
	// userId had been re-pointed at another person would fail here
	// instead of logging the attacker in as them.
	user := &User{Id: row.UserId, Credentials: []gowebauthn.Credential{stored}}
	// Bootstrap supplies a bare id to the authenticator; graph persistence
	// resolves user references to canonical ids. Preserve the authenticator's
	// exact handle only when it names the SAME user in either representation.
	// Never strip arbitrary concept prefixes or change the returned row owner.
	const userPrefix = "v1:identity:user:"
	handle := string(parsed.Response.UserHandle)
	bareHandle := strings.TrimPrefix(handle, userPrefix)
	if bareHandle != "" && !strings.Contains(bareHandle, ":") && bareHandle == strings.TrimPrefix(row.UserId, userPrefix) {
		user.Id = handle
	}
	verifier := c.rp
	verified, err := verifier.ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (gowebauthn.User, error) { return user, nil },
		*entry.Session,
		parsed,
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: assertion verification failed: %w", err)
	}
	// Whether THIS ceremony verified the user is a property of its
	// authenticator data, never of verified.Flags: that is the credential
	// RECORD after the §7.2 update, whose UserVerified is the spec's
	// uvInitialized. Since go-webauthn 0.18.2 it advances only under
	// WithLoginAuthorizeUVInitialization, and ToWebAuthnCredential never
	// restores it, so reading it here refused every passkey login.
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		return nil, ErrUserVerification
	}
	if !row.Active {
		if verified.Authenticator.CloneWarning {
			return nil, ErrCredentialRevoked
		}
		return nil, &EndedPasskeyError{Row: *row, OAuth: entry.OAuth}
	}
	if verified.Authenticator.CloneWarning {
		return nil, ErrSignCountRegression
	}
	return &AssertedLogin{
		Row:         *row,
		SignCount:   verified.Authenticator.SignCount,
		BackupState: verified.Flags.BackupState,
		OAuth:       entry.OAuth,
		Origin:      configuredOrigin(verifier.Config.RPOrigins, parsed.Response.CollectedClientData.Origin),
	}, nil
}

// EndedPasskeyError is ErrCredentialRevoked for a passkey that has shown by its signature that
// it is the one of the row. It signs nobody in. The caller may tell its holder why, where they
// may know that.
type EndedPasskeyError struct {
	Row   Row
	OAuth OAuthContext
}

func (e *EndedPasskeyError) Error() string { return ErrCredentialRevoked.Error() }
func (e *EndedPasskeyError) Unwrap() error { return ErrCredentialRevoked }

// configuredOrigin is the entry of configured that signed names, or "" when
// none does. The library that verified the assertion compares origins without
// regard to case; returning the configured spelling means nothing after this
// has to.
func configuredOrigin(configured []string, signed string) string {
	fq, err := protocol.FullyQualifiedOrigin(signed)
	if err != nil {
		return ""
	}
	for _, origin := range configured {
		if strings.EqualFold(fq, origin) {
			return origin
		}
	}
	return ""
}
