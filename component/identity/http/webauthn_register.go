package http

// POST /auth/webauthn/register/begin
// POST /auth/webauthn/register/finish
//
// The WebAuthn passkey REGISTRATION ceremony (memql#3406). Login is
// memql#3407 and enrolment authorization is memql#3408; this pair
// assumes an already-authenticated session as the registration
// authority, which is what lets it ship and be tested independently.
//
// HTTP rather than gRPC, and pre-approved as such under the identity
// service's documented exception: WebAuthn is a browser API. The
// ceremony is navigator.credentials.create() running inside the page,
// and the bytes it produces have to reach a server the browser can post
// to. There is no gRPC form of "the user touched their security key".
//
// Follows the other credential routes' conventions throughout: HTTPS required
// (the ceremony carries an authenticated session bearer), per-IP rate limiting,
// SourceIP on every audit event, and errors that name a code the client can
// branch on.
//
// The two properties this file is really enforcing:
//
//  1. THE RP ID COMES FROM CONFIGURATION. webauthn.RelyingParty derives
//     it from MEMQL_IDENTITY_BASE_URL. Deriving it from r.Host would
//     scope minted credentials to whatever name the request arrived
//     under, which an attacker who can reach the service influences.
//  2. THE CREDENTIAL ID IS UNIQUE. A registration whose credential id
//     already exists is refused rather than shadowing the existing row,
//     because the login ceremony resolves a discoverable assertion
//     through that id alone -- two rows sharing one would make which
//     account you land in a matter of row order.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// AuthSchemeEnrolment is the Authorization scheme a single-use enrolment
// token presents itself under (memql#3408): `Authorization: Enrolment
// mql_enr_<...>`.
//
// Deliberately a scheme of its own on the Authorization header --
// the credential IS the authorization, so it travels where a bearer travels
// rather than being smuggled in a body field or a query parameter that a
// proxy would log. It is admitted on THESE TWO ROUTES ONLY; every other
// surface in the service authenticates with a Bearer JWT and does not know
// this scheme exists.
const AuthSchemeEnrolment = "Enrolment"

// envPasskeyRegisterPerHour tunes the per-IP registration-attempt rate
// limit. Registration is a rare, deliberate act -- a handful per user
// per lifetime -- so the default is tight compared with the badge
// grant's 240/h; what the limiter blunts here is a script hammering
// begin to churn challenges.
const envPasskeyRegisterPerHour = "MEMQL_IDENTITY_PASSKEY_REGISTER_PER_HOUR"

const defaultPasskeyRegisterPerHour = 60

// maxPasskeyRegisterBody bounds the finish payload. An attestation
// object with a large certificate chain is a few KB; 64 KB is generous
// and still refuses a body meant to exhaust the parser.
const maxPasskeyRegisterBody = 64 * 1024

// defaultPasskeyLabelPrefix is what an unlabelled credential is called.
// Suffixed with the tail of its credential id so a user who enrols two
// authenticators without naming either can still tell the rows apart in
// the management list (memql#3409).
const defaultPasskeyLabelPrefix = "Passkey "

// maxPasskeyLabel bounds a caller-supplied label.
const maxPasskeyLabel = 120

// WebAuthnRegisterBeginRequest is the JSON body for
// POST /auth/webauthn/register/begin. Everything in it is optional --
// the ceremony's inputs come from the authenticated session, not from
// the body -- but a client may name the credential up front so the
// label survives a page reload between the two steps.
type WebAuthnRegisterBeginRequest struct {
	Label string `json:"label,omitempty"`

	// ClientId names the client the enrolment is for, if the page has one. It
	// is read to refuse an assistant's (refusesAssistant), and for nothing else.
	ClientId string `json:"clientId,omitempty"`
}

// WebAuthnRegisterBeginResponse carries the browser-ready creation
// options plus the opaque challenge handle the finish step must present.
//
// CreationOptions marshals as {"publicKey": {...}}, which is exactly the
// argument navigator.credentials.create() takes, so a client passes it
// through untouched.
type WebAuthnRegisterBeginResponse struct {
	Success         bool                         `json:"success"`
	ChallengeId     string                       `json:"challengeId,omitempty"`
	ExpiresAt       string                       `json:"expiresAt,omitempty"`
	RelyingPartyId  string                       `json:"relyingPartyId,omitempty"`
	CreationOptions *protocol.CredentialCreation `json:"creationOptions,omitempty"`
	Error           string                       `json:"error,omitempty"`
	ErrorCode       string                       `json:"errorCode,omitempty"`
	ErrorId         string                       `json:"errorId,omitempty"` // the reference of the failure's log line
}

// WebAuthnRegisterFinishRequest is the JSON body for
// POST /auth/webauthn/register/finish. Credential is the raw
// PublicKeyCredential the browser produced, forwarded verbatim -- it is
// parsed by the WebAuthn library rather than by this package, so it
// stays a RawMessage the whole way through.
type WebAuthnRegisterFinishRequest struct {
	ChallengeId string          `json:"challengeId"`
	Label       string          `json:"label,omitempty"`
	ClientId    string          `json:"clientId,omitempty"` // as on the begin request
	Credential  json.RawMessage `json:"credential"`
}

// WebAuthnRegisterFinishResponse reports the persisted credential. Label
// is the acceptance criterion's "created credential's label": the value
// the management surface will show, resolved server-side so a client
// that supplied none still learns what the row is called.
type WebAuthnRegisterFinishResponse struct {
	Success        bool     `json:"success"`
	IdentityId     string   `json:"identityId,omitempty"`
	Label          string   `json:"label,omitempty"`
	CredentialId   string   `json:"credentialId,omitempty"`
	AAGUID         string   `json:"aaguid,omitempty"`
	Transports     []string `json:"transports,omitempty"`
	BackupEligible bool     `json:"backupEligible,omitempty"`
	BackupState    bool     `json:"backupState,omitempty"`
	Error          string   `json:"error,omitempty"`
	ErrorCode      string   `json:"errorCode,omitempty"`
	ErrorId        string   `json:"errorId,omitempty"` // the reference of the failure's log line
}

// passkeyRegisterPerHour is the per-IP registration-attempt limit in force.
func passkeyRegisterPerHour() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(envPasskeyRegisterPerHour))); err == nil && n > 0 {
		return n
	}
	return defaultPasskeyRegisterPerHour
}

// passkeyLimiter returns this Server's per-IP registration limiter,
// built once on first use. Server-scoped for the same reason
// grantLimiter is: each Server (and each test) gets its own buckets.
func passkeyLimiter(s *Server) *abuse.IPRateLimiter {
	s.passkeyLimiterOnce.Do(func() {
		s.passkeyLimiter = abuse.NewIPRateLimiter(passkeyRegisterPerHour(), s.Logger)
	})
	return s.passkeyLimiter
}

// webauthnCeremony returns this Server's relying party, built once from
// s.Cfg.BaseURL.
//
// Built lazily rather than wired in app/ so the RP ID has exactly one
// source -- the same Config the rest of the identity service reads --
// and cannot drift from it via a separately-constructed instance. The
// error is cached alongside: a bad base URL is a boot-time
// misconfiguration, and retrying the derivation per request would only
// change how often it is logged.
func (s *Server) webauthnCeremony() (*webauthn.Ceremony, error) {
	s.webauthnCeremonyOnce.Do(func() {
		s.webauthnCeremonyValue, s.webauthnCeremonyErr = webauthn.New(webauthn.Config{
			BaseURL:          s.Cfg.BaseURL,
			UIOrigins:        s.passkeyUIOrigins(),
			ShellOrigin:      s.Cfg.ShellOrigin(),
			DisplayName:      s.Cfg.BrandName,
			ChallengeBackend: s.challengeBackend(),
		})
		if s.webauthnCeremonyErr != nil && s.Logger != nil {
			s.Logger.Warn("webauthn: relying party unavailable; passkey routes will refuse",
				"error", s.webauthnCeremonyErr.Error())
		}
	})
	return s.webauthnCeremonyValue, s.webauthnCeremonyErr
}

// webauthnCeremonyFor returns the relying party for THIS request: an account's
// reserved front door when the request arrived through one, and the cluster's
// otherwise (epic memql#5168, design G).
//
// # WHY THIS IS NOT "DERIVE THE RP ID FROM r.Host"
//
// That is the attack webauthnCeremony's own comment and
// webauthn.RelyingParty's doc both describe: a credential minted under an
// attacker-supplied Host is scoped to the attacker's domain, and the origin
// check then verifies the request against itself. Nothing here trusts the
// header. The Host is STRIPPED to a candidate reserved name and that name is
// looked up against a LIVE v1:platform:accountFrontDoor row -- a row that
// exists only after all three of the door's hosts pointed at this cluster and
// its certificate came back Ready. A name that does not resolve falls back to
// the cluster's own ceremony, which is exactly what an unrecognised Host got
// before doors existed.
//
// The RP id is the RESERVED NAME rather than the `id.` host, so one passkey
// works across a door's `id.` and `app.` hosts -- see
// webauthn.RelyingPartyForDoor.
func (s *Server) webauthnCeremonyFor(r *http.Request) (*webauthn.Ceremony, error) {
	doors := s.doors()
	if doors == nil || r == nil {
		return s.webauthnCeremony()
	}
	name, ok := doors.ReservedNameFor(r.Context(), r.Host)
	if !ok {
		return s.webauthnCeremony()
	}
	if cached, hit := s.doorCeremonies.Load(name); hit {
		c, _ := cached.(*webauthn.Ceremony)
		return c, nil
	}
	c, err := webauthn.NewForDoor(name, webauthn.Config{DisplayName: s.Cfg.BrandName, ChallengeBackend: s.challengeBackend()})
	if err != nil {
		// A DOOR WHOSE RELYING PARTY CANNOT BE BUILT MUST NOT FALL BACK to the
		// cluster's. The fallback would mint a credential scoped to
		// identity.<cluster-domain> for a person standing on their own
		// company's domain, and WebAuthn credentials cannot be re-scoped
		// afterwards -- so the passkey would be silently useless where it was
		// created, forever. Refusing is recoverable; a wrongly-scoped
		// credential is not.
		if s.Logger != nil {
			s.Logger.Warn("webauthn: relying party unavailable for an account front door; passkey routes will refuse there",
				"reservedName", name, "error", err.Error())
		}
		return nil, err
	}
	actual, _ := s.doorCeremonies.LoadOrStore(name, c)
	got, _ := actual.(*webauthn.Ceremony)
	return got, nil
}

func (s *Server) challengeBackend() webauthn.ChallengeBackend {
	if s.ChallengeBackend != nil {
		return s.ChallengeBackend
	}
	return webauthn.NewPostgresChallengeBackend(func() *sql.DB {
		if s.Store == nil || s.Store.DirectDB == nil {
			return nil
		}
		return s.Store.DirectDB()
	})
}

// handleWebAuthnRegisterBegin issues a registration challenge bound to
// the authenticated caller.
func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if token, ok := bootstrapToken(r); ok {
		s.handleBootstrapRegister(w, r, token, false)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if s.Store == nil || s.Issuer == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return
	}
	ctx := r.Context()
	sourceIP := clientIP(r)

	if allowed, retryAfter := passkeyLimiter(s).Allow(sourceIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many passkey registration attempts from this address")
		return
	}

	enroller, ok := s.requirePasskeyEnroller(w, r, "passkey_registration_challenge_denied", 0)
	if !ok {
		return
	}
	userId := enroller.UserId

	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		s.auditPasskey(r, "passkey_registration_challenge_denied", userId, "", identity.AuditOutcomeFailure, "relying_party_unavailable", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "webauthn_unconfigured", err.Error())
		return
	}

	var body WebAuthnRegisterBeginRequest
	if r.Body != nil {
		// Optional body; an empty one decodes to io.EOF, which is fine.
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyRegisterBody)).Decode(&body)
	}
	if s.refusesAssistant(r, body.ClientId) {
		s.writeCodedError(w, r, http.StatusBadRequest, "unauthorized_client", assistantNeedsPasskey)
		return
	}
	if enroller.Recovery != nil && !s.requireRecoveryOpen(w, r, enroller) {
		return
	}

	user := &webauthn.User{Id: userId, Name: userId, DisplayName: userId}
	if row, lookupErr := s.Store.LookupUserById(ctx, userId); lookupErr == nil && row != nil {
		if row.PrimaryEmail != "" {
			user.Name = row.PrimaryEmail
		}
		if row.DisplayName != "" {
			user.DisplayName = row.DisplayName
		}
	} else if lookupErr != nil {
		// Non-fatal: the directory fields are cosmetic (they are what the
		// browser shows in its credential sheet), and refusing an
		// enrolment over them would be a worse failure than a sheet that
		// says the user's id.
		s.logErr("webauthn: user lookup failed; falling back to userId", lookupErr)
	}

	// Exclusions. The read is self-scoped (userId==actor.userId), and the
	// identity HTTP surface stamps a SYSTEM actor, so the caller's actor
	// has to be put on the context explicitly or the query resolves
	// actor.userId to "" and returns nothing -- which would read as "no
	// exclusions" and silently let a user enrol the same authenticator
	// twice.
	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	existing, err := store.ListForSelf(auth.ContextWithUserActor(ctx, userId))
	if err != nil {
		s.auditPasskey(r, "passkey_registration_challenge_denied", userId, "", identity.AuditOutcomeFailure, "exclusion_lookup_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", err.Error())
		return
	}
	for _, row := range existing {
		if !row.Active {
			continue
		}
		cred, convErr := webauthn.ToWebAuthnCredential(row)
		if convErr != nil {
			s.logErr("webauthn: skipping unreadable stored credential in exclusion list", convErr)
			continue
		}
		user.Credentials = append(user.Credentials, cred)
	}

	challenge, err := ceremony.BeginRegistration(user)
	if err != nil {
		status, code := passkeyBeginErrorCode(err)
		s.auditPasskey(r, "passkey_registration_challenge_denied", userId, "", identity.AuditOutcomeFailure, code, nil)
		s.writeCodedError(w, r, status, code, passkeyErrorMessage(err), "error", err.Error())
		return
	}

	s.auditPasskey(r, "passkey_registration_challenge_issued", userId, "", identity.AuditOutcomeSuccess, "", map[string]any{
		"challengeExpiresAt": challenge.ExpiresAt.Format(time.RFC3339Nano),
		"excludedCount":      len(user.Credentials),
		"relyingPartyId":     ceremony.RPID(),
	})

	writeJSON(w, http.StatusOK, WebAuthnRegisterBeginResponse{
		Success:         true,
		ChallengeId:     challenge.ChallengeId,
		ExpiresAt:       challenge.ExpiresAt.Format(time.RFC3339Nano),
		RelyingPartyId:  ceremony.RPID(),
		CreationOptions: challenge.Options,
	})
}

// handleWebAuthnRegisterFinish verifies the attestation and persists the
// credential.
func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if token, ok := bootstrapToken(r); ok {
		s.handleBootstrapRegister(w, r, token, true)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if s.Store == nil || s.Issuer == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return
	}
	ctx := r.Context()
	sourceIP := clientIP(r)

	if allowed, retryAfter := passkeyLimiter(s).Allow(sourceIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many passkey registration attempts from this address")
		return
	}

	// A ceremony that began in time may end after the sign-in's five minutes, for as
	// long as its challenge lives (webauthnCeremonyFor leaves that at the default).
	enroller, ok := s.requirePasskeyEnroller(w, r, "passkey_registration_denied", webauthn.DefaultChallengeTTL)
	if !ok {
		return
	}
	userId := enroller.UserId
	person, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(ctx), userId)
	if err != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, "person_lookup_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "the person cannot be read", "error", err.Error())
		return
	}
	var body WebAuthnRegisterFinishRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyRegisterBody)).Decode(&body); err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if strings.TrimSpace(body.ChallengeId) == "" || len(body.Credential) == 0 {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "challengeId and credential are both required")
		return
	}
	// WHAT AUTHORIZES IT IS ASKED AGAIN, now that the person was read. The use of their recovery
	// key ends every session and link from before it (identity.Store.UseRecoveryKey), and so does
	// the first sign-in by a letter of somebody whom a link let in (identity.Store.AddressShown).
	// Either may have come since this one was found.
	finish := func(context.Context) error {
		fresh := r.WithContext(memqlengine.ContextWithFreshRead(ctx))
		if enroller, ok := s.requirePasskeyEnroller(w, fresh, "passkey_registration_denied", webauthn.DefaultChallengeTTL); ok {
			s.finishPasskey(w, r, body, enroller, person)
		}
		return nil
	}
	if person == nil || person.LetInBy == "" {
		_ = finish(ctx)
		return
	}
	// ONE AT A TIME FOR SOMEBODY WHOM A LINK LET IN. Two codes of one link may be used at the
	// same moment, and the first of them adds the one passkey that it is good for
	// (identity.Store.AwaitsFirstPasskey).
	if err := s.Store.WithInvitedAddress(ctx, person.PrimaryEmail, finish); err != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, "turn_not_taken", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "whose turn it is cannot be established", "error", err.Error())
	}
}

// finishPasskey is the finish step once its authority was found good, for the person as they
// were read before that.
func (s *Server) finishPasskey(w http.ResponseWriter, r *http.Request, body WebAuthnRegisterFinishRequest, enroller passkeyEnroller, person *identity.UserRow) {
	userId, sourceIP := enroller.UserId, clientIP(r)
	ctx := identity.ContextWithPersonAsRead(r.Context(), person, nil)

	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, "relying_party_unavailable", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "webauthn_unconfigured", err.Error())
		return
	}

	if s.refusesAssistant(r, body.ClientId) {
		s.writeCodedError(w, r, http.StatusBadRequest, "unauthorized_client", assistantNeedsPasskey)
		return
	}

	cred, err := ceremony.FinishRegistration(body.ChallengeId, userId, bytes.NewReader(body.Credential))
	if err != nil {
		status, code := passkeyCeremonyErrorCode(err)
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, code, nil)
		s.writeCodedError(w, r, status, code, passkeyErrorMessage(err), "error", err.Error())
		return
	}

	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}

	// Duplicate rejection. Checked against EVERY row cluster-wide, not
	// just the caller's: a credential id already bound to another account
	// is the case that matters, because the login ceremony would then
	// have two candidate rows for one assertion.
	existing, err := store.LookupByCredentialId(ctx, cred.CredentialId)
	if err != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, "duplicate_check_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", err.Error())
		return
	}
	if existing != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, existing.ID, identity.AuditOutcomeBlocked, "duplicate_credential", nil)
		s.writeCodedError(w, r, http.StatusConflict, "duplicate_credential", "this authenticator is already registered")
		return
	}

	identityId, err := webauthn.NewId()
	if err != nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "internal", "identity id mint failed",
			"event", "webauthn: identity id mint failed", "error", err.Error())
		return
	}
	label := resolvePasskeyLabel(body.Label, cred.CredentialId)

	// SPEND THE ENROLMENT TOKEN BEFORE THE CREDENTIAL LANDS (memql#3408).
	//
	// The opposite order would need an undo: a store with a Revoke can undo
	// a failed redeem-stamp by soft-revoking the token it just minted.
	// webauthn.Store has no such undo -- a registered
	// passkey is a row on the user's account with no revoke path in this
	// package -- so "create, then stamp, then repair on failure" has no
	// repair step available, and a stamp that fails after the credential
	// landed leaves a LIVE enrolment token that has already produced a
	// passkey. That is a replay window.
	//
	// Consuming first inverts the failure: a persist error after the stamp
	// burns the link and registers nothing. The holder asks for another link
	// -- recoverable, and recoverable in the direction that does not leave a
	// spent credential usable.
	if enroller.Enrolment != nil {
		// The link of a way back is spent by the engine, which asks whether the way still stands.
		// A sign-in of the Owner at this moment ends it first, or comes after.
		spent, err := s.Store.SpendWayBackLink(ctx, enroller.Enrolment.ID, memqlengine.WayBackAct{Now: s.now(), SourceIP: sourceIP, UserAgent: r.UserAgent()})
		if errors.Is(err, memqlengine.ErrWayBackOver) {
			status, code := enrolmentRejectionCode(enrolment.StateRevoked)
			s.auditPasskey(r, "passkey_registration_denied", userId, enrolmentTargetId(enroller.Enrolment), identity.AuditOutcomeBlocked, "way_back_over", nil)
			s.writeCodedError(w, r, status, code, enrolmentRejectionMessage(enrolment.StateRevoked))
			return
		}
		if err == nil && !spent {
			err = (&enrolment.Store{Engine: s.Store.Engine, Logger: s.Logger}).
				Consume(ctx, enroller.Enrolment.ID, sourceIP, time.Now().UTC())
		}
		if err != nil {
			s.auditPasskey(r, "passkey_registration_denied", userId, enrolmentTargetId(enroller.Enrolment),
				identity.AuditOutcomeFailure, "enrolment_consume_failed", nil)
			s.writeCodedError(w, r, http.StatusInternalServerError, "persist_failed", "enrolment consume",
				"event", "enrolment: consume stamp failed", "error", err.Error())
			return
		}
	}

	if enroller.Recovery != nil {
		// The engine spends the key and stores the passkey in one write.
		if !s.useRecoveryKey(w, r, enroller, identityId, label, cred) {
			return
		}
	} else if err := s.Store.AsRead(
		// A passkey row is a credential row, so the memql#2513 credential-actor
		// guard admits only a system actor. This handler runs under the
		// enroller's own bearer, which the guard rejects; the verified
		// attestation above is the authorization and the system credential
		// actor is how it reaches the write. memql#2549.
		identity.ContextWithSystemCredentialActor(ctx), func(ctx context.Context) error {
			return store.Create(ctx, identityId, userId, label, cred, userId)
		}); err != nil {
		s.auditPasskey(r, "passkey_registration_denied", userId, "", identity.AuditOutcomeFailure, "persist_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "persist_failed", err.Error())
		return
	}

	canonicalId := webauthn.CanonicalId(identityId)
	registrationDetail := map[string]any{
		"label":          label,
		"aaguid":         cred.AAGUID,
		"transports":     cred.Transports,
		"backupEligible": cred.BackupEligible,
		"backupState":    cred.BackupState,
		"relyingPartyId": ceremony.RPID(),
	}
	if enroller.Enrolment != nil {
		// The audit trail has to say which authority produced this credential.
		// "A passkey appeared on this account" reads very differently
		// depending on whether the account's own session asked for it or a
		// link somebody issued did.
		registrationDetail["authorizedBy"] = "enrolmentToken"
		registrationDetail["enrolmentTokenId"] = enrolmentTargetId(enroller.Enrolment)
		registrationDetail["enrolmentIssuedBy"] = enroller.Enrolment.IssuedBy
	}
	if enroller.Recovery != nil {
		// The single highest-value line this audit trail carries. A passkey
		// appearing on the OWNER's account because a break-glass credential was
		// spent is an event somebody should be able to find later without
		// reconstructing it from timestamps.
		registrationDetail["authorizedBy"] = "recoveryKey"
		registrationDetail["recoveryKeyId"] = recoveryTargetId(enroller.Recovery)
		registrationDetail["recoveryKeyMintedBy"] = enroller.Recovery.MintedBy
		registrationDetail["recoveryKeyClaimedAt"] = enroller.Recovery.ClaimedAt.UTC().Format(time.RFC3339)
	}
	s.auditPasskey(r, "passkey_registered", userId, canonicalId, identity.AuditOutcomeSuccess, "", registrationDetail)

	writeJSON(w, http.StatusOK, WebAuthnRegisterFinishResponse{
		Success:        true,
		IdentityId:     canonicalId,
		Label:          label,
		CredentialId:   cred.CredentialId,
		AAGUID:         cred.AAGUID,
		Transports:     cred.Transports,
		BackupEligible: cred.BackupEligible,
		BackupState:    cred.BackupState,
	})
}

// passkeyEnroller is the resolved authority for one registration ceremony:
// who will own the credential, and what authorized it.
type passkeyEnroller struct {
	// UserId is the account the credential lands on.
	UserId string
	// Enrolment is non-nil when a single-use enrolment token authorized the
	// ceremony instead of the caller's own session (memql#3408). The finish
	// step spends it; the begin step does not, so reloading the page mid-way
	// does not burn the link.
	Enrolment *enrolment.Row
	// Recovery is non-nil when an owner recovery key authorized the ceremony
	// (memql#3968). Same lifecycle as Enrolment above: spent at finish, never
	// at begin, which may begin the day that the key waits. At most one of the
	// two is ever set -- they are different Authorization schemes and a request
	// carries one scheme.
	Recovery *recoverykey.Row
}

// requirePasskeyEnroller resolves who will own the credential, or writes the
// refusal and returns ok=false.
//
// THREE AUTHORITIES, AND ONLY THREE.
//
//  1. The caller's own user-class session (memql#3406). User-class only, for
//     the same reason the badge grant is: a passkey enrolment binds a NEW way
//     into the account, so the session authorizing it must be a person's own
//     login and not a derived machine or grant class. And a session that
//     still STANDS: not revoked, its person active, its token not older than
//     the person's last change of role. Whoever has a passkey already adds
//     another one only right after signing in with it, or with a sign-in
//     letter (identity.MayAddAnotherPasskey); slack is how much later than
//     that the step this is asked for may come.
//  2. A single-use enrolment token (memql#3408), presented as
//     `Authorization: Enrolment mql_enr_<...>`. This is the authority that
//     exists for someone who has NO session yet -- which is the entire point:
//     it is how a first credential is obtainable with no mailbox.
//  3. An owner recovery key (memql#3968), presented as
//     `Authorization: Recovery mql_rec_<...>`. The break-glass authority, for
//     the cluster owner who cannot come in any more. It opens at once with no
//     way in left. While one is on record it opens a day after it was asked
//     for, and whoever comes in meanwhile calls it off: at once it would be a
//     second password. The engine says which (webauthn_recovery.go), and what
//     this resolves is the key and its person.
//
// (The doc above said "TWO AUTHORITIES, AND ONLY TWO" until memql#3968 added
// the third. Three is still a closed set, and each arm reads the owner off a
// server-side row rather than off a caller argument.)
//
// The owner is read off the token's row, never off a caller-supplied
// argument, so a leaked token can only ever add a credential to the one
// account it was minted for. And whichever authority it is, that account's
// person is active.
//
// The two credential arms are checked FIRST because they are unambiguous: a
// request carrying `Authorization: Enrolment ...` or `Authorization: Recovery
// ...` is not also carrying a Bearer, and falling through to requireBearer
// would answer it with a misleading "Authorization: Bearer <token> required".
func (s *Server) requirePasskeyEnroller(w http.ResponseWriter, r *http.Request, deniedAction string, slack time.Duration) (passkeyEnroller, bool) {
	if plain := strings.TrimSpace(extractAuthScheme(r, AuthSchemeEnrolment)); plain != "" {
		return s.requireEnrolmentToken(w, r, deniedAction, plain)
	}
	if plain := strings.TrimSpace(extractAuthScheme(r, AuthSchemeRecovery)); plain != "" {
		return s.requireRecoveryKey(w, r, deniedAction, plain)
	}

	caller, ok := s.requireBearer(w, r)
	if !ok {
		return passkeyEnroller{}, false
	}
	userId := strings.TrimSpace(caller.Subject)
	if userId == "" {
		s.writeCodedError(w, r, http.StatusUnauthorized, "unauthenticated", "subject claim missing")
		return passkeyEnroller{}, false
	}
	// Only a person's own session enrols a passkey by bearer
	// (identity.IsPersonsOwnSession): a passkey is a new way into the account,
	// and a machine credential or a badge grant naming this person must not
	// become one.
	if !caller.IsPersonsOwnSession() {
		class := strings.TrimSpace(caller.Class)
		s.auditPasskey(r, deniedAction, userId, "", identity.AuditOutcomeBlocked, "caller_class_"+class, nil)
		s.writeCodedError(w, r, http.StatusForbidden, codeCallerClassRejected, "passkey enrolment requires a user-class session; got class="+class)
		return passkeyEnroller{}, false
	}
	// THE SESSION AUTHORIZING THE ENROLMENT MUST STILL STAND (session_standing.go).
	//
	// A passkey is a new way into the account that outlives the session it
	// was registered from, and it signs in for good. The token's signature
	// does not say whether that session has ended: it verifies for the rest
	// of its fifteen minutes after "sign out everywhere", which is what
	// somebody presses when they think the account is in other hands.
	//
	// It is asked at begin AND at finish, because both come through here: a
	// session revoked between the two does not get to finish the ceremony.
	//
	// A refusal is audited like every other refusal of this ceremony. A check
	// that could not be made is a 503 the caller retries: nothing is audited
	// as blocked, because nothing was decided about the token.
	if serr := s.sessionStands(r.Context(), caller); serr != nil {
		if !verifier.StandingRefused(serr) {
			w.Header().Set("Retry-After", "1")
			s.writeCodedError(w, r, http.StatusServiceUnavailable, codeSessionCheckUnavailable, standingUnavailableMessage,
				standingLine(caller, serr)...)
			return passkeyEnroller{}, false
		}
		code, message := standingRefusal(serr)
		s.auditPasskey(r, deniedAction, userId, "", identity.AuditOutcomeBlocked, code, nil)
		s.writeCodedError(w, r, http.StatusUnauthorized, code, message, standingLine(caller, nil)...)
		return passkeyEnroller{}, false
	}
	// WHOEVER HAS A PASSKEY ADDS ANOTHER ONE RIGHT AFTER SIGNING IN
	// (identity.MayAddAnotherPasskey). Refused and not checked are told apart as they
	// are above: a 403 with a code of its own, audited, and a 503 to try again.
	if err := s.Store.MayAddAnotherPasskey(r.Context(), userId, caller.SessionId, s.now(), slack); err != nil {
		if !errors.Is(err, identity.ErrFreshSignInRequired) {
			w.Header().Set("Retry-After", "1")
			s.writeCodedError(w, r, http.StatusServiceUnavailable, codeSessionCheckUnavailable, standingUnavailableMessage,
				standingLine(caller, err)...)
			return passkeyEnroller{}, false
		}
		s.auditPasskey(r, deniedAction, userId, "", identity.AuditOutcomeBlocked, identity.FreshSignInRequiredCode, nil)
		s.writeCodedError(w, r, http.StatusForbidden, identity.FreshSignInRequiredCode, err.Error(), standingLine(caller, nil)...)
		return passkeyEnroller{}, false
	}
	return passkeyEnroller{UserId: userId}, true
}

// requireEnrolmentToken validates a presented enrolment token.
//
// Every rejection is audited with its own reason and answered with its own
// error code. The codes are what the web app's page that adds a passkey by a
// link (/identity/enroll) goes by to tell the holder what went wrong, so
// collapsing them into one would delete a user-facing requirement, not just a
// log line.
func (s *Server) requireEnrolmentToken(w http.ResponseWriter, r *http.Request, deniedAction, plain string) (passkeyEnroller, bool) {
	if s.Store == nil || s.Store.Engine == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return passkeyEnroller{}, false
	}
	store := &enrolment.Store{Engine: s.Store.Engine, Logger: s.Logger}
	row, state, err := store.Resolve(r.Context(), plain, time.Now().UTC())
	if err != nil {
		s.auditPasskey(r, deniedAction, "", "", identity.AuditOutcomeFailure, "enrolment_lookup_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "enrolment token lookup failed",
			"event", "enrolment: token lookup failed", "error", err.Error())
		return passkeyEnroller{}, false
	}

	actorUserId := ""
	if row != nil {
		actorUserId = row.UserId
	}
	if state == enrolment.StateRevoked && row.InvitationId != "" && s.invitationHasItsPasskey(r, row) {
		state = enrolment.StateAlreadyUsed
	}
	if state != enrolment.StateValid {
		status, code := enrolmentRejectionCode(state)
		s.auditPasskey(r, deniedAction, actorUserId, enrolmentTargetId(row), identity.AuditOutcomeBlocked,
			"enrolment_"+strings.ReplaceAll(string(state), "-", "_"), nil)
		s.writeCodedError(w, r, status, code, enrolmentRejectionMessage(state))
		return passkeyEnroller{}, false
	}
	if strings.TrimSpace(row.UserId) == "" {
		// A row with no owner cannot authorize anything. Refused rather than
		// defaulted, because every default here is somebody else's account.
		s.auditPasskey(r, deniedAction, "", enrolmentTargetId(row), identity.AuditOutcomeFailure, "enrolment_row_has_no_user", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "enrolment_malformed", "enrolment token names no user")
		return passkeyEnroller{}, false
	}
	if !s.requireActivePerson(w, r, deniedAction, row.UserId, enrolmentTargetId(row)) {
		return passkeyEnroller{}, false
	}
	if row.InvitationId != "" && !s.requireFirstPasskey(w, r, deniedAction, row) {
		return passkeyEnroller{}, false
	}
	return passkeyEnroller{UserId: row.UserId, Enrolment: row}, true
}

// requireFirstPasskey refuses the code of an invitation once its person has a way to sign in,
// and returns ok=false. The link gives them such a code each time it lets them in, and it is
// good for their first passkey alone.
func (s *Server) requireFirstPasskey(w http.ResponseWriter, r *http.Request, deniedAction string, row *enrolment.Row) bool {
	person, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(r.Context()), row.UserId)
	awaits := false
	if err == nil {
		awaits, err = s.Store.AwaitsFirstPasskey(r.Context(), person, row.InvitationId)
	}
	if err != nil {
		s.auditPasskey(r, deniedAction, row.UserId, enrolmentTargetId(row), identity.AuditOutcomeFailure, "person_lookup_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "whether the person has a passkey cannot be read", "error", err.Error())
		return false
	}
	if !awaits {
		status, code := enrolmentRejectionCode(enrolment.StateAlreadyUsed)
		s.auditPasskey(r, deniedAction, row.UserId, enrolmentTargetId(row), identity.AuditOutcomeBlocked, "invitation_has_its_passkey", nil)
		s.writeCodedError(w, r, status, code, enrolmentRejectionMessage(enrolment.StateAlreadyUsed))
		return false
	}
	return true
}

// invitationHasItsPasskey says of a code that another one of its invitation ended whether the
// passkey was added with that one. Whoever has this code is told so, because it may not have
// been them. A person who has shown their address since came in by another way, and one who
// was suspended has another reason.
func (s *Server) invitationHasItsPasskey(r *http.Request, row *enrolment.Row) bool {
	person, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(r.Context()), row.UserId)
	if err != nil || !person.AddressNotShown() || !person.Active {
		return false
	}
	awaits, err := s.Store.AwaitsFirstPasskey(r.Context(), person, row.InvitationId)
	return err == nil && !awaits
}

// requireActivePerson refuses the ceremony of a link or a key while the person
// whose account it names is not active, and returns ok=false.
//
// Neither comes with a session that could have ended, and a passkey signs
// somebody in for good. It is asked at begin AND at finish, as a session is, and
// before anything is written or spent, so the link or the key works once its
// person is back. A read that failed is no verdict on the account: the caller
// tries again.
func (s *Server) requireActivePerson(w http.ResponseWriter, r *http.Request, deniedAction, userId, targetId string) bool {
	active, _, err := s.Store.PersonStanding(r.Context(), userId)
	if err != nil {
		s.auditPasskey(r, deniedAction, userId, targetId, identity.AuditOutcomeFailure, "person_lookup_failed", nil)
		w.Header().Set("Retry-After", "1")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "account_check_unavailable", "whether this account is active could not be checked just now, so try again",
			"event", "passkey: person lookup failed", "error", err.Error())
		return false
	}
	if !active {
		s.auditPasskey(r, deniedAction, userId, targetId, identity.AuditOutcomeBlocked, codeAccountNotActive, nil)
		s.writeCodedError(w, r, http.StatusForbidden, codeAccountNotActive, "this account is not active")
		return false
	}
	return true
}

// enrolmentRejectionCode maps a rejection state onto an HTTP status and the
// stable code the page that adds a passkey by a link goes by.
func enrolmentRejectionCode(state enrolment.State) (int, string) {
	switch state {
	case enrolment.StateExpired:
		return http.StatusGone, "enrolment_expired"
	case enrolment.StateAlreadyUsed:
		return http.StatusConflict, "enrolment_already_used"
	case enrolment.StateRevoked:
		return http.StatusForbidden, "enrolment_revoked"
	default:
		return http.StatusUnauthorized, "enrolment_invalid"
	}
}

// enrolmentRejectionMessage is the API-side sentence for each state. That
// page has words of its own for them; this is what a non-browser caller (or a
// fetch that lost its page context) reads.
func enrolmentRejectionMessage(state enrolment.State) string {
	switch state {
	case enrolment.StateExpired:
		return "this enrolment link has expired"
	case enrolment.StateAlreadyUsed:
		return "this enrolment link has already been used"
	case enrolment.StateRevoked:
		return "this enrolment link was revoked"
	default:
		return "this enrolment link is not valid"
	}
}

// enrolmentTargetId returns the row's id for an audit event, or "" when there
// is no row. Never returns anything derived from the plaintext token.
func enrolmentTargetId(row *enrolment.Row) string {
	if row == nil {
		return ""
	}
	return enrolment.CanonicalId(row.ID)
}

// passkeyCeremonyErrorCode maps a ceremony failure onto an HTTP status
// and a stable code. Every unmapped failure collapses to
// attestation_rejected on purpose: the library's error text is useful in
// the log line under the answer's reference, but the CODE a client branches
// on should not enumerate the ways verification can fail.
func passkeyCeremonyErrorCode(err error) (int, string) {
	switch {
	case errors.Is(err, webauthn.ErrChallengeStorage):
		return http.StatusServiceUnavailable, "challenge_unavailable"
	case errors.Is(err, webauthn.ErrChallengeNotFound):
		return http.StatusBadRequest, "challenge_not_found"
	case errors.Is(err, webauthn.ErrChallengeExpired):
		return http.StatusBadRequest, "challenge_expired"
	case errors.Is(err, webauthn.ErrChallengeUserMismatch):
		return http.StatusForbidden, "challenge_user_mismatch"
	case errors.Is(err, webauthn.ErrUserVerification):
		return http.StatusBadRequest, "user_verification_required"
	default:
		return http.StatusBadRequest, "attestation_rejected"
	}
}

func passkeyBeginErrorCode(err error) (int, string) {
	if errors.Is(err, webauthn.ErrChallengeStorage) {
		return http.StatusServiceUnavailable, "challenge_unavailable"
	}
	return http.StatusInternalServerError, "begin_failed"
}

// passkeyErrorMessage is the sentence a failed ceremony step logs under its
// reference, with the error itself beside it.
func passkeyErrorMessage(err error) string {
	if errors.Is(err, webauthn.ErrChallengeStorage) {
		return "Passkey verification is temporarily unavailable. Please try again."
	}
	return err.Error()
}

// resolvePasskeyLabel picks the credential's display label: the
// caller's, trimmed and bounded, or a generated one suffixed with the
// tail of the credential id so two unlabelled rows stay distinguishable.
func resolvePasskeyLabel(supplied, credentialId string) string {
	label := strings.TrimSpace(supplied)
	if label == "" {
		return defaultPasskeyLabelPrefix + suffix(credentialId, 6)
	}
	if len(label) > maxPasskeyLabel {
		label = label[:maxPasskeyLabel]
	}
	return label
}

// auditPasskey emits a passkey-lifecycle audit event. s.audit stamps
// SourceIP + UserAgent off the request, so every event -- issued,
// registered, denied -- carries the origin address.
func (s *Server) auditPasskey(r *http.Request, action, actorUserId, targetId string, outcome identity.AuditOutcome, failureReason string, detail map[string]any) {
	s.audit(r, identity.AuditEvent{
		Category:      identity.AuditCategoryAuth,
		Action:        action,
		ActorUserId:   actorUserId,
		TargetType:    "passkeyIdentity",
		TargetId:      targetId,
		Outcome:       outcome,
		FailureReason: failureReason,
		Detail:        detail,
	})
}

// compile-time assertion that the ceremony's user projection still
// satisfies the library's interface. Cheap, and it fails at build time
// rather than at the first enrolment if the interface moves.
var _ gowebauthn.User = (*webauthn.User)(nil)
