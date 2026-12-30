package http

// POST /auth/webauthn/login/begin
// POST /auth/webauthn/login/finish
//
// The WebAuthn passkey LOGIN ceremony (memql#3407), and the load-bearing
// claim of the epic: a passkey assertion produces THE SAME AUTH CODE a
// magic-link click produces. /authorize, /oauth/token, the Cockpit, the
// portal, the SDK and the editor extensions keep working with no
// knowledge that a second factor exists, because there is nothing for
// them to know -- what reaches them is an auth code.
//
// Two existing facts make that small rather than large:
//
//   - IssueMagicLink stamps clientId / redirectURI / state /
//     codeChallenge / codeChallengeMethod onto a magic-link row's
//     oauthCtx, and handleComplete decodes them and redirects with
//     code + state.
//   - Store.CreateAuthCode already mints a one-time OAuth code
//     independently of magic links.
//
// So this path stamps the same five fields onto its CHALLENGE instead of
// a magic-link row, and calls CreateAuthCode directly. The magic-link
// verifier is untouched; that separation is why it could be.
//
// UNAUTHENTICATED, unlike the registration pair. That is the point --
// this IS the authentication -- and it is what the rest of the file's
// caution is about:
//
//   - The relying party is validated at BEGIN, against the same
//     registered-client resolver /oauth/token uses, and then held
//     server-side on the challenge. A client that could restate the
//     redirect URI at finish time could aim someone else's freshly
//     minted code at itself.
//   - A ceremony with NO relying party in scope is refused rather than
//     silently succeeding into nowhere. The magic-link form remains the
//     path for the admin-session case (/login reached with no client),
//     which is exactly what makes the button a progressive enhancement
//     rather than a second front door. memql#4610 added ONE named
//     exception -- an explicit `firstParty: true` ceremony that mints no
//     auth code and produces only the browser session -- so that the web
//     app's page that adds a passkey by a link (/identity/enroll), which
//     has no relying party and never will, can end holding a session
//     instead of an instruction. Silence is still refused; only the
//     request that asks for that arm by name gets it, and the full
//     argument sits at the branch in handleWebAuthnLoginBegin.
//   - A sign-count regression is refused and audited as the spec's
//     cloned-authenticator signal. A zero counter from an authenticator
//     that does not implement one is not that case; see
//     webauthn.ErrSignCountRegression.
//
// An ASSISTANT's touch is begun and verified here like any other, and is
// neither a sign-in nor the same auth code: assistant_connect.go. Nor is the
// touch that shows a person their connections, assistant_connections.go, or the
// one that approves a request, approvals.go.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// envPasskeyLoginPerHour tunes the per-IP login-attempt rate limit.
// Looser than registration's: signing in is the routine act and a user
// who fumbles the platform sheet retries a few times, whereas enrolling
// happens a handful of times per account per lifetime.
const envPasskeyLoginPerHour = "MEMQL_IDENTITY_PASSKEY_LOGIN_PER_HOUR"

const defaultPasskeyLoginPerHour = 240

// maxPasskeyLoginBody bounds the finish payload. An assertion is
// signature + authenticator data + client data -- under a kilobyte in
// practice; 64 KB matches the registration bound and still refuses a
// body meant to exhaust the parser.
const maxPasskeyLoginBody = 64 * 1024

// authCodeTTL is how long a minted auth code stays redeemable. Same 60
// seconds the magic-link verifier stamps: the code is handed straight to
// the client's callback, so its life is one step of the browser. The most
// a person does in it is to answer their browser, which can ask before it
// sends a local tool its form over http (LOCAL_TOOLS.md). Whoever takes
// longer than that signs in again.
const authCodeTTL = 60 * time.Second

// WebAuthnLoginBeginRequest is the JSON body for
// POST /auth/webauthn/login/begin.
//
// It carries the in-flight OAuth context -- the same five fields the
// /login form threads through its hidden inputs into IssueMagicLink.
// They are VALIDATED here and then held server-side; nothing the client
// says at finish time can change where the code is delivered.
type WebAuthnLoginBeginRequest struct {
	ClientId            string `json:"clientId"`
	RedirectURI         string `json:"redirectUri"`
	State               string `json:"state,omitempty"`
	CodeChallenge       string `json:"codeChallenge,omitempty"`
	CodeChallengeMethod string `json:"codeChallengeMethod,omitempty"`

	// FirstParty asks for the arm that mints no auth code (memql#4610).
	// Mutually exclusive with the five fields above; the full argument for
	// why it is opt-in, and for why it is not a widening of what a passkey
	// assertion authorizes, is at the branch in handleWebAuthnLoginBegin.
	FirstParty bool `json:"firstParty,omitempty"`

	// Resource is the address an assistant asks to work at. An assistant must
	// name one (assistant_connect.go); it is not read from any other client.
	Resource string `json:"resource,omitempty"`

	// Purpose names what the touch is for when it is not a sign-in for a
	// client. "connections" shows the person what their assistants hold
	// (assistant_connections.go), "passkeys" the passkeys that let them in
	// (passkeys.go), and "approve" approves a request (approvals.go). Any
	// other is refused.
	Purpose string `json:"purpose,omitempty"`

	// Request is the id of the request to approve, from the address of its page.
	// It comes with that purpose and with no other.
	Request string `json:"request,omitempty"`

	// Number is the six digits that the person typed from the device that makes that
	// request. It is read only for a request that has a number.
	Number string `json:"number,omitempty"`
}

// WebAuthnLoginBeginResponse carries the browser-ready request options
// plus the opaque challenge handle the finish step must present.
//
// RequestOptions marshals as {"publicKey": {...}}, exactly the argument
// navigator.credentials.get() takes, so a client passes it through
// untouched. Its allowCredentials is empty by construction.
type WebAuthnLoginBeginResponse struct {
	Success        bool                          `json:"success"`
	ChallengeId    string                        `json:"challengeId,omitempty"`
	ExpiresAt      string                        `json:"expiresAt,omitempty"`
	RelyingPartyId string                        `json:"relyingPartyId,omitempty"`
	RequestOptions *protocol.CredentialAssertion `json:"requestOptions,omitempty"`
	Error          string                        `json:"error,omitempty"`
	ErrorCode      string                        `json:"errorCode,omitempty"`
	ErrorId        string                        `json:"errorId,omitempty"` // the reference of the failure's log line
}

// WebAuthnLoginFinishRequest is the JSON body for
// POST /auth/webauthn/login/finish. Credential is the raw
// PublicKeyCredential the browser produced, forwarded verbatim.
type WebAuthnLoginFinishRequest struct {
	ChallengeId string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"`
}

// WebAuthnLoginFinishResponse reports where the browser should go next.
//
// RedirectTo is the client callback target -- the URL buildClientCallback
// makes, carrying `code`, the echoed `state` and, with assistants on, the issuer
// as `iss`. The auth code is NOT surfaced as its own field: one delivery channel
// means a client cannot accidentally use the code for anything but the redirect
// it was minted for.
type WebAuthnLoginFinishResponse struct {
	Success    bool   `json:"success"`
	RedirectTo string `json:"redirectTo,omitempty"`
	Error      string `json:"error,omitempty"`
	ErrorCode  string `json:"errorCode,omitempty"`
	ErrorId    string `json:"errorId,omitempty"` // the reference of the failure's log line

	// Ticket, Person and Accounts come instead of RedirectTo when the touch
	// approved an assistant and the person is in several accounts. There is no
	// code yet: the page asks Person which of Accounts it is for, and trades the
	// ticket for a code in that one (POST /authorize/approve).
	Ticket   string                   `json:"ticket,omitempty"`
	Person   string                   `json:"person,omitempty"`
	Accounts []identity.AccountChoice `json:"accounts,omitempty"`

	// Connections comes instead when the touch was begun for them: what the
	// person's assistants hold, the latest connected first. It is an empty list
	// when they hold nothing, and absent from every other answer. Ticket then ends
	// any of them (POST /connections/end).
	Connections []ConnectionView `json:"connections,omitzero"`

	// Passkeys comes instead when it was begun for those: the person's own that let them
	// in, the latest added first, or whose they asked for. Ticket then removes one (POST
	// /passkeys/remove). AnybodysPasskeys says that they may ask for somebody else's, and
	// EverySignInEnded that the removal ended every sign-in of whose it was.
	Passkeys         []PasskeyView `json:"passkeys,omitzero"`
	AnybodysPasskeys bool          `json:"anybodysPasskeys,omitempty"`
	EverySignInEnded bool          `json:"everySignInEnded,omitempty"`

	// Approved comes instead when the touch was begun for a request, and approved
	// it. A node that does not know that purpose never says so.
	Approved bool `json:"approved,omitempty"`

	// LinkKey comes with it for the request of an assistant. With it this browser, and
	// no other, reads the link that the approved change may leave (approvals.go).
	LinkKey string `json:"linkKey,omitempty"`
}

// passkeyLoginLimiter returns this Server's per-IP login limiter, built
// once on first use. Server-scoped for the same reason the registration
// limiter is.
func passkeyLoginLimiter(s *Server) *abuse.IPRateLimiter {
	s.passkeyLoginLimiterOnce.Do(func() {
		perHour := defaultPasskeyLoginPerHour
		if v := strings.TrimSpace(os.Getenv(envPasskeyLoginPerHour)); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				perHour = n
			}
		}
		s.passkeyLoginLimiter = abuse.NewIPRateLimiter(perHour, s.Logger)
	})
	return s.passkeyLoginLimiter
}

// handleWebAuthnLoginBegin issues a usernameless assertion challenge
// bound to a validated relying party.
func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecureRequest(w, r) {
		return
	}
	if s.Store == nil || s.Issuer == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return
	}
	ctx := r.Context()

	if allowed, retryAfter := passkeyLoginLimiter(s).Allow(clientIP(r)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many passkey sign-in attempts from this address")
		return
	}

	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeFailure, "relying_party_unavailable", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "webauthn_unconfigured", err.Error())
		return
	}

	var body WebAuthnLoginBeginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyLoginBody)).Decode(&body); err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	oauth := webauthn.OAuthContext{
		ClientId:            strings.TrimSpace(body.ClientId),
		RedirectURI:         strings.TrimSpace(body.RedirectURI),
		State:               strings.TrimSpace(body.State),
		CodeChallenge:       strings.TrimSpace(body.CodeChallenge),
		CodeChallengeMethod: strings.TrimSpace(body.CodeChallengeMethod),
	}

	if body.Purpose != "" && body.Purpose != forPasskeys && ((body.Purpose != forConnections && body.Purpose != forApproval) || !s.Cfg.AssistantsOn()) {
		// Refused and not ignored: a page that asked for something else than a
		// sign-in must not be handed one.
		s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeBlocked, "unknown_purpose", nil)
		s.writeCodedError(w, r, http.StatusBadRequest, "unknown_purpose", "no passkey ceremony is served for this purpose")
		return
	}

	// FIVE ARMS, AND ONLY FIVE.
	//
	//  1. A RELYING-PARTY ceremony (memql#3407), the original one. A client
	//     is named, validated here, and held on the challenge; the assertion
	//     ends in an auth code delivered to that client's registered
	//     callback. This is what the /login button drives.
	//  2. A FIRST-PARTY ceremony (memql#4610), asked for explicitly with
	//     `firstParty: true`. It mints NO auth code. Its whole product is
	//     the memql_admin cookie startBrowserSession already stamps on arm 1
	//     (memql#3920), plus a destination this server computes for itself.
	//     It exists because the web app's page that adds a passkey by a link
	//     (/identity/enroll) has no relying party and never will -- an
	//     enrolment link is opened out of an email, not by an application --
	//     so without it a person who has just made a passkey there is told
	//     to go and sign in with the credential they produced ten seconds
	//     earlier (memql#4610, and the friction memql#4601 exists to remove).
	//  3. An ASSISTANT's, for a client the settings call one. It is held to
	//     more than arm 1 and ends in an approval, not in a sign-in:
	//     assistant_connect.go.
	//  4. A person's CONNECTIONS, or their PASSKEYS, asked for by its
	//     purpose. It is for no client and ends in a list, with neither code
	//     nor session: assistant_connections.go, passkeys.go.
	//  5. The answer to one REQUEST, asked for by its purpose and the
	//     request's id. It is for no client either and ends in that request's
	//     approval, with neither code nor session: approvals.go.
	//
	// ARM 2 GRANTS STRICTLY LESS THAN ARM 1, which is why it is not a new
	// boundary. The proof it demands is identical: a user-verified assertion
	// from a discoverable credential enrolled on this cluster, verified by
	// the same FinishLogin, with the same sign-count and revocation checks.
	// What it hands back is a SUBSET of arm 1's output -- the same browser
	// session, minus the auth code -- so nothing is reachable through it
	// that a client-bearing ceremony could not already reach. The refusal
	// below was always about DELIVERY rather than about authority: an auth
	// code with no client is a credential aimed nowhere, and a caller that
	// could name the target later could aim someone else's freshly minted
	// code at itself. Arm 2 mints no code, so it has nothing to misdeliver,
	// and its redirect target is read off this server's own configuration
	// rather than off the request.
	//
	// IT IS OPT-IN, NOT A FALLBACK. A request that merely forgot its client
	// is still refused with client_required, exactly as before: "no client
	// named" is far more often a caller's mistake than a deliberate
	// first-party sign-in, and a silent fallback would quietly convert every
	// one of those mistakes into a session nobody asked for. It also leaves
	// the /login page's posture untouched -- the button still renders only
	// with a relying party in scope, so it remains a progressive enhancement
	// beside the magic-link form rather than a second front door.
	switch {
	case body.Purpose != "" || body.Request != "":
		// A request with no purpose, or with another, is refused as well: a page
		// that asked for its approval must not be handed something else.
		if oauth.ClientId != "" || oauth.RedirectURI != "" || body.FirstParty || (body.Request != "" && body.Purpose != forApproval) {
			s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeBlocked, "ambiguous_ceremony", map[string]any{
				"clientId": oauth.ClientId, "purpose": body.Purpose,
			})
			s.writeCodedError(w, r, http.StatusBadRequest, "ambiguous_ceremony", "a purpose cannot be combined with clientId, redirectUri or firstParty, and a request needs its own purpose")
			return
		}
		oauth = webauthn.OAuthContext{Purpose: body.Purpose} // and no state or PKCE value, as below
		if body.Purpose == forApproval {
			var ok bool
			if oauth, ok = s.admitApprovalBegin(w, r, body.Request, body.Number); !ok {
				return
			}
		}

	case s.isAssistant(oauth.ClientId):
		// Both are the assistant's own words and are kept as they came: it
		// compares the state it gets back, and the address is matched as written.
		oauth.State, oauth.Resource = body.State, body.Resource
		if !s.admitAssistantBegin(w, r, oauth, body.FirstParty) {
			return
		}

	case body.FirstParty:
		if oauth.ClientId != "" || oauth.RedirectURI != "" {
			// One ceremony, one product. A request asking for the first-party
			// arm AND naming a client has not said what it wants, and the
			// thing that would have to be guessed is where a credential goes.
			s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeBlocked, "first_party_names_a_client", map[string]any{
				"clientId": oauth.ClientId,
			})
			s.writeCodedError(w, r, http.StatusBadRequest, "ambiguous_ceremony", "firstParty cannot be combined with clientId or redirectUri")
			return
		}
		// Zeroed rather than merely unvalidated: the challenge is what the
		// finish step reads its arm off, and an OAuth context carrying a
		// stray state or PKCE value would make "no client" a matter of
		// inspecting five fields instead of one.
		oauth = webauthn.OAuthContext{}

	case !oauth.HasClient():
		s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeBlocked, "no_relying_party", nil)
		s.writeCodedError(w, r, http.StatusBadRequest, "client_required", "clientId and redirectUri are required for passkey sign-in")
		return

	default:
		// Validated HERE, not at finish: the challenge is what carries the
		// target from this point on, so an unregistered pair must never
		// become a stored one.
		if identity.ResolveClient(ctx, s.Cfg, s.Store, oauth.ClientId) == nil ||
			!identity.ClientAllowsRedirectURI(ctx, s.Cfg, s.Store, oauth.ClientId, oauth.RedirectURI) {
			s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeBlocked, "unregistered_client", map[string]any{
				"clientId": oauth.ClientId,
			})
			s.writeCodedError(w, r, http.StatusBadRequest, "invalid_client", "client_id or redirect_uri is not registered")
			return
		}
	}

	challenge, err := ceremony.BeginLogin(oauth)
	if err != nil {
		status, code := passkeyBeginErrorCode(err)
		s.auditPasskey(r, "passkey_login_challenge_denied", "", "", identity.AuditOutcomeFailure, code, nil)
		s.writeCodedError(w, r, status, code, passkeyErrorMessage(err), "error", err.Error())
		return
	}

	s.auditPasskey(r, "passkey_login_challenge_issued", "", "", identity.AuditOutcomeSuccess, "", map[string]any{
		"challengeExpiresAt": challenge.ExpiresAt.Format(time.RFC3339Nano),
		"clientId":           oauth.ClientId,
		"firstParty":         body.FirstParty,
		"purpose":            oauth.Purpose,
		"relyingPartyId":     ceremony.RPID(),
	})

	writeJSON(w, http.StatusOK, WebAuthnLoginBeginResponse{
		Success:        true,
		ChallengeId:    challenge.ChallengeId,
		ExpiresAt:      challenge.ExpiresAt.Format(time.RFC3339Nano),
		RelyingPartyId: ceremony.RPID(),
		RequestOptions: challenge.Options,
	})
}

// handleWebAuthnLoginFinish verifies the assertion, mints the auth code
// and returns the client callback target.
func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecureRequest(w, r) {
		return
	}
	if s.Store == nil || s.Issuer == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return
	}
	ctx := r.Context()

	if allowed, retryAfter := passkeyLoginLimiter(s).Allow(clientIP(r)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many passkey sign-in attempts from this address")
		return
	}

	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		s.auditPasskey(r, "passkey_login_denied", "", "", identity.AuditOutcomeFailure, "relying_party_unavailable", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "webauthn_unconfigured", err.Error())
		return
	}

	var body WebAuthnLoginFinishRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyLoginBody)).Decode(&body); err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if strings.TrimSpace(body.ChallengeId) == "" || len(body.Credential) == 0 {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "challengeId and credential are both required")
		return
	}

	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	asserted, err := ceremony.FinishLogin(body.ChallengeId, bytes.NewReader(body.Credential),
		func(credentialId string) (*webauthn.Row, error) {
			row, err := store.LookupByCredentialId(ctx, credentialId)
			if err != nil || row != nil {
				return row, err
			}
			return s.pendingBootstrapCredential(ctx, credentialId)
		})
	if ended := (*webauthn.EndedPasskeyError)(nil); errors.As(err, &ended) && s.refuseRemoved(w, r, ended) {
		return
	}
	if err != nil {
		status, code := passkeyLoginErrorCode(err)
		outcome := identity.AuditOutcomeFailure
		if errors.Is(err, webauthn.ErrSignCountRegression) || errors.Is(err, webauthn.ErrCredentialRevoked) {
			outcome = identity.AuditOutcomeBlocked
		}
		action := "passkey_login_denied"
		if errors.Is(err, webauthn.ErrSignCountRegression) {
			// Its own action, not a flavour of "denied": this is the
			// cloned-authenticator signal, and an operator scanning the
			// audit trail for it should not have to read failure reasons
			// to find it.
			action = "passkey_sign_count_regression"
		}
		s.auditPasskey(r, action, "", "", outcome, code, nil)
		s.writeCodedError(w, r, status, code, passkeyErrorMessage(err), "error", err.Error())
		return
	}

	// A touch that was begun for the person's connections or passkeys shows them those,
	// one that was begun for a request approves it, and none is ever the sign-in below.
	// A node of another release may have begun one for
	// a purpose that this node does not know. That is refused: whatever it was
	// taken for here, the page told the person something else.
	switch asserted.OAuth.Purpose {
	case "":
	case forConnections:
		s.finishConnections(w, r, store, asserted)
		return
	case forPasskeys:
		s.finishForPage(w, r, store, asserted, s.refusePasskeys,
			func(ctx context.Context, by identity.ConnectTicketRow, answer *WebAuthnLoginFinishResponse) *connectRefusal {
				return s.showPasskeys(ctx, by, "", answer)
			})
		return
	case forApproval:
		s.finishApproval(w, r, store, asserted)
		return
	default:
		s.auditPasskey(r, "passkey_login_denied", strings.TrimSpace(asserted.Row.UserId), asserted.Row.ID,
			identity.AuditOutcomeBlocked, "unknown_purpose", map[string]any{"purpose": asserted.OAuth.Purpose})
		s.writeCodedError(w, r, http.StatusBadRequest, "unknown_purpose", "the touch was begun for a purpose that this node does not know")
		return
	}

	// A touch that was begun for an assistant is its approval, and never the
	// sign-in below. The resource on the challenge says so as well as the client:
	// one the settings have since stopped calling an assistant must not get a
	// person's code and session out of it.
	if s.isAssistant(asserted.OAuth.ClientId) || asserted.OAuth.Resource != "" {
		s.finishAssistantConnect(w, r, store, asserted)
		return
	}

	// THE PAGE THAT ASKED IS HANDED THE ANSWER, SO IT GETS ONLY WHAT IT MAY
	// HOLD.
	//
	// Every other sign-in delivers its code by sending the browser to the
	// client's registered callback, so only a page on the callback's origin
	// ever sees one. This handler answers its CALLER, and the caller chose the
	// client, the callback and the PKCE challenge at begin. It answers with
	// two things: the code, in the body, and identity's own browser session,
	// as cookies on the same response (startBrowserSession: an access token
	// for the shell and the credential that renews it).
	//
	// A product's front page may be named by the installation as a passkey
	// client, so that it can prompt on its own page. Before this rule that was
	// enough to be the shell: name the shell's client at begin and redeem the
	// code with the verifier it made up, or name nothing unusual at all and
	// read the session cookies off the answer, from the product's own server if
	// it likes. One prompt, and it looks like the page's own.
	//
	// THE RULE. A sign-in asserted on one of the issuer's own pages (its
	// origin, or the shell that renders its sign-in screen for every client:
	// Ceremony.IssuersOwnPage) is for whichever client that page says, and
	// leaves identity's browser session unless that client is a tool on the
	// person's computer (ownPage, below). A sign-in asserted on any other page
	// gets a code for a callback ON THAT PAGE'S ORIGIN, which is the property a
	// redirect has, and nothing else:
	//
	//   - not a code for a callback anywhere else (callback_elsewhere);
	//   - not the ceremony that mints no code, whose whole product is the
	//     browser session (first_party_elsewhere);
	//   - not the browser session beside its own code (ownPage, below).
	//
	// WHY THE ASSERTION AND NOT THE Origin HEADER. The browser writes the
	// page's origin into the client data and the authenticator signs over it;
	// the library has already held it to the configured origins. The header
	// is what the sender typed: a product's server can call begin and finish
	// with any header, and still cannot make a passkey sign for a page the
	// person was not on. Requiring the header as well would stop nobody this
	// does not stop.
	//
	// BEFORE ANYTHING IS MINTED OR STARTED. The challenge is spent by now, as
	// it is on every other refusal here.
	//
	// Not built: refusing at begin. Nothing is verified there, so it would be
	// a courtesy to an honest page and no part of the rule.
	//
	// Regression tests: passkey_signin_page_test.go.
	ownPage := ceremony.IssuersOwnPage(asserted.Origin)
	if refused := signInPageRefusal(ownPage, asserted.Origin, asserted.OAuth); refused != "" {
		s.auditPasskey(r, "passkey_login_denied", strings.TrimSpace(asserted.Row.UserId), asserted.Row.ID,
			identity.AuditOutcomeBlocked, refused, map[string]any{
				"clientId": asserted.OAuth.ClientId,
				"page":     asserted.Origin,
			})
		s.writeCodedError(w, r, http.StatusForbidden, refused, "This page can sign people in to itself only.")
		return
	}

	r, userId, ok := s.personOfTouch(w, r, store, asserted)
	if !ok {
		return
	}
	ctx = r.Context()
	now := s.now()

	// WHICH ARM THIS CEREMONY WAS BEGUN AS is read off the CHALLENGE, never
	// off this request (memql#4610). asserted.OAuth is what the begin handler
	// validated and then stored server-side, so a challenge with no client in
	// it can only have come from the first-party arm, and no field a caller
	// sends here can turn one arm into the other. Same reasoning as the
	// redirect URI: the ceremony's target is fixed when the challenge is
	// minted and is not restatable at finish time.
	firstParty := !asserted.OAuth.HasClient()

	// target is where the browser goes next; codeId names the auth code for
	// the audit trail, and stays empty on the arm that mints none.
	target := ""
	codeId := ""

	if firstParty {
		// NO AUTH CODE -- it is a property of a relying party, and this
		// ceremony has none.
		//
		// The destination is computed from this server's own configuration.
		// It is the one thing the first-party arm must not take from the
		// caller: a redirect target a request could name is exactly the
		// misdelivery the relying-party arm validates against.
		target = s.postLoginLanding(ctx)
	} else {
		// The auth code. Identical shape to the one the magic-link verifier
		// mints -- same five OAuth fields, same 60-second life, same
		// digest-only persistence (the plaintext travels back on the
		// redirect and never reaches the database). identityId names the
		// PASSKEY row, so the session created at /oauth/token attributes to
		// the credential that actually authenticated. magicLinkRequestId is
		// empty because no magic link was involved, which is also how an
		// operator tells the two apart after the fact.
		plainCode, codeHash, err := newPasskeyAuthCode()
		if err != nil {
			s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID, identity.AuditOutcomeFailure, "code_mint_failed", nil)
			s.writeCodedError(w, r, http.StatusInternalServerError, "internal", "auth code mint failed")
			return
		}
		codeId, err = identity.NewRandomId("")
		if err != nil {
			s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID, identity.AuditOutcomeFailure, "code_id_mint_failed", nil)
			s.writeCodedError(w, r, http.StatusInternalServerError, "internal", "auth code id mint failed")
			return
		}
		if err := s.Store.CreateAuthCode(
			ctx,
			codeId,
			codeHash,
			asserted.OAuth.ClientId,
			asserted.OAuth.RedirectURI,
			asserted.OAuth.State,
			asserted.OAuth.CodeChallenge,
			asserted.OAuth.CodeChallengeMethod,
			userId,
			asserted.Row.ID,
			"",
			now.Add(authCodeTTL).Format(time.RFC3339Nano),
		); errors.Is(err, identity.ErrAccessEnded) {
			s.refuseSignIn(w, r, userId, asserted.Row.ID)
			return
		} else if err != nil {
			s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID, identity.AuditOutcomeFailure, "auth_code_persist_failed", nil)
			s.writeCodedError(w, r, http.StatusInternalServerError, "persist_failed", err.Error())
			return
		}

		target, err = s.buildClientCallback(asserted.OAuth.RedirectURI, plainCode, asserted.OAuth.State)
		if err != nil {
			s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID, identity.AuditOutcomeFailure, "redirect_build_failed", nil)
			s.writeCodedError(w, r, http.StatusInternalServerError, "internal", "could not build the client callback target")
			return
		}
	}

	// THE BROWSER GETS A SESSION TOO (memql#3920).
	//
	// Everything above hands the CLIENT an auth code. This hands the
	// BROWSER the same thing a magic-link sign-in leaves it: the
	// memql_admin cookie that /authorize's SSO fast-path reads. Without
	// it a browser that had just proved possession of a passkey held
	// nothing, so the next first-party surface -- the portal -- started
	// its own ceremony and asked for the passkey again. The stronger
	// factor got the worse single sign-on.
	//
	// AFTER the auth code, and best-effort for the same reason the
	// bookkeeping below is: the login has already succeeded, and failing
	// it now over a cookie would cost the operator the credential they
	// just proved. A missing cookie costs one extra ceremony; a failed
	// login costs the whole attempt.
	//
	// ON THE FIRST-PARTY ARM IT IS FATAL INSTEAD (memql#4610), and the same
	// sentence is why: there, the session IS the whole attempt. A cookie
	// that failed to stamp costs nothing extra on the relying-party arm
	// because the client still got its code, but on this one it would leave
	// a caller holding a success response and no session -- and the web app
	// acts on that response by navigating, so the person would land on a
	// page that asks them to sign in with no idea why.
	//
	// ONLY FOR A PAGE THAT IS THE ISSUER'S. This session is identity's own,
	// for the shell, and it rides on the answer to whoever called. A page that
	// is not identity's was admitted above for a code on its own callback; it
	// is not handed this beside it (see the rule after FinishLogin). It loses
	// nothing it was meant to have: the single sign-on this cookie buys is
	// between identity's pages.
	//
	// AND NOT BESIDE THE CODE OF A TOOL. A callback on the person's own computer
	// is a program there, and the code signs in that program alone. The person
	// asked for nothing in this browser, and a session in it would outlive what
	// they touched their passkey for. The callback decides, and not the page: a
	// tool that keeps a passkey in a file, and has no browser, is answered the
	// same.
	if ownPage && !isLoopbackCallback(asserted.OAuth.RedirectURI) {
		if err := s.startBrowserSession(w, r, browserSessionSubject{
			UserId:     userId,
			IdentityId: asserted.Row.ID,
			lookup: func(ctx context.Context) (*identity.UserRow, error) {
				return s.Store.LookupUserById(ctx, userId)
			},
		}, "passkey_session_started"); err != nil {
			if firstParty && errors.Is(err, identity.ErrAccessEnded) {
				s.refuseSignIn(w, r, userId, asserted.Row.ID)
				return
			}
			if firstParty {
				s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID,
					identity.AuditOutcomeFailure, "session_start_failed", nil)
				s.writeCodedError(w, r, http.StatusInternalServerError, "session_failed", "the passkey was accepted but the sign-in could not be completed",
					"event", "webauthn: passkey browser session not started", "error", err.Error())
				return
			}
			s.logErr("webauthn: passkey browser session not started", err)
		}
	}

	s.recordTouch(r, store, asserted, now)

	s.auditPasskey(r, "passkey_login_succeeded", userId, asserted.Row.ID, identity.AuditOutcomeSuccess, "", map[string]any{
		"clientId":       asserted.OAuth.ClientId,
		"authCodeId":     codeId,
		"firstParty":     firstParty,
		"signCount":      asserted.SignCount,
		"backupState":    asserted.BackupState,
		"relyingPartyId": ceremony.RPID(),
	})

	writeConnectAnswer(w, WebAuthnLoginFinishResponse{
		Success:    true,
		RedirectTo: target,
	})
}

// personOfTouch is the person a verified touch is of, and the request to go on with: it
// has the person as they were read (identity.ContextWithPersonAsRead). It answers the
// request itself when there is none to go on with: the passkey names nobody, it is a
// first owner's whose claim of the instance could not be finished, or it ended while it
// was touched. Whatever waits for a recovery key of the person is over with the touch.
func (s *Server) personOfTouch(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin) (with *http.Request, userId string, ok bool) {
	userId = strings.TrimSpace(asserted.Row.UserId)
	if userId == "" {
		s.auditPasskey(r, "passkey_login_denied", "", asserted.Row.ID, identity.AuditOutcomeFailure, "credential_unowned", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "credential_unowned", "passkey row carries no owner")
		return r, "", false
	}
	if err := s.resumeBootstrapAfterAssertion(r.Context(), userId); err != nil {
		s.bootstrapError(w, r, err)
		return r, "", false
	}
	person, err := s.Store.LookupUserById(r.Context(), userId)
	var passkey *webauthn.Row
	if err == nil && person != nil && person.LetInBy != "" {
		// Their own first sign-in by a letter ends every passkey from before it
		// (identity.Store.AddressShown), and may have done so since this one was found.
		passkey, err = store.LookupByCredentialId(memqlengine.ContextWithFreshRead(r.Context()), asserted.Row.CredentialId)
		if err == nil && (passkey == nil || !passkey.Active) {
			s.refuseEndedTouch(w, r, userId, asserted.Row.ID)
			return r, "", false
		}
	}
	if err := s.callOffRecovery(r, userId, asserted.Row.ID, "passkey"); errors.Is(err, identity.ErrAccessEnded) {
		s.refuseEndedTouch(w, r, userId, asserted.Row.ID)
		return r, "", false
	} else if err != nil {
		s.auditPasskey(r, "passkey_login_denied", userId, asserted.Row.ID, identity.AuditOutcomeFailure, "recovery_not_called_off", nil)
		w.Header().Set("Retry-After", "1")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "lookup_failed", "whether a recovery key waits could not be read or changed; try again", "error", err.Error())
		return r, "", false
	}
	return r.WithContext(identity.ContextWithPersonAsRead(r.Context(), person, err)), userId, true
}

// refuseEndedTouch answers a touch whose passkey was removed, or whose person's access ended,
// before anything was made of it (identity.ErrAccessEnded). It is told what any passkey is
// that is not accepted here.
func (s *Server) refuseEndedTouch(w http.ResponseWriter, r *http.Request, userId, passkey string) {
	status, code := passkeyLoginErrorCode(webauthn.ErrCredentialRevoked)
	s.auditPasskey(r, "passkey_login_denied", userId, passkey, identity.AuditOutcomeBlocked, code, nil)
	s.writeCodedError(w, r, status, code, "the passkey ended while it was touched")
}

// refuseSignIn answers a sign-in that was refused because the person's access ended, or because
// they were not there. Where places decide, whoever is suspended or was removed is told so: the
// passkey is good and has shown that it is them. Anybody else is told what refuseEndedTouch says.
func (s *Server) refuseSignIn(w http.ResponseWriter, r *http.Request, userId, passkey string) {
	if !auth.PlacesDecide() {
		s.refuseEndedTouch(w, r, userId, passkey)
		return
	}
	person, err := s.Store.LookupUserByIdIncludingInactive(memqlengine.ContextWithFreshRead(r.Context()), userId)
	if err != nil {
		s.refuseUnread(w, r, userId, passkey, err)
		return
	}
	s.refusePerson(w, r, person, userId, passkey)
}

// refuseUnread answers a sign-in while nobody can read why its person is refused.
func (s *Server) refuseUnread(w http.ResponseWriter, r *http.Request, userId, passkey string, err error) {
	s.auditPasskey(r, "passkey_login_denied", userId, passkey, identity.AuditOutcomeFailure, "person_lookup_failed", nil)
	w.Header().Set("Retry-After", "1")
	s.writeCodedError(w, r, http.StatusServiceUnavailable, "lookup_failed", "why the person is refused could not be read; try again", "error", err.Error())
}

// refusePerson is refuseSignIn for a person as they were read, nil for one who is not there.
func (s *Server) refusePerson(w http.ResponseWriter, r *http.Request, person *identity.UserRow, userId, passkey string) {
	if person == nil || person.Active {
		s.refuseEndedTouch(w, r, userId, passkey)
		return
	}
	code, says := codeAccountNotActive, "this account is not active"
	if person.SuspendedAt == "" && person.RemovedAt != "" {
		code, says = memqlengine.CodePersonRemoved, "this person is no longer on the team"
	}
	s.auditPasskey(r, "passkey_login_denied", userId, passkey, identity.AuditOutcomeBlocked, code, nil)
	s.writeCodedError(w, r, http.StatusForbidden, code, says)
}

// refuseRemoved tells somebody who signs in, and was taken off the team, that they were. Their
// passkey ended with that and has shown by its signature that it is them. It answers false where
// this is not so, and nothing is written then. A passkey that ended before the removal may be in
// other hands, so whoever has it learns nothing of the person.
func (s *Server) refuseRemoved(w http.ResponseWriter, r *http.Request, ended *webauthn.EndedPasskeyError) bool {
	if !auth.PlacesDecide() || ended.OAuth.Purpose != "" {
		return false
	}
	person, err := s.Store.LookupUserByIdIncludingInactive(memqlengine.ContextWithFreshRead(r.Context()), ended.Row.UserId)
	if err != nil {
		s.refuseUnread(w, r, ended.Row.UserId, ended.Row.ID, err)
		return true
	}
	if person == nil || person.Active || person.SuspendedAt != "" {
		return false
	}
	// The two times are of two clocks.
	removed, err := time.Parse(time.RFC3339Nano, person.RemovedAt)
	if err != nil || ended.Row.StoredAt.Before(removed.Add(-time.Second)) {
		return false
	}
	s.refusePerson(w, r, person, ended.Row.UserId, ended.Row.ID)
	return true
}

// recordTouch is best-effort bookkeeping, AFTER the code is minted so a
// failure here cannot cost the user their login. The passkey row is a
// credential row, so the write is gated by the memql#2513 credential-actor
// guard and needs the system actor: the handler has no authenticated actor at
// all, because authenticating is what it just did.
//
// The passkey was used, whether or not anybody still waits to hear what for. So
// this goes to its end (toItsEnd).
func (s *Server) recordTouch(r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin, now time.Time) {
	r, cancel := toItsEnd(r)
	defer cancel()
	if err := s.Store.AsRead(identity.ContextWithSystemCredentialActor(r.Context()), func(ctx context.Context) error {
		return store.RecordAssertion(ctx, &asserted.Row, asserted.SignCount, asserted.BackupState, now)
	}); err != nil {
		s.logErr("webauthn: passkey assertion bookkeeping failed", err)
	}
}

// signInPageRefusal is the rule in handleWebAuthnLoginFinish as a function of
// what it reads: whether the page the assertion was made on is one of the
// issuer's own, that page, and the client the ceremony was begun for. It
// returns the refusal's code, or "" to admit.
//
// A function so that every line of it can be asked directly. The handler
// cannot be driven to a page that could not be named (the ceremony has
// already held the page to its configured origins), and the guard for that
// case would otherwise be a line no test notices losing.
//
// page == "" is refused outright. Without it a page that could not be named
// would equal a callback that names no web page (a custom scheme), and the
// two "nothing"s would admit each other.
func signInPageRefusal(ownPage bool, page string, oauth webauthn.OAuthContext) string {
	switch {
	case ownPage:
		return ""
	case !oauth.HasClient():
		return "first_party_elsewhere"
	case page == "" || callbackOrigin(oauth.RedirectURI) != page:
		return "callback_elsewhere"
	}
	return ""
}

// isLoopbackCallback reports whether a redirect URI is on the computer of whoever
// asked: the callback of a tool there. No callback at all is none.
func isLoopbackCallback(redirectURI string) bool {
	u, err := url.Parse(strings.TrimSpace(redirectURI))
	return err == nil && identity.IsLoopbackHost(u.Hostname())
}

// callbackOrigin is the origin a browser would report for a page at the given
// redirect URI, or "" when no web page can be there: a custom scheme, a
// malformed address. A passkey prompt runs on a web page, so "" never equals
// the page an assertion was made on.
//
// identity.ValidateCORSOrigin is the one place that knows how a browser spells
// an origin (lowercase, the scheme's default port dropped), so the spelling
// here cannot drift from the one the configured origins are held to. It is
// also what refuses an address with no scheme, no host or a scheme that is
// not the web's, which is why none of those is asked about here.
func callbackOrigin(redirectURI string) string {
	u, err := url.Parse(strings.TrimSpace(redirectURI))
	if err != nil {
		return ""
	}
	origin, err := identity.ValidateCORSOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return ""
	}
	return origin
}

// postLoginLanding is where a first-party passkey sign-in ends up: the
// cluster's shell when its origin can be named, and the same-origin /me
// when it cannot (memql#4610).
//
// COMPUTED, NEVER SUPPLIED. This is the whole reason the first-party arm can
// do without the relying-party validation the other arm runs: there is no
// caller-named target to validate, because the only target is the one this
// server derives from the cluster domain it was configured with.
//
// The policy itself lives in identity.DefaultPostLoginLanding.
func (s *Server) postLoginLanding(ctx context.Context) string {
	if s == nil {
		return "/me"
	}
	domain := ""
	if s.Store != nil {
		if row, err := s.Store.ReadClusterSettings(ctx); err == nil && row != nil {
			domain = row.ClusterDomain
		}
	}
	return identity.DefaultPostLoginLanding(domain, s.Cfg.BaseURL)
}

// newPasskeyAuthCode mints a one-time OAuth auth code: 32 bytes of
// crypto/rand as base64url, plus the digest that is all the database
// ever sees (issue #3187).
//
// Local rather than borrowed from the magic-link package on purpose.
// magiclink.newAuthCode is unexported, and exporting it would mean
// editing the verifier -- which memql#3407 exists precisely to avoid:
// CreateAuthCode was put on its own so a new factor never has to touch
// the magic-link path. What MUST match is the digest algorithm, and it
// does by construction: hashCode is the same function /oauth/token runs
// on the presented code to find the row.
func newPasskeyAuthCode() (plain, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = base64.RawURLEncoding.EncodeToString(buf)
	return plain, hashCode(plain), nil
}

// passkeyLoginErrorCode maps a login-ceremony failure onto an HTTP
// status and a stable code.
//
// The two credential-resolution outcomes collapse to ONE client-facing
// code (`assertion_rejected`) even though they are separate errors
// internally: telling an unauthenticated caller whether a credential id
// is enrolled here, or enrolled-and-revoked, is an oracle over a value
// that travels in the clear. The audit trail keeps the distinction,
// which is where it is useful.
//
// A credential that could not be read is neither: the answer is to try
// again, and it says nothing of the passkey.
func passkeyLoginErrorCode(err error) (int, string) {
	switch {
	case errors.Is(err, webauthn.ErrChallengeStorage):
		return http.StatusServiceUnavailable, "challenge_unavailable"
	case errors.Is(err, webauthn.ErrCredentialUnread):
		return http.StatusServiceUnavailable, "lookup_failed"
	case errors.Is(err, webauthn.ErrChallengeNotFound):
		return http.StatusBadRequest, "challenge_not_found"
	case errors.Is(err, webauthn.ErrChallengeExpired):
		return http.StatusBadRequest, "challenge_expired"
	case errors.Is(err, webauthn.ErrUserVerification):
		return http.StatusBadRequest, "user_verification_required"
	case errors.Is(err, webauthn.ErrSignCountRegression):
		return http.StatusForbidden, "sign_count_regression"
	case errors.Is(err, webauthn.ErrCredentialUnknown):
		return http.StatusUnauthorized, "assertion_rejected"
	case errors.Is(err, webauthn.ErrCredentialRevoked):
		return http.StatusUnauthorized, "assertion_rejected"
	default:
		return http.StatusUnauthorized, "assertion_rejected"
	}
}
