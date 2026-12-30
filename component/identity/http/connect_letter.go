package http

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/MemQL/Engine/core/publicerror"
)

// connect_letter.go -- "Sign in by email" on the connect page.
//
// An assistant is approved with a passkey and with nothing else (assistant_connect.go). A letter
// approves nothing here and starts no session. It lets whoever has no passkey at hand add one,
// and leads back to the request that they had begun, which they then approve with it.
//
//	request   sends the letter
//	complete  takes its link, in the browser that asked for it
//	code      gives a code for a link that was opened in another browser
//	redeem    takes that code, in the browser that asked for the letter
//	cancel    ends the letter that its page asked for
//
// The letters and their limits are those of the shell's sign-in (browser_email.go). What was
// asked for stands on the letter's row, so nothing that the browser sends back can change it.

// connectLetterCookie is what binds a letter to the browser that asked for it.
const connectLetterCookie = "__Host-memql-connect"

// ConnectLetterRequest is the body of these requests. Each reads the fields that it needs.
type ConnectLetterRequest struct {
	Email string `json:"email"`

	// What the page was drawn for, as for a passkey (WebAuthnLoginBeginRequest).
	ClientId            string `json:"clientId"`
	RedirectURI         string `json:"redirectUri"`
	State               string `json:"state"`
	CodeChallenge       string `json:"codeChallenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod"`
	Resource            string `json:"resource"`

	Token string `json:"token"`
	Code  string `json:"code"`

	// Letter is the one that "cancel" ends (ConnectLetterAnswer).
	Letter string `json:"letter"`
}

// ConnectLetterAnswer is the answer to them.
type ConnectLetterAnswer struct {
	Success bool `json:"success"`

	// Once a letter is asked for: its id, which is made anew each time and says nothing about
	// the address, and whether a code is taken too.
	Letter string `json:"letter,omitempty"`
	Codes  bool   `json:"codes,omitempty"`

	// Code is for the browser that asked for the letter, for so many Seconds.
	Code    string `json:"code,omitempty"`
	Seconds int    `json:"seconds,omitempty"`

	// EnrolmentCode adds one passkey for Person. ReturnTo is the address of the request on this
	// host, and Assistant who asks in it.
	EnrolmentCode string `json:"enrolmentCode,omitempty"`
	Person        string `json:"person,omitempty"`
	HasPasskey    bool   `json:"hasPasskey,omitempty"`
	Assistant     string `json:"assistant,omitempty"`
	ReturnTo      string `json:"returnTo,omitempty"`
}

func (s *Server) mountConnectLetter(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	for step, does := range map[string]http.HandlerFunc{
		"request": s.askConnectLetter, "complete": s.finishConnectLetter, "redeem": s.finishConnectLetter,
		"code": s.connectLetterCode, "cancel": s.cancelConnectLetter,
	} {
		var inner http.Handler = does
		if step == "request" && s.Abuse != nil {
			inner = s.Abuse.Wrap(inner)
		}
		inner = s.requireJSONBody(inner)
		mux.HandleFunc("POST "+magiclink.ConnectLetterPath+"/"+step, wrap(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			page := webauthn.SignInOrigin(s.Cfg.BaseURL, "")
			if !s.browserEmailOn() || page == "" || !webauthn.OnHost(page, r.Host) || r.Header.Get("Origin") != page {
				s.writeCodedError(w, r, http.StatusForbidden, "letters_unavailable", "no letter is sent from here, or not for this page")
				return
			}
			inner.ServeHTTP(w, r)
		}))
	}
}

// askConnectLetter sends a letter to the address, if it may have one. The answer is the same
// for every address, and given before anybody looks it up.
func (s *Server) askConnectLetter(w http.ResponseWriter, r *http.Request) {
	var body ConnectLetterRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	a := approval{asked: webauthn.OAuthContext{ClientId: body.ClientId, RedirectURI: body.RedirectURI, State: body.State,
		CodeChallenge: body.CodeChallenge, CodeChallengeMethod: body.CodeChallengeMethod, Resource: body.Resource}}
	if refused := s.checkLetterRequest(r, &a); refused != nil {
		s.refuseConnect(w, r, a, refused)
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || len(email) > 254 {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "no address, or one that is too long")
		return
	}
	s.endConnectLetter(r, magiclink.BrowserLetterID(connectLetterNonce(r)))
	nonce, err := s.BrowserIssuer.QueueConnect(r.Context(), webauthn.SignInOrigin(s.Cfg.BaseURL, ""), askedFor(a.asked), email, clientIP(r), r.UserAgent())
	if err != nil {
		w.Header().Set("Retry-After", "5")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "letters_busy", "the letter was not taken", "error", err.Error())
		return
	}
	setConnectLetterCookie(w, nonce)
	writeJSON(w, http.StatusOK, ConnectLetterAnswer{Success: true, Letter: magiclink.BrowserLetterID(nonce), Codes: s.MLVerifier.TransferEnabled()})
}

// checkLetterRequest holds a request to the settings of this moment, as a touch is held to
// them. A front door on a host of its own has its passkeys there, and no letter leads to it.
func (s *Server) checkLetterRequest(r *http.Request, a *approval) *connectRefusal {
	if refused := s.checkAssistantRequest(r.Context(), a); refused != nil {
		return refused
	}
	if !webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, a.frontDoor), r.Host) {
		return &connectRefusal{status: http.StatusBadRequest, code: "invalid_target", reason: "letter_for_another_host",
			diagnosis: "the people of this door sign in on another host"}
	}
	return nil
}

// finishConnectLetter takes a link, or the code for one, in the browser that asked for the
// letter. It answers with what adds a passkey, and the way back to the request.
func (s *Server) finishConnectLetter(w http.ResponseWriter, r *http.Request) {
	var body ConnectLetterRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	ctx, page, nonce := r.Context(), webauthn.SignInOrigin(s.Cfg.BaseURL, ""), connectLetterNonce(r)
	var person *identity.UserRow
	var asked, action string
	var err error
	typed := strings.HasSuffix(r.URL.Path, "/redeem")
	if typed {
		action = "magic_link_code_completed"
		person, asked, err = s.MLVerifier.RedeemConnectCode(ctx, page, body.Code, nonce, clientIP(r))
	} else {
		action = "magic_link_completed"
		person, asked, err = s.MLVerifier.FinishConnect(ctx, page, body.Token, nonce, clientIP(r), r.UserAgent())
	}
	a := approval{asked: requestIn(asked)}
	switch {
	case err == nil:
	case !errors.Is(err, magiclink.ErrInvalidToken):
		s.failSpentLetter(w, r, a, "who follows the letter could not be let in", err)
		return
	case typed:
		s.writeCodedError(w, r, http.StatusUnauthorized, "code_wrong", "the code is not one for a letter of this browser", "error", err.Error())
		return
	case s.MLVerifier.ConnectElsewhere(ctx, page, body.Token, nonce, clientIP(r), r.UserAgent()):
		code := "letter_elsewhere"
		if !s.MLVerifier.TransferEnabled() {
			code = "letter_elsewhere_only" // and no code can be had for it
		}
		s.writeCodedError(w, r, http.StatusConflict, code, "the letter was asked for in another browser")
		return
	default:
		s.writeCodedError(w, r, http.StatusGone, "letter_over", "the link is unknown, used, called off or run out", "error", err.Error())
		return
	}
	setConnectLetterCookie(w, "")
	ctx = identity.ContextWithPersonAsRead(ctx, person, nil)
	a.userId, a.identityId = person.ID, s.MLVerifier.LetterIdentity(ctx, person.ID, person.PrimaryEmail)
	if refused := s.checkLetterRequest(r, &a); refused != nil && refused.err != nil {
		s.failSpentLetter(w, r, a, refused.diagnosis, refused.err)
		return
	} else if refused != nil {
		s.refuseConnect(w, r, a, &connectRefusal{status: http.StatusGone, code: "request_ended", reason: refused.code, diagnosis: refused.diagnosis})
		return
	}
	client, _ := s.Cfg.AssistantClient(a.asked.ClientId)
	answer := ConnectLetterAnswer{Success: true, Person: personName(person), ReturnTo: wayBackTo(a.asked),
		Assistant: cmp.Or(identity.ShownName(client.Name), client.Assistant)}
	if answer.HasPasskey, err = s.Store.HasPasskey(ctx, person.ID); err != nil {
		s.failSpentLetter(w, r, a, "whether the person has a passkey cannot be read", err)
		return
	}
	var enrolmentID string
	if answer.EnrolmentCode, enrolmentID, err = s.passkeyByLetter(ctx, person, clientIP(r)); err != nil {
		s.failSpentLetter(w, r, a, "what adds the passkey could not be made", err)
		return
	}
	s.audit(r, identity.AuditEvent{Category: identity.AuditCategoryAuth, Action: action, Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: a.userId, ActorIdentity: a.identityId, TargetType: "oauthClient", TargetId: a.asked.ClientId,
		Detail: map[string]any{"for": "a passkey", "enrolmentTokenId": enrolment.CanonicalId(enrolmentID)}})
	writeJSON(w, http.StatusOK, answer)
}

// failSpentLetter answers a failure of this node after the letter was used up. The same letter
// cannot be tried again, so the answer has the way back, where the person asks for a new one.
// Whose access has changed since the letter was read is refused, and no failure. It may have
// ended, or they were signed out everywhere, or have another role (identity.ErrAccessEnded). The
// page of the request says which it is, if it matters there.
func (s *Server) failSpentLetter(w http.ResponseWriter, r *http.Request, a approval, diagnosis string, err error) {
	setConnectLetterCookie(w, "")
	event := connectRefused(a)
	status, code := http.StatusForbidden, "access_changed"
	if !errors.Is(err, identity.ErrAccessEnded) {
		status, code = http.StatusInternalServerError, "letter_spent"
		event.Outcome = identity.AuditOutcomeFailure
	}
	event.FailureReason = code
	s.audit(r, event)
	ref := s.recordFailure(r, status, code, diagnosis, "client_id", a.asked.ClientId, "error", err.Error())
	writeJSON(w, status, struct {
		codedErrorResponse
		ReturnTo string `json:"returnTo"`
	}{codedErrorResponse{Error: publicerror.Message, ErrorCode: code, ErrorId: ref}, wayBackTo(a.asked)})
}

// passkeyByLetter makes the code that adds one passkey for somebody who has just followed a
// letter. Whoever signs in by one may add a passkey for as long (identity.MayAddAnotherPasskey),
// and make themselves a link for it. This is such a link's code, and nothing else.
func (s *Server) passkeyByLetter(ctx context.Context, person *identity.UserRow, ip string) (code, id string, _ error) {
	plain, hash, err := enrolment.Mint()
	if err != nil {
		return "", "", err
	}
	if id, err = enrolment.NewId(); err != nil {
		return "", "", err
	}
	return plain, id, s.Store.AsRead(ctx, func(ctx context.Context) error {
		return (&enrolment.Store{Engine: s.Store.Engine, Logger: s.Logger}).
			Create(ctx, id, person.ID, hash, person.ID, time.Now().UTC().Add(identity.FreshSignInWindow), ip)
	})
}

// connectLetterCode gives whoever opened the link in another browser a code to type where the
// letter was asked for. Here it does nothing else.
func (s *Server) connectLetterCode(w http.ResponseWriter, r *http.Request) {
	var body ConnectLetterRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	code, seconds, err := s.MLVerifier.ConnectCode(r.Context(), webauthn.SignInOrigin(s.Cfg.BaseURL, ""), body.Token, connectLetterNonce(r), clientIP(r), r.UserAgent())
	if err != nil {
		s.writeCodedError(w, r, http.StatusGone, "letter_over", "there is no code for this link", "error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ConnectLetterAnswer{Success: true, Code: code, Seconds: seconds})
}

// cancelConnectLetter ends the letter that a page asked for. The browser keeps the cookie of the
// last one alone, which another tab may have asked for: that one stays, and its cookie too.
func (s *Server) cancelConnectLetter(w http.ResponseWriter, r *http.Request) {
	var body ConnectLetterRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	if s.endConnectLetter(r, body.Letter) {
		setConnectLetterCookie(w, "")
	}
	writeJSON(w, http.StatusOK, ConnectLetterAnswer{Success: true})
}

// endConnectLetter spends a letter by its id, and says whether it is the one that this browser's
// cookie is for. No other is ended. The answer does not wait for it: how long it takes would say
// whether a letter had gone out.
func (s *Server) endConnectLetter(r *http.Request, letter string) bool {
	nonce := connectLetterNonce(r)
	if letter == "" || magiclink.BrowserLetterID(nonce) != letter {
		return false
	}
	page, ip := webauthn.SignInOrigin(s.Cfg.BaseURL, ""), clientIP(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	go func() {
		defer cancel()
		s.MLVerifier.CancelBrowser(ctx, page, nonce, ip)
	}()
	return true
}

func connectLetterNonce(r *http.Request) string {
	if c, err := r.Cookie(connectLetterCookie); err == nil {
		return c.Value
	}
	return ""
}

// setConnectLetterCookie keeps nonce for as long as a letter can live, and "" drops it.
func setConnectLetterCookie(w http.ResponseWriter, nonce string) {
	age := 600
	if nonce == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: connectLetterCookie, Value: nonce, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

// askedFor is an assistant's request as the query of its address, and requestIn reads it back.
func askedFor(asked webauthn.OAuthContext) string {
	return url.Values{
		"response_type": {"code"}, "client_id": {asked.ClientId}, "redirect_uri": {asked.RedirectURI}, "state": {asked.State},
		"code_challenge": {asked.CodeChallenge}, "code_challenge_method": {asked.CodeChallengeMethod}, "resource": {asked.Resource},
	}.Encode()
}

// wayBackTo is the address of a request on this host, where its page is drawn again.
func wayBackTo(asked webauthn.OAuthContext) string { return "/authorize?" + askedFor(asked) }

func requestIn(asked string) webauthn.OAuthContext {
	q, _ := url.ParseQuery(asked)
	return webauthn.OAuthContext{ClientId: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"), State: q.Get("state"),
		CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"), Resource: q.Get("resource")}
}
