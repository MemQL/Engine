package http

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// session_row.go -- THE seam where a v1:identity:authSession row is created
// (memql#4303 / #4305).
//
// Both of the identity service's session paths run through here:
//
//	issueSessionForUser  the /oauth/token grants (authorization_code, device)
//	startBrowserSession  the first-party cookie (magic link, passkey web login,
//	                     upstream OIDC)
//
// An ASSISTANT'S session is the one that does not (startConnection in
// assistant_token.go). It is no sign-in: it has a limit of its own, and it
// accepts no legal documents. Its person is told of it by the same notice.
//
// One function rather than two call sites, because two would drift on the
// first change and the drift would be invisible: a session that skipped the
// notification looks exactly like a session nobody signed in to. That is not
// hypothetical -- the browser-cookie path skipped the ROW entirely until
// memql#4303, and the consequence (a session its owner could neither see nor
// revoke) went unnoticed for the whole life of the feature.
//
// The same seam records the legal-document versions the sign-in accepted
// (recordLegalAcceptance below), for the same reason: a path that skipped the
// record would read as a person who never signed in.

// sessionRowInput names everything a session row needs. The caller has
// already decided who signed in and how.
type sessionRowInput struct {
	SessionId   string
	Subject     string
	UserId      string
	IdentityId  string
	TokenHash   string
	RefreshHash string // of the first refresh token
	Source      string
	ClientLabel string
	ExpiresAt   string
	Email       string
	Now         time.Time
	// ClientId is the registered client a token grant issues the session
	// to, whose session limit the row is held to. Empty for the
	// first-party cookie, which no client holds.
	ClientId string
}

// toItsEnd returns the request for what is left to do once a code is being made or
// used up, or a session written or ended (identity.ContextToItsEnd).
//
// Before a sign-in begins with that, the end of its request is the end of it. Where
// the step before tolerates a failure, the caller asks whether the request is over.
//
// Every caller of createSessionRow goes on with it. So do an assistant's exchange, its
// approval and the ending of its connection, a start of replacing the master key, a
// sign-out, and what records the use of a passkey. A sign-out over a stream goes on in
// the same way (component/grpc/auth_session_handlers.go).
func toItsEnd(r *http.Request) (*http.Request, context.CancelFunc) {
	ctx, cancel := identity.ContextToItsEnd(r.Context())
	return r.WithContext(ctx), cancel
}

// createSessionRow persists the row and notifies the account.
//
// A PERSIST FAILURE IS FATAL to the sign-in and a NOTIFY FAILURE IS NOT, and
// the asymmetry is deliberate. A session with no row cannot be seen or
// revoked by the person it belongs to, so minting one silently is worse than
// refusing to sign in. A session nobody was emailed about is a session that
// works, held by somebody who will find it on their profile page instead.
//
// THE FIRST REFRESH TOKEN GOES ON THE ROW IN THE SAME WRITE. In a second one it
// could fail on its own, and the person would be signed out without a word when
// their first access token ran out.
//
// A session issued to a registered client is held to the client's session
// limit: at the limit the row is not written, the error is
// identity.ErrSessionLimitReached, and the caller hands out no credentials.
func (s *Server) createSessionRow(ctx context.Context, r *http.Request, in sessionRowInput) error {
	if s == nil || s.Store == nil {
		return nil
	}
	if err := s.Store.CreateClientAuthSession(ctx, s.sessionLimit(ctx, in.ClientId), identity.NewAuthSession{
		SessionId:        in.SessionId,
		Subject:          in.Subject,
		TokenHash:        in.TokenHash,
		RefreshTokenHash: in.RefreshHash,
		Source:           in.Source,
		UserId:           in.UserId,
		IdentityId:       in.IdentityId,
		ClientLabel:      in.ClientLabel,
		ExpiresAt:        in.ExpiresAt,
		ClientId:         in.ClientId,
	}); err != nil {
		return err
	}
	s.recordLegalAcceptance(r, in)
	s.notifyNewSession(r, newSessionNotice{
		SessionId:   in.SessionId,
		UserId:      in.UserId,
		Email:       in.Email,
		Source:      in.Source,
		ClientLabel: in.ClientLabel,
		At:          in.Now,
	})
	return nil
}

// sessionLimit is how many live sessions the registered client allows one
// person, resolved as the token endpoint resolves the client; zero is none.
// The first-party cookie has no client and so no limit.
func (s *Server) sessionLimit(ctx context.Context, clientId string) int {
	if clientId == "" {
		return 0
	}
	client := identity.ResolveClient(ctx, s.Cfg, s.Store, clientId)
	if client == nil {
		return 0
	}
	return client.MaxActiveSessions
}

// sessionLimitMessage is what a sign-in refused at the limit is told.
const sessionLimitMessage = "sign-in limit reached"

// refusedAtSessionLimit reports whether err is the client's session limit
// refusing a sign-in, and audits the refusal when it is. The caller answers
// it in its grant's own error shape.
func (s *Server) refusedAtSessionLimit(r *http.Request, err error, userId, clientId, source string) bool {
	if !errors.Is(err, identity.ErrSessionLimitReached) {
		return false
	}
	s.audit(r, identity.AuditEvent{
		Category:      identity.AuditCategoryAuth,
		Action:        "session_limit_reached",
		TargetType:    "user",
		TargetId:      userId,
		ActorUserId:   userId,
		Outcome:       identity.AuditOutcomeBlocked,
		FailureReason: "session_limit",
		Detail:        map[string]any{"clientId": clientId, "source": source},
	})
	return true
}

// recordLegalAcceptance appends the legal-document versions in force that
// the account has not yet accepted, once per version, and audits what it did.
//
// NEVER FATAL, and the asymmetry with the row above is deliberate: a session
// with no row cannot be seen or revoked, so it must not exist; a sign-in whose
// acceptance record failed to write is still the acceptance the terms
// describe (a person accepts by signing in), and the record is evidence of
// it, which the next sign-in writes because recording is per version. Failing
// the sign-in would turn a bookkeeping outage into a lockout. The failure is
// logged and audited so it is not silent.
//
// Nil LegalDocuments means no documents are wired -- an engine-less harness,
// a test that models only the session row -- and nothing is read or written.
func (s *Server) recordLegalAcceptance(r *http.Request, in sessionRowInput) {
	if s == nil || s.Store == nil || s.LegalDocuments == nil || strings.TrimSpace(in.UserId) == "" {
		return
	}
	docs := s.LegalDocuments()
	if len(docs) == 0 {
		return
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	recorded, err := s.Store.RecordLegalAcceptance(r.Context(), in.UserId, docs, clientIP(r), in.SessionId, now)
	ev := identity.AuditEvent{
		Category:    identity.AuditCategoryIdentity,
		Action:      "legal_acceptance_recorded",
		TargetType:  "user",
		TargetId:    in.UserId,
		ActorUserId: in.UserId,
		TargetEmail: in.Email,
		Outcome:     identity.AuditOutcomeSuccess,
		Detail: map[string]any{
			"sessionId": in.SessionId,
			"source":    in.Source,
		},
	}
	if err != nil {
		ev.Action = "legal_acceptance_record_failed"
		ev.Outcome = identity.AuditOutcomeFailure
		ev.FailureReason = "write_failed"
		if s.Logger != nil {
			s.Logger.Warn("legal_acceptance_record_failed",
				"user_id", in.UserId, "session_id", in.SessionId, "error", err.Error())
		}
		s.audit(r, ev)
		return
	}
	if len(recorded) == 0 {
		// Every version in force was already on the record: the ordinary
		// sign-in, and not an event.
		return
	}
	documents := make([]map[string]any, 0, len(recorded))
	for _, e := range recorded {
		documents = append(documents, map[string]any{"documentType": e.DocumentType, "version": e.Version})
	}
	ev.Detail["documents"] = documents
	s.audit(r, ev)
}

// newSessionNotice is the local shape of one notification.
type newSessionNotice struct {
	SessionId   string
	UserId      string
	Email       string
	Source      string
	ClientLabel string
	At          time.Time
}

// notifyNewSession sends the new-sign-in email and audits the outcome.
//
// REFRESH ROTATIONS NEVER REACH HERE, which is the property that keeps the
// message meaningful. A rotation is the same session continuing; if every
// silent background refresh mailed the account, the one message that matters
// would be buried under dozens that do not. Rotation goes through
// RotateAuthSession, which creates no row and calls nothing here.
func (s *Server) notifyNewSession(r *http.Request, n newSessionNotice) {
	if s == nil || s.SignInNotifier == nil {
		return
	}
	email := n.Email
	if email == "" && s.Store != nil && n.UserId != "" {
		if user, err := s.Store.LookupUserById(r.Context(), n.UserId); err == nil && user != nil {
			email = user.PrimaryEmail
		}
	}
	if email == "" {
		// Nothing to send to. Not an error: a session can legitimately
		// precede the user row on a first-time login, and a message with no
		// recipient is not a failure worth an audit row.
		return
	}
	at := n.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	brand := s.Cfg.BrandName
	if brand == "" {
		brand = "MemQL"
	}
	notice := identity.SignInNotice{
		SessionId:   n.SessionId,
		UserId:      n.UserId,
		Email:       email,
		Source:      n.Source,
		ClientLabel: n.ClientLabel,
		SourceIP:    clientIP(r),
		At:          at,
		BrandName:   brand,
	}

	err := s.SignInNotifier.SendNewSignIn(r.Context(), notice)
	ev := identity.AuditEvent{
		Category:    identity.AuditCategoryAuth,
		Action:      "sign_in_notification_sent",
		TargetType:  "session",
		TargetId:    n.SessionId,
		ActorUserId: n.UserId,
		TargetEmail: email,
		SourceIP:    clientIP(r),
		UserAgent:   n.ClientLabel,
		Outcome:     identity.AuditOutcomeSuccess,
	}
	if err != nil {
		ev.Outcome = identity.AuditOutcomeFailure
		ev.FailureReason = "delivery_failed"
		if s.Logger != nil {
			s.Logger.Warn("sign_in_notification_failed",
				"session_id", n.SessionId, "error", err.Error())
		}
	}
	s.audit(r, ev)
}
