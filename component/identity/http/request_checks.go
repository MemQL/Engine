package http

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/core/publicerror"
)

// envAllowInsecurePair is the dev-only escape hatch that bypasses the
// HTTPS-required check of requireSecureRequest. The endpoints it guards
// carry credentials, so production deployments must NEVER set this. The
// runtime emits a WARN log every time a request slips through under the
// escape hatch so accidental production toggles surface in the operator's
// log shipper. The name is the one this setting has always had.
const envAllowInsecurePair = "MEMQL_IDENTITY_ALLOW_INSECURE_PAIR"

// requireSecureRequest rejects HTTP-only requests on endpoints that
// must run over TLS. Those endpoints carry credentials in a header or
// in the JSON response, so a plaintext hop here is a credential-leak
// surface. A reverse-proxy fronting plaintext to the binary surfaces
// the deployment posture via X-Forwarded-Proto.
//
// The transport predicate itself lives in identity.RequestIsSecure so
// the enrolment surface (memql#3408) enforces the same rule from the
// same code rather than from a second copy of it; the dev escape hatch
// stays here because it is named per-surface.
//
// Returns true when the request is admissible; writes a 403 and
// returns false otherwise.
func (s *Server) requireSecureRequest(w http.ResponseWriter, r *http.Request) bool {
	if r == nil {
		s.writeEnvelopeError(w, r, http.StatusBadRequest, "bad_request", "no request")
		return false
	}
	if identity.RequestIsSecure(r) {
		return true
	}
	if identity.InsecureTransportEscapeEnabled(envAllowInsecurePair) {
		if s != nil && s.Logger != nil {
			s.Logger.Warn("identity endpoint admitting plaintext request via "+envAllowInsecurePair+"=1; production must leave this unset",
				"path", r.URL.Path,
				"remote", clientIP(r),
			)
		}
		return true
	}
	s.writeCodedError(w, r, http.StatusForbidden, "insecure_transport", "https required")
	return false
}

// requireBearer extracts and verifies the bearer JWT against the
// local issuer. Returns the verified claims on success; writes 401
// and returns ok=false on failure.
//
// AN ASSISTANT'S TOKEN IS REFUSED HERE, so every route behind this function
// refuses it, with the 401 a request without a token gets and the code
// caller_class_rejected. The audit trail has it as assistant_token_refused.
// Every other class is the caller's to judge.
//
// BEYOND THAT IT CHECKS ONLY THE SIGNATURE. Whether the session behind the
// token still stands -- not revoked, its person active, its token not older
// than the person's last change of role -- is a second question, and a caller
// of this function has to ask it: through requireStandingBearer, or through
// sessionStands when it writes its own response (session_standing.go).
// TestEveryBearerRouteAsksWhetherTheSessionStands fails the build on a caller
// that does neither.
func (s *Server) requireBearer(w http.ResponseWriter, r *http.Request) (*identity.AccessTokenClaims, bool) {
	bearer := strings.TrimSpace(extractAuthScheme(r, "Bearer"))
	if bearer == "" {
		s.writeBearerError(w, r, http.StatusUnauthorized, "unauthenticated", "Authorization: Bearer <token> required")
		return nil, false
	}
	claims, err := s.Issuer.VerifyAccessToken(bearer, time.Now().UTC())
	if err != nil {
		s.writeBearerError(w, r, http.StatusUnauthorized, "unauthenticated", "token rejected", "error", err.Error())
		return nil, false
	}
	if strings.TrimSpace(claims.Class) == identity.ClassAssistant {
		s.audit(r, identity.AuditEvent{
			Category: identity.AuditCategoryAuth, Action: "assistant_token_refused", Outcome: identity.AuditOutcomeBlocked,
			FailureReason: "caller_class_" + identity.ClassAssistant,
			ActorUserId:   claims.Subject, TargetType: "session", TargetId: claims.SessionId,
			Detail: map[string]any{"assistant": claims.Assistant, "path": r.URL.Path},
		})
		s.writeBearerError(w, r, http.StatusUnauthorized, codeCallerClassRejected, "an assistant's token is not accepted here",
			standingLine(claims, nil)...)
		return nil, false
	}
	return claims, true
}

// extractAuthScheme returns the token portion of an `Authorization:
// <scheme> <token>` header when the scheme matches case-insensitively;
// returns "" otherwise. Never panics on missing/malformed headers.
func extractAuthScheme(r *http.Request, scheme string) string {
	if r == nil {
		return ""
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		return ""
	}
	parts := strings.Fields(header)
	if len(parts) != 2 {
		return ""
	}
	if !strings.EqualFold(parts[0], scheme) {
		return ""
	}
	return parts[1]
}

// suffix returns the trailing n chars of s.
func suffix(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func (s *Server) logErr(msg string, err error) {
	if s == nil || s.Logger == nil {
		return
	}
	s.Logger.Warn(msg, slog.String("error", err.Error()))
}

// codedErrorResponse is the failure body of the passkey, badge, node
// bootstrap and bearer routes: {success:false, error, errorCode, errorId}.
// error is always publicerror.Message; a client branches on errorCode.
type codedErrorResponse struct {
	Success   bool   `json:"success"`
	Error     string `json:"error"`
	ErrorCode string `json:"errorCode"`
	ErrorId   string `json:"errorId"`
}

// writeCodedError answers a failed request with its code, the fixed message
// and the reference of the one log line that holds diagnosis, the sentence
// this route used to send, and attrs (recordFailure).
func (s *Server) writeCodedError(w http.ResponseWriter, r *http.Request, status int, code, diagnosis string, attrs ...any) {
	ref := s.recordFailure(r, status, code, diagnosis, attrs...)
	writeJSON(w, status, codedErrorResponse{Error: publicerror.Message, ErrorCode: code, ErrorId: ref})
}

// writeBearerError is a refused bearer route's answer (writeCodedError).
func (s *Server) writeBearerError(w http.ResponseWriter, r *http.Request, status int, code, diagnosis string, attrs ...any) {
	s.writeCodedError(w, r, status, code, diagnosis, attrs...)
}
