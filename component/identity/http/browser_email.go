package http

import (
	"context"
	"encoding/json"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"io"
	"net/http"
	"strings"
)

const emailBinding = "__Host-memql-email"

func browserCookie(w http.ResponseWriter, nonce string) {
	age := 600
	if nonce == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: emailBinding, Value: nonce, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

// browserEmailOn is whether people of this instance sign in by a letter in the browser. It
// takes everything that such a sign-in needs, a sender among it.
func (s *Server) browserEmailOn() bool {
	return s.BrowserOrigin != "" && s.BrowserIssuer != nil && s.BrowserIssuer.Sender != nil && s.MLVerifier != nil && s.Issuer != nil && s.Store != nil && s.Abuse != nil && !s.Cfg.LocalPasskeyOnly()
}

// sendsSignInEmails is whether a letter that signs somebody in would really go out from here.
func (s *Server) sendsSignInEmails() bool {
	return s.browserEmailOn() || s.MLIssuer != nil && s.MLIssuer.Sender != nil && !s.Cfg.LocalPasskeyOnly()
}

func (s *Server) mountBrowserEmail(m *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	for _, op := range []string{"methods", "request", "cancel", "complete", "generate", "redeem"} {
		path := "/auth/email/" + op
		var inner http.Handler = http.HandlerFunc(s.browserEmail)
		if op == "request" && s.Abuse != nil {
			inner = s.Abuse.Wrap(inner)
		}
		handler := s.requireJSONBody(inner)
		m.HandleFunc("OPTIONS "+path, wrap(s.cors(s.handleOptions)))
		m.HandleFunc("POST "+path, wrap(s.cors(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			on := s.browserEmailOn() && r.Header.Get("Origin") == s.BrowserOrigin
			if op == "methods" {
				c, _ := r.Cookie(emailBinding)
				transfer := on && s.MLVerifier.TransferEnabled()
				writeJSON(w, 200, map[string]bool{"email": on, "transfer": transfer, "pending": transfer && c != nil && magiclink.BrowserPending(c.Value)})
				return
			}
			if !on || r.URL.RawQuery != "" {
				http.Error(w, "unavailable", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			handler.ServeHTTP(w, r)
		})))
	}
}
func (s *Server) browserEmail(w http.ResponseWriter, r *http.Request) {
	var body struct{ Email, Token, Path, Code string }
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid", 400)
		return
	}
	if r.URL.Path != "/auth/email/redeem" && body.Code != "" {
		http.Error(w, "invalid", 400)
		return
	}
	switch r.URL.Path {
	case "/auth/email/cancel":
		if c, err := r.Cookie(emailBinding); err == nil {
			s.MLVerifier.CancelBrowser(r.Context(), s.BrowserOrigin, c.Value, clientIP(r))
		}
		browserCookie(w, "")
	case "/auth/email/request":
		email := strings.ToLower(strings.TrimSpace(body.Email))
		if body.Path == "" {
			body.Path = "/"
		}
		if !magiclink.BrowserPathAllowed(body.Path) || email == "" || len(email) > 254 || body.Token != "" {
			http.Error(w, "invalid", 400)
			return
		}
		nonce, err := s.BrowserIssuer.QueueBrowser(r.Context(), s.BrowserOrigin, body.Path, email, clientIP(r), r.UserAgent())
		if err != nil {
			http.Error(w, "busy", 503)
			return
		}
		browserCookie(w, nonce)
	case "/auth/email/generate":
		if body.Email != "" || body.Path != "" {
			http.Error(w, "invalid", 400)
			return
		}
		var nonce string
		if c, err := r.Cookie(emailBinding); err == nil {
			nonce = c.Value
		}
		code, seconds, err := s.MLVerifier.GenerateBrowserCode(r.Context(), s.BrowserOrigin, body.Token, nonce, clientIP(r), r.UserAgent())
		if err != nil {
			http.Error(w, "unavailable", 401)
			return
		}
		writeJSON(w, 200, map[string]any{"code": code, "seconds": seconds})
		return
	case "/auth/email/complete", "/auth/email/redeem":
		c, err := r.Cookie(emailBinding)
		if err != nil {
			http.Error(w, "unavailable", 401)
			return
		}
		var user *identity.UserRow
		action := "magic_link_completed"
		if r.URL.Path == "/auth/email/redeem" {
			if body.Email != "" || body.Path != "" || body.Token != "" || len(body.Code) != 8 || strings.Trim(body.Code, "0123456789") != "" {
				http.Error(w, "invalid", 400)
				return
			}
			user, err = s.MLVerifier.RedeemBrowserCode(r.Context(), s.BrowserOrigin, body.Code, c.Value, clientIP(r))
			action = "magic_link_code_completed"
		} else {
			user, err = s.MLVerifier.FinishBrowser(r.Context(), s.BrowserOrigin, body.Token, c.Value, clientIP(r), r.UserAgent())
		}
		if err != nil {
			http.Error(w, "unavailable", 401)
			return
		}
		// The session is for the person as the letter found them (identity.Store.AsRead).
		r = r.WithContext(identity.ContextWithPersonAsRead(r.Context(), user, nil))
		subject := browserSessionSubject{UserId: user.ID, Email: user.PrimaryEmail, IdentityId: s.MLVerifier.LetterIdentity(r.Context(), user.ID, user.PrimaryEmail),
			lookup: func(context.Context) (*identity.UserRow, error) { return user, nil }}
		if err = s.startBrowserSession(w, r, subject, action); err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		browserCookie(w, "")
	default:
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
