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
func (s *Server) mountBrowserEmail(m *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	for _, op := range []string{"methods", "request", "cancel", "complete"} {
		path := "/auth/email/" + op
		var inner http.Handler = http.HandlerFunc(s.browserEmail)
		if op == "request" && s.Abuse != nil {
			inner = s.Abuse.Wrap(inner)
		}
		handler := s.requireJSONBody(inner)
		m.HandleFunc("OPTIONS "+path, wrap(s.cors(s.handleOptions)))
		m.HandleFunc("POST "+path, wrap(s.cors(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			on := s.BrowserOrigin != "" && r.Header.Get("Origin") == s.BrowserOrigin && s.BrowserIssuer != nil && s.BrowserIssuer.Sender != nil && s.MLVerifier != nil && s.Issuer != nil && s.Store != nil && s.Abuse != nil && !s.Cfg.LocalPasskeyOnly()
			if op == "methods" {
				writeJSON(w, 200, map[string]bool{"email": on})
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
	var body struct{ Email, Token, Path string }
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF {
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
	case "/auth/email/complete":
		c, err := r.Cookie(emailBinding)
		if err != nil {
			http.Error(w, "unavailable", 401)
			return
		}
		user, err := s.MLVerifier.FinishBrowser(r.Context(), s.BrowserOrigin, body.Token, c.Value, clientIP(r), r.UserAgent())
		if err != nil {
			http.Error(w, "unavailable", 401)
			return
		}
		subject := browserSessionSubject{UserId: user.ID, Email: user.PrimaryEmail, lookup: func(context.Context) (*identity.UserRow, error) { return user, nil }}
		if err = s.startBrowserSession(w, r, subject, "magic_link_completed"); err != nil {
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
