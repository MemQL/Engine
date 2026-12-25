// Package web serves the sign-in node's own pages:
//
//	GET /authorize               -- the connect page: an assistant asks to act as a person;
//	                                and the sign-in page: a tool on the person's own computer
//	                                asks to sign in as them
//	GET /connections             -- the assistants that can act as a person, who may end each
//	GET /master-key              -- an owner replaces the key that seals the instance's secrets
//	GET /assistant/static/{file} -- the pages' scripts and styles
//
// The node draws them itself, so a person can answer an assistant or a tool, end what
// they approved, and replace the key, on an instance that has no other screen. A page
// shows the instance's name and nobody's logo: who the person is, and so which company
// they belong to, is not known before they touch their passkey.
package web

import (
	"cmp"
	"log/slog"
	"net/http"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// contentSecurityPolicy lets a page load the instance's own scripts and styles
// and call the instance, and nothing else. No page holds anything inline. forms is
// where a form may go, and a browser holds one that a script sends to it too.
func contentSecurityPolicy(forms string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
		"frame-ancestors 'none'; base-uri 'none'; form-action " + forms
}

// Server serves the pages. Doors may be nil: no account then has a front door.
type Server struct {
	Cfg    identity.Config
	Doors  *identity.DoorResolver
	Logger *slog.Logger
}

// Mount registers the pages, and nothing when the settings give people no web
// address to sign in at. A tool may ask on every instance that has one, and an owner
// may replace the key there. The page of a person's connections is there while the
// instance accepts an assistant.
func (s *Server) Mount(mux *http.ServeMux) {
	if s == nil || mux == nil || webauthn.SignInOrigin(s.Cfg.BaseURL, "") == "" {
		return
	}
	mux.HandleFunc("GET /authorize", withPageHeaders(s.handleAuthorize))
	mux.HandleFunc("GET /master-key", withPageHeaders(s.handleMasterKey))
	mux.HandleFunc("GET /assistant/static/{file}", withPageHeaders(handleStatic))
	if s.Cfg.AssistantsOn() {
		mux.HandleFunc("GET /connections", withPageHeaders(s.handleConnections))
	}
}

// withPageHeaders gives every answer of a route the headers the node's other
// routes have, and over them the stricter ones of a page. A page's address
// holds what an assistant or a tool sent, so it is kept in no cache and named to no
// other site. No page has a form that goes anywhere, but for the one of a tool
// (answerTool).
func withPageHeaders(next http.HandlerFunc) http.HandlerFunc {
	return abuse.SecurityHeadersHandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy("'none'"))
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		next(w, r)
	})
}

// originOf is the sign-in origin a request came to: the issuer's, or that of an
// account's live front door. It answers a request to any other host itself, and one
// whose host may be a front door's while nobody can read which those are.
//
// The Host header only picks between the hosts that the settings and the live
// doors name. No address is built from the header itself.
func (s *Server) originOf(w http.ResponseWriter, r *http.Request) (origin string, ok bool) {
	if issuer := webauthn.SignInOrigin(s.Cfg.BaseURL, ""); webauthn.OnHost(issuer, r.Host) {
		return issuer, true
	}
	reservedName, err := s.Doors.NameAt(r.Context(), r.Host)
	if err != nil {
		s.failOnDoors(w, r, err)
		return "", false
	}
	if reservedName == "" {
		http.NotFound(w, r)
		return "", false
	}
	return webauthn.SignInOrigin(s.Cfg.BaseURL, reservedName), true
}

// instanceName is what the pages call this instance.
func (s *Server) instanceName() string {
	return cmp.Or(identity.ShownName(s.Cfg.BrandName), "MemQL")
}
