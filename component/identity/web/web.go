// Package web serves the sign-in node's own pages:
//
//	GET /authorize               -- the connect page: an assistant asks to act as a person;
//	                                and the sign-in page: a tool on the person's own computer
//	                                asks to sign in as them
//	GET /authorize/letter        -- a new passkey for somebody who asked for a letter on the
//	                                connect page, and the way back to it
//	GET /passkeys                -- the passkeys that let a person in, who may remove each
//	GET /recover                 -- a new passkey for somebody who has only their recovery key left
//	GET /connections             -- the assistants that can act as a person, who may end each
//	GET /approve                 -- what an app asks a person to approve or decline (by its id)
//	GET /invitation              -- who invites a person, into which account (by the code in its link)
//	GET /assistant/static/{file} -- the pages' scripts and styles
//
// The node draws them itself, so a person can answer an assistant, a tool or a device,
// and end what they approved, on an instance that has no other screen. A page shows the
// instance's name and nobody's logo: who the person is, and so which company
// they belong to, is not known before they touch their passkey.
package web

import (
	"cmp"
	"log/slog"
	"net/http"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// contentSecurityPolicy lets a page load the instance's own scripts and styles
// and call the instance, and nothing else. No page holds anything inline. forms is
// where a form may go, and a browser holds one that a script sends to it too.
func contentSecurityPolicy(forms string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
		"frame-ancestors 'none'; base-uri 'none'; form-action " + forms
}

// Server serves the pages. Doors may be nil: no account then has a front door. Store
// is where the requests are that people are asked to approve. Without Invitations no link
// of one opens a page. EmailSignInAt is the origin of the screen that signs people in by a
// letter, "" where the node sends none.
type Server struct {
	Cfg           identity.Config
	Doors         *identity.DoorResolver
	Store         *identity.Store
	Invitations   Invitations
	EmailSignInAt string
	Logger        *slog.Logger
}

// On says whether an instance has the pages for its assistants and what goes with them:
// a person's connections, what an app or a device asks them to approve, and their
// invitation. It has none when it accepts no assistant, or its settings give people no
// web address to sign in at. The sign-in page for a tool and the pages of a person's
// passkeys and of their recovery key are not among them (Mount).
func On(cfg identity.Config) bool {
	return cfg.AssistantsOn() && webauthn.SignInOrigin(cfg.BaseURL, "") != ""
}

// Mount registers the pages, and nothing when the settings give people no web
// address to sign in at. A tool may ask on every instance that has one, and people
// have passkeys there. The rest is there while the instance accepts an assistant (On).
func (s *Server) Mount(mux *http.ServeMux) {
	if s == nil || mux == nil || webauthn.SignInOrigin(s.Cfg.BaseURL, "") == "" {
		return
	}
	mux.HandleFunc("GET /authorize", withPageHeaders(s.handleAuthorize))
	mux.HandleFunc("GET /passkeys", withPageHeaders(s.handlePasskeys))
	mux.HandleFunc("GET /recover", withPageHeaders(s.handleRecover))
	mux.HandleFunc("GET /assistant/static/{file}", withPageHeaders(handleStatic))
	if !On(s.Cfg) {
		// A program asks for this script to learn whether requests are answered here,
		// before it sends a person to their page. So it is not there without the page.
		mux.HandleFunc("GET /assistant/static/approve.js", withPageHeaders(http.NotFound))
	} else {
		mux.HandleFunc("GET "+magiclink.ConnectLetterPath, withPageHeaders(s.handleLetter))
		mux.HandleFunc("GET /connections", withPageHeaders(s.handleConnections))
		mux.HandleFunc("GET /approve", withPageHeaders(s.handleApprove))
		if s.Invitations != nil {
			mux.HandleFunc("GET /invitation", withPageHeaders(s.invitationHandler()))
		}
	}
}

// withPageHeaders gives every answer of a route the headers the node's other
// routes have, and over them the stricter ones of a page. A page's address
// holds what an assistant or a tool sent, or opens a request, so it is kept in no cache
// and named to no other site. No page has a form that goes anywhere, but for the one of
// a tool (answerTool).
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
