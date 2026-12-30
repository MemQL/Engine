package web

import (
	"net/http"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// recoverPage is what the page at /recover shows. SignIn is where the person signs in once
// they have a passkey again, "" when nothing says where.
type recoverPage struct {
	Instance string
	SignIn   string
	Places   bool // places decide, so the day begins with the letter
}

// SignInHost is the host that SignIn names, for the person to read.
func (p recoverPage) SignInHost() string { return invitationPage{SignIn: p.SignIn}.SignInHost() }

// handleRecover answers GET /recover with the page on which somebody who cannot sign in any
// more adds a passkey with their recovery key.
//
// The page knows nothing of the key: the person types it, and the script takes it to the node
// (component/identity/http, webauthn_recovery.go). It is never in an address, and so in no
// history and no log.
func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request) {
	// As on the page of an invitation: nobody else holds this tab, and the passkey that is
	// made here belongs to the issuer's host.
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	if !webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, ""), r.Host) {
		http.NotFound(w, r)
		return
	}
	page := recoverPage{Instance: s.instanceName(), Places: auth.PlacesDecide()}
	page.SignIn, _ = s.signInAt()
	s.render(w, r, http.StatusOK, "recover", page)
}
