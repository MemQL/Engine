package web

import (
	"net/http"

	"github.com/MemQL/Engine/component/identity/webauthn"
)

// handleMasterKey answers GET /master-key with the page on which an owner of the
// instance replaces its master key, and watches that end.
//
// It is on the host where the instance's own people sign in, and on no other: the
// key is no account's business. A front door answers as it does to a path that
// nobody serves, and which hosts are front doors is not even asked. Who is an owner,
// and where the replacement stands, is known once a passkey is touched, and the
// script asks for it then (component/identity/http, master_key.go).
func (s *Server) handleMasterKey(w http.ResponseWriter, r *http.Request) {
	if !webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, ""), r.Host) {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "master-key", waitingPage{s.instanceName()})
}
