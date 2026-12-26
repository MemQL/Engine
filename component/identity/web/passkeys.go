package web

import "net/http"

// passkeysPage is what the page at /passkeys shows until its script has asked the node for
// more.
type passkeysPage struct {
	Instance string
}

// handlePasskeys answers GET /passkeys with the page on which a person removes a passkey that
// they no longer have, and the owner of the instance one of somebody else's.
//
// It is on every sign-in host and says nothing about anybody, for the reasons that the page of
// a person's connections has (handleConnections). The script asks for the passkeys once one is
// touched (component/identity/http, passkeys.go).
func (s *Server) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.originOf(w, r); !ok {
		return
	}
	s.render(w, r, http.StatusOK, "passkeys", passkeysPage{Instance: s.instanceName()})
}
