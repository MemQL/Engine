package web

import "net/http"

// handleConnections answers GET /connections with the page on which a person
// sees which assistants can act as them, and ends one.
//
// It is on every sign-in host, because a passkey belongs to one domain: each
// person has the page where theirs works. It says nothing about anybody. Whose
// connections they are is known once the passkey is touched, and the script
// asks for them then (component/identity/http, assistant_connections.go).
func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.originOf(w, r); !ok {
		return
	}
	s.render(w, r, http.StatusOK, "connections", waitingPage{s.instanceName()})
}
