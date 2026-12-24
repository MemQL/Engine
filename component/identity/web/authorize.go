package web

import (
	"cmp"
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// handleAuthorize answers an authorization request (RFC 6749, section 4.1.1)
// with the connect page.
//
// THE ORDER OF THE CHECKS IS THE POINT. Until the client and its callback are
// known to be the settings' own, a refusal is a page here: sending the person
// on would send them wherever the request says. From then on it goes back to the
// callback, and the assistant can tell what was wrong.
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	origin, ok := s.originOf(w, r)
	if !ok {
		return
	}

	// A parameter that comes twice is refused (RFC 6749, section 3.1): it leaves
	// open which of the two counts, and whoever reads the request next may settle
	// that another way.
	q := r.URL.Query()
	if len(q["client_id"]) > 1 || len(q["redirect_uri"]) > 1 {
		s.refuse(w, r, "invalid_request", "client_id or redirect_uri comes more than once",
			"client_id", strings.Join(q["client_id"], " "), "redirect_uri", strings.Join(q["redirect_uri"], " "))
		return
	}
	clientID, callback := q.Get("client_id"), q.Get("redirect_uri")
	// The settings alone say who may ask. A client that registered itself is
	// not looked for.
	client, ok := s.Cfg.AssistantClient(clientID)
	if !ok {
		s.refuse(w, r, "invalid_client", "client_id is not a configured assistant",
			"client_id", clientID, "redirect_uri", callback)
		return
	}
	callbackURL, err := url.Parse(callback)
	if err != nil || !s.Cfg.AllowsRedirectURI(clientID, callback) {
		s.refuse(w, r, "invalid_client", "redirect_uri is not registered for the assistant",
			"client_id", clientID, "redirect_uri", callback)
		return
	}

	state := q.Get("state")
	sendBack := func(code, diagnosis string, sent ...string) {
		s.record(r, http.StatusFound, code, diagnosis, append(sent, "client_id", clientID)...)
		http.Redirect(w, r, s.withError(callbackURL, code, state), http.StatusFound)
	}
	if name := repeated(q); name != "" {
		sendBack("invalid_request", "a parameter comes more than once", "parameter", name)
		return
	}
	if responseType := q.Get("response_type"); responseType != "code" {
		sendBack("unsupported_response_type", "response_type is not code", "response_type", responseType)
		return
	}
	challenge, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	if challenge == "" || method != "S256" {
		sendBack("invalid_request", "a code_challenge with the method S256 is required", "code_challenge_method", method)
		return
	}
	resource, reservedName, ok, err := s.requestedDoor(r.Context(), q["resource"])
	if err != nil {
		s.failOnDoors(w, r, err)
		return
	}
	if !ok {
		sendBack("invalid_target", "resource is not a door of this instance", "resource", strings.Join(q["resource"], " "))
		return
	}

	// The page is drawn where the door's people use their passkeys. A front door
	// may be on the issuer's own host, and the two addresses still differ when the
	// settings write that host with a port, in capitals or with http. The request
	// is where it belongs then, and must not be sent round to where it is.
	if there := webauthn.SignInOrigin(s.Cfg.BaseURL, reservedName); !webauthn.OnHost(there, r.Host) {
		http.Redirect(w, r, there+"/authorize?"+r.URL.RawQuery, http.StatusFound)
		return
	}

	_, signInHost, _ := strings.Cut(origin, "://")
	s.render(w, r, http.StatusOK, "connect", connectPage{
		Instance:        s.instanceName(),
		Assistant:       assistantName(client),
		ClientID:        clientID,
		Callback:        callback,
		CallbackHost:    callbackURL.Hostname(),
		State:           state,
		Challenge:       challenge,
		ChallengeMethod: method,
		Resource:        resource,
		SignInHost:      signInHost,
		Cancel:          s.withError(callbackURL, "access_denied", state),
	})
}

// repeated is the name of a parameter that comes more than once, or "". A
// resource may: that is how a request asks for several (RFC 8707), and
// requestedDoor is what refuses it.
func repeated(q url.Values) string {
	for _, name := range slices.Sorted(maps.Keys(q)) {
		if len(q[name]) > 1 && name != "resource" {
			return name
		}
	}
	return ""
}

// requestedDoor says which door an authorization request is for: the one its
// resource names (RFC 8707), and the instance's own when it names none. A
// connection works at one door, so a request for two is not ok.
func (s *Server) requestedDoor(ctx context.Context, resources []string) (canonical, reservedName string, ok bool, err error) {
	resource := s.Cfg.AssistantDoorURL
	switch {
	case len(resources) > 1:
		return "", "", false, nil
	case len(resources) == 1 && resources[0] != "":
		resource = resources[0]
	}
	return s.Cfg.AssistantResource(ctx, s.Doors, resource)
}

// refuse answers a request from an app the settings do not name, or for a
// callback they do not list, with a page and no way on.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, code, diagnosis string, sent ...string) {
	reference := s.record(r, http.StatusBadRequest, code, diagnosis, sent...)
	s.render(w, r, http.StatusBadRequest, "refused",
		refusedPage{Instance: s.instanceName(), Says: "This app is not allowed to connect here.", Reference: reference})
}

// failOnDoors answers a request that nobody can settle while the front doors cannot be
// read. That is this node's failure. What the assistant asked for may be right, so it
// is told nothing, and the person is asked to try again.
func (s *Server) failOnDoors(w http.ResponseWriter, r *http.Request, err error) {
	const status = http.StatusInternalServerError
	reference := identity.RecordHTTPError(r, s.Logger, status, "lookup_failed", "the accounts' front doors cannot be read", "error", err.Error())
	s.render(w, r, status, "refused",
		refusedPage{Instance: s.instanceName(), Says: "Something went wrong. Please try again.", Reference: reference})
}

// record writes the one line that a refused request leaves, and returns its
// reference. sent is what the request held, each value after its name. A
// stranger chooses the values, and one request has room for nearly a megabyte of
// them, so the line keeps the start of each.
func (s *Server) record(r *http.Request, status int, code, diagnosis string, sent ...string) string {
	attrs := make([]any, len(sent))
	for i, value := range sent {
		attrs[i] = startOf(value)
	}
	return identity.RecordHTTPError(r, s.Logger, status, code, diagnosis, attrs...)
}

// startOf is the first 200 bytes of a longer value, cut between two characters
// and marked as cut.
func startOf(value string) string {
	const most = 200
	if len(value) <= most {
		return value
	}
	return strings.ToValidUTF8(value[:most], "") + "..."
}

// withError is the callback with an error, the assistant's state and, as iss, who
// answers added to its query (RFC 6749, section 4.1.2.1, and RFC 9207). That is
// the issuer as OAuthServerMetadata has it. The page is served with assistants on
// alone, and iss is announced with them, so this always names it.
func (s *Server) withError(callback *url.URL, code, state string) string {
	u := *callback
	q := u.Query()
	q.Set("error", code)
	q.Set("iss", s.Cfg.BaseURL)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// assistantName is what a person is told the assistant is called.
func assistantName(client identity.RegisteredClient) string {
	return cmp.Or(identity.ShownName(client.Name), client.Assistant)
}
