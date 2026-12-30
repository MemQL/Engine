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
// with a page: the connect page for an assistant, and the sign-in page for a tool on
// the person's own computer.
//
// THE ORDER OF THE CHECKS IS THE POINT. Until the client and its callback are
// known to be the settings' own, a refusal is a page here: sending the person
// on would send them wherever the request says. From then on it goes back to the
// callback, and the assistant or the tool can tell what was wrong.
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
	// The settings alone say who may ask: a tool, and an assistant while the
	// instance accepts any. A client that registered itself is not looked for.
	client, isTool := s.Cfg.LocalTool(clientID, callback)
	isAssistant := false
	if !isTool && s.Cfg.AssistantsOn() {
		client, isAssistant = s.Cfg.AssistantClient(clientID)
	}
	if !isTool && !isAssistant {
		s.refuse(w, r, "invalid_client", "client_id is not a configured assistant, nor a tool with this redirect_uri",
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
	if isTool {
		s.answerTool(w, r, client, callbackURL, q, sendBack)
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
		ByEmail:         s.sendsLetters(r),
		Cancel:          s.withError(callbackURL, "access_denied", state),
	})
}

// sendsLetters says whether whoever is at r may have a letter that lets them add a passkey. The
// node sends letters, and they lead to the issuer's host alone: the passkeys of a front door on
// a host of its own work there and not here.
func (s *Server) sendsLetters(r *http.Request) bool {
	return s.EmailSignInAt != "" && !s.Cfg.LocalPasskeyOnly() && webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, ""), r.Host)
}

// handleLetter answers GET /authorize/letter, which such a letter opens. The page is the same
// for everybody: what the letter is stands behind the # of the address and comes from the
// page's script (component/identity/http, connect_letter.go).
func (s *Server) handleLetter(w http.ResponseWriter, r *http.Request) {
	if !s.sendsLetters(r) {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "letter", struct{ Instance string }{s.instanceName()})
}

// answerTool goes on with a tool's request once what it shares with an assistant's is
// checked. The tool signs in as the person, who does so on the issuer's own page. It
// connects to no door, so it may name none.
//
// THE CODE NEVER STANDS IN AN ADDRESS. The tool has to ask for the answer as a form
// (OAuth 2.0 Form Post Response Mode), and the page sends it as one: no address bar, no
// history and no log on the way has the code, and nobody can be talked into passing on an
// address that holds it. The page's form goes to the tool that asked and nowhere else.
func (s *Server) answerTool(w http.ResponseWriter, r *http.Request, client identity.RegisteredClient, callback *url.URL, q url.Values,
	sendBack func(code, diagnosis string, sent ...string),
) {
	state, mode := q.Get("state"), q.Get("response_mode")
	switch issuer := webauthn.SignInOrigin(s.Cfg.BaseURL, ""); {
	case mode != "form_post":
		sendBack("invalid_request", "the response_mode of a tool is form_post", "response_mode", mode)
	case callback.Hostname() == "::1":
		// A browser takes no IPv6 address in a page's policy, and holds the form back.
		// The person would touch their passkey for an answer that never arrives.
		sendBack("invalid_request", "a browser sends no form from the page to an IPv6 address, and one to 127.0.0.1")
	case state == "" || state != strings.TrimSpace(state):
		// The way back trims it, and the tool compares what comes back with its own.
		sendBack("invalid_request", "a tool must send a state, with no white space around it")
	case len(q["resource"]) > 1 || q.Get("resource") != "":
		sendBack("invalid_target", "a tool connects to no resource", "resource", strings.Join(q["resource"], " "))
	case !webauthn.OnHost(issuer, r.Host):
		http.Redirect(w, r, issuer+"/authorize?"+r.URL.RawQuery, http.StatusFound)
	default:
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy(callback.Scheme+"://"+callback.Host))
		s.render(w, r, http.StatusOK, "tool", toolPage{
			Instance:        s.instanceName(),
			Tool:            cmp.Or(identity.ShownName(client.Name), client.ClientId),
			ClientID:        client.ClientId,
			Callback:        q.Get("redirect_uri"),
			State:           state,
			Challenge:       q.Get("code_challenge"),
			ChallengeMethod: q.Get("code_challenge_method"),
			Cancel:          s.withError(callback, "access_denied", state),
		})
	}
}

// repeated is the name of a parameter that comes more than once, or "". A
// resource may: that is how a request asks for several (RFC 8707), and
// requestedDoor is what refuses it, or answerTool.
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
	s.failOnReading(w, r, "the accounts' front doors cannot be read", err)
}

// failOnReading answers a request for which this node could not read what it needs. The
// page asks the person to try again, and diagnosis is for the log.
func (s *Server) failOnReading(w http.ResponseWriter, r *http.Request, diagnosis string, err error) {
	const status = http.StatusInternalServerError
	reference := identity.RecordHTTPError(r, s.Logger, status, "lookup_failed", diagnosis, "error", err.Error())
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

// withError is the callback with an error and the client's state added to its query
// (RFC 6749, section 4.1.2.1). With assistants on it also says who answers, as iss: that
// is the issuer as OAuthServerMetadata has it, which announces iss then (RFC 9207).
//
// An answer with a code is built by buildClientCallback in component/identity/http.
func (s *Server) withError(callback *url.URL, code, state string) string {
	u := *callback
	q := u.Query()
	q.Set("error", code)
	if s.Cfg.AssistantsOn() {
		q.Set("iss", s.Cfg.BaseURL)
	}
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
