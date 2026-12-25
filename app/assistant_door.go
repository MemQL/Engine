package app

// assistant_door.go -- the door: the one address of an instance that outside
// assistants call. ASSISTANT_DOOR.md is its page.
//
// An app outside the engine answers there, with a route of the AssistantDoor
// surface (wiring.go). This file says where the door is, and lets in an
// assistant whose session was issued for exactly the address the request
// arrived at. The token is checked by the verifier's own middleware
// (verifier.MiddlewareOptions.AssistantDoor).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/MemQL/Engine/component/frontdoor"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/publicerror"
)

const (
	// assistantDoorSetting is the setting identity.AssistantDoorURLFromEnv
	// reads the door's address from, for the messages that name it.
	assistantDoorSetting = "MEMQL_ASSISTANT_DOOR_URL"
	// protectedResourcePath comes ahead of a resource's own path in the
	// address of the document that describes it (RFC 9728), and
	// protectedResourceRoute answers for every one of them.
	protectedResourcePath  = "/.well-known/oauth-protected-resource"
	protectedResourceRoute = "GET " + protectedResourcePath + "/"
)

// Assistant is whom a door's handler answers: a named assistant, working for
// one person in one account.
type Assistant struct {
	UserID, SessionID    string
	Name                 string // the person's name
	Label                string // the assistant's configured label
	Account, AccountName string
	Door                 string // the address the session was issued for
}

// AssistantFrom returns the assistant a request was let in for, and false when
// the caller is not one.
func AssistantFrom(ctx context.Context) (Assistant, bool) {
	vc, ok := verifier.VerifiedFromContext(ctx)
	if !ok || vc.Class != verifier.ClassAssistant {
		return Assistant{}, false
	}
	return Assistant{
		UserID: vc.UserId, SessionID: vc.SessionId, Name: vc.Name, Label: vc.Assistant,
		Account: vc.Account, AccountName: vc.AccountName, Door: vc.Door,
	}, true
}

// assistantDoor is where the API node's door is. A nil one is a node with none.
type assistantDoor struct {
	address string // as the instance's settings give it
	host    string // the address's host, as hostName reads one
	path    string // the address's path, which is every door's of the node
	// accountAt is the account whose live front door a host belongs to, or ""
	// (memql.MemQLEngine.DoorAccountAt).
	accountAt func(ctx context.Context, host string) (string, error)
}

// doorway is the door one request arrived at.
type doorway struct {
	origin, path string
	// account is the account whose front door it is, or "" for the instance's
	// own door, where an assistant works in the account its person chose.
	// reservedName is the name that door is under, with it.
	account, reservedName string
}

// resource is the door's address, as a token issued for it names it.
func (d doorway) resource() string { return d.origin + d.path }

// at returns the door a request arrived at, and false when there is none at
// its host. The host only chooses among the addresses the node knows: what it
// chose is the configured address, or the name of a live front door, and
// nothing that answers the request is made from what it sent.
//
// An error is no answer: the host may be a front door's, and which of them are live
// cannot be read.
func (d *assistantDoor) at(r *http.Request) (door doorway, ok bool, err error) {
	if d == nil {
		return doorway{}, false, nil
	}
	if hostName(r.Host) == d.host {
		return doorway{origin: strings.TrimSuffix(d.address, d.path), path: d.path}, true, nil
	}
	// Of a front door's hosts only api. is a door here, and accountAt answers
	// for app. as well.
	name, ok := frontdoor.AccountReservedNameFromHost(r.Host, frontdoor.AccountRoleAPI)
	if !ok {
		return doorway{}, false, nil
	}
	// accountAt takes a port and a dot off once more. So it would find a door
	// for a host with two of either, and the answer would repeat the one left.
	host := frontdoor.AccountRoleHost(frontdoor.AccountRoleAPI, name)
	if hostName(host) != host {
		return doorway{}, false, nil
	}
	account, err := d.accountAt(r.Context(), host)
	if account == "" {
		return doorway{}, false, err
	}
	return doorway{origin: "https://" + host, path: d.path, account: account, reservedName: name}, true, nil
}

// hostName reads a Host header, or the host of an address, by the rule
// frontdoor.AccountReservedNameFromHost has: in lower case, with no port and
// no trailing dot.
func hostName(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// openAssistantDoor gives the API node its door, at an address
// identity.AssistantDoorURLFromEnv returned: "" is a node with none. The route
// of the document comes with the door. A node without one has no such route, and
// answers there as at every address it does not know.
func (a *App) openAssistantDoor(address string) {
	if u, err := url.Parse(address); err == nil && address != "" {
		a.assistantDoor = &assistantDoor{
			address: address,
			host:    hostName(u.Host),
			path:    identity.Config{AssistantDoorURL: address}.AssistantDoorPath(),
			// The engine is built after the door, so it is found when asked.
			accountAt: func(ctx context.Context, host string) (string, error) { return a.engine.DoorAccountAt(ctx, host) },
		}
		a.Logger.Info("this node has a door for assistants", "address", address)
		a.handleRouteFunc(protectedResourceRoute, a.describeAssistantDoor)
		a.declareSurface(protectedResourceRoute, Public)
	}
}

// checkDoorRoute refuses a route of the AssistantDoor surface anywhere but at
// the door. A route on one host is refused too: the node decides which hosts
// are doors.
func (a *App) checkDoorRoute(pattern string) error {
	if a.appNode {
		return errors.New("is a door for assistants, which the API node serves, not an app's own node")
	}
	if a.assistantDoor == nil {
		why := assistantDoorSetting + " is not set"
		if a.authDisabled {
			why = "authentication is switched off"
		}
		return fmt.Errorf("is a door for assistants, and this node has none: %s", why)
	}
	if _, host, path := splitPattern(pattern); host != "" || path != a.assistantDoor.path {
		return fmt.Errorf("is not where this node's door for assistants is, which is %s and nowhere else", a.assistantDoor.path)
	}
	return nil
}

// checkDoorPath refuses a door whose path something else on the node has: one
// the node leaves open, or one another route answers. Each route keeps its own
// check there (appRouteSurface), so nobody gets round one. The address is wrong
// all the same: some of what is sent to it would never come to the door.
func (a *App) checkDoorPath() error {
	if a.assistantDoor == nil {
		return nil
	}
	path := a.assistantDoor.path
	taken := func(by string) error {
		return fmt.Errorf("%s %q: %s", assistantDoorSetting, a.assistantDoor.address, by)
	}
	for _, open := range a.engineRouteOptions().OpenPaths() {
		if path == open || strings.HasPrefix(path, open+"/") {
			return taken("the node leaves " + open + " and everything under it open")
		}
	}
	for _, served := range a.middlewareRoutes {
		// The gateway answers ahead of the routes, by this comparison.
		if strings.EqualFold(path, served) || strings.HasSuffix(path, served) {
			return taken("the node's gateway, at " + served + ", answers there")
		}
	}
	for _, pattern := range a.registeredRoutes {
		// Whatever this route would answer at the path, it answers for its own
		// method and host. One that names no method answers one nobody names.
		method, host, _ := splitPattern(pattern)
		if method == "" {
			method = "ANY"
		}
		_, answers := a.mux.Handler(&http.Request{Method: method, Host: host, URL: &url.URL{Path: path}})
		if answers != "" && a.appRoutes[answers] != AssistantDoor {
			return taken("the node's route " + answers + " answers there")
		}
	}
	return nil
}

// splitPattern takes a net/http ServeMux pattern, "[METHOD ][HOST]/[PATH]",
// apart.
func splitPattern(pattern string) (method, host, path string) {
	if i := strings.IndexAny(pattern, " \t"); i >= 0 {
		method, pattern = pattern[:i], strings.TrimLeft(pattern[i+1:], " \t")
	}
	if i := strings.IndexByte(pattern, '/'); i >= 0 {
		host, path = pattern[:i], pattern[i:]
	}
	return method, host, path
}

// doorwayKey is the context key of the door a request arrived at. It is found
// once, so that one that closes meanwhile does not change the answer half way.
type doorwayKey struct{}

func doorwayOf(r *http.Request) (doorway, bool) {
	door, ok := r.Context().Value(doorwayKey{}).(doorway)
	return door, ok
}

// assistantDoorMiddleware is the check in front of the door.
func (a *App) assistantDoorMiddleware(next http.Handler) http.Handler {
	checked := verifier.HTTPMiddleware(a.identityVerifier, verifier.MiddlewareOptions{
		Logger: a.Logger,
		AssistantDoor: func(r *http.Request) (string, bool) {
			door, ok := doorwayOf(r)
			return door.resource(), ok
		},
		UnauthorizedHandler: refuseAtTheDoor,
	})(a.inTheDoorsAccount(next))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		door, ok, err := a.assistantDoor.at(r)
		if err != nil {
			a.failOnDoors(w, r, err)
			return
		}
		if ok {
			if origin, elsewhere := a.pageFromElsewhere(r, door); elsewhere {
				identity.WriteHTTPError(w, r, a.Logger, http.StatusForbidden, "origin_not_allowed", "a page from elsewhere asked at the door for assistants",
					"origin", origin, "resource", door.resource())
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), doorwayKey{}, door))
		}
		checked.ServeHTTP(w, r)
	})
}

// failOnDoors answers a request that nobody can settle while the front doors cannot be
// read, and says when to ask again. A 404 would say that there is no door at its host,
// and a client may take that for one that is gone.
func (a *App) failOnDoors(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Retry-After", "1")
	identity.WriteHTTPError(w, r, a.Logger, http.StatusServiceUnavailable, "door_check_unavailable",
		"the accounts' front doors cannot be read, so whether one is at this host is not known", "host", r.Host, "error", err.Error())
}

// pageFromElsewhere finds an origin on a request that may not ask at this door.
// A browser names the page a request is from in its Origin header, and a
// program sends none. A page of the door's own origin may ask, and one that the
// CORS rule of the node's server allows. The server is built after this check,
// so it is found when a request comes.
func (a *App) pageFromElsewhere(r *http.Request, door doorway) (origin string, found bool) {
	for _, origin := range r.Header.Values("Origin") {
		if origin != door.origin && !a.httpServer.AllowsOrigin(origin) {
			return origin, true
		}
	}
	return "", false
}

// warnOfAnyPage says of a node that starts with a door when its CORS rule keeps no
// page away from it, which is so until the settings name origins. Such a page gets no
// further without a token, so the node starts all the same.
func (a *App) warnOfAnyPage() {
	// "*" is no page's origin. The rule allows it only where it allows every one.
	if a.assistantDoor != nil && a.httpServer.AllowsOrigin("*") {
		a.Logger.Warn("a page of any origin may ask at the door for assistants, though not without a token; set MEMQL_SERVER_ALLOWED_ORIGINS (comma-separated origins) to say which pages may",
			"address", a.assistantDoor.address)
	}
}

// inTheDoorsAccount lets an assistant the verifier admitted through an
// account's own front door only when that is the account it works in.
func (a *App) inTheDoorsAccount(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		door, _ := doorwayOf(r)
		who, ok := AssistantFrom(r.Context())
		if ok && (door.account == "" || memql.BareShortId(who.Account) == door.account) {
			next.ServeHTTP(w, r)
			return
		}
		metrics.AuthReject(metrics.SurfaceHTTP, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated)
		ref := identity.RecordHTTPError(r, a.Logger, http.StatusUnauthorized, "unauthenticated", "refused at the door for assistants",
			"error", "the session works in another account than this front door's",
			"subject", who.UserID, "session_id", who.SessionID, "account", who.Account, "door_account", door.account)
		refuseAtTheDoor(w, r.WithContext(publicerror.WithRef(r.Context(), ref)))
	})
}

// refuseAtTheDoor answers a request the door does not let in: 401 whatever the
// reason, which is on the log line under the reference, and where to read how
// to get in.
func refuseAtTheDoor(w http.ResponseWriter, r *http.Request) {
	door, _ := doorwayOf(r)
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+door.origin+protectedResourcePath+door.path+`"`)
	identity.WriteErrorEnvelope(w, http.StatusUnauthorized, "unauthenticated", publicerror.RefFrom(r.Context()))
}

// protectedResource is the document a refused client is pointed to (RFC 9728):
// the address to ask a token for, and who issues one.
type protectedResource struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// describeAssistantDoor serves the document of the door at the request's host,
// to anyone who asks.
func (a *App) describeAssistantDoor(w http.ResponseWriter, r *http.Request) {
	door, ok, err := a.assistantDoor.at(r)
	if err != nil {
		a.failOnDoors(w, r, err)
		return
	}
	if !ok || r.URL.Path != protectedResourcePath+door.path {
		identity.WriteHTTPError(w, r, a.Logger, http.StatusNotFound, "not_found", "no door for assistants at this address", "host", r.Host)
		return
	}
	signIn := a.publicIdentityBaseURL(r.Context())
	if signIn == "" {
		identity.WriteHTTPError(w, r, a.Logger, http.StatusServiceUnavailable, "sign_in_address_unknown",
			"the door for assistants cannot say where to sign in: MEMQL_IDENTITY_BASE_URL is not set, and no domain could be read from the instance's settings")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(protectedResource{
		Resource:               door.resource(),
		AuthorizationServers:   []string{signIn},
		BearerMethodsSupported: []string{"header"},
	})
}
