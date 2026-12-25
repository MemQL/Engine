package identity

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/frontdoor"
)

// An instance may accept named assistants: programs that act for a person who
// approved them. This file holds the settings that name them and their checks.
//
// The door is the one address an assistant works at. A client is an assistant
// only when the instance's own settings give it a label; a self-registered
// client never is, whatever it says about itself. The engine does not fetch a
// client's address: it is a string the instance listed, with exact callbacks.
//
// AN ASSISTANT IS LISTED IN A SETTING OF ITS OWN. A node of a release that knows
// no labels reads the settings for ordinary clients too, and whoever is listed in
// them is an ordinary client to it. It does not read the setting for assistants,
// and refuses a client it does not know. An entry says by its label, or by having
// none, which of the two it is, and one in the wrong list stops the start.

const (
	assistantDoorURLEnv = "MEMQL_ASSISTANT_DOOR_URL"
	assistantClientsEnv = "MEMQL_ASSISTANT_CLIENTS"
)

var (
	assistantLabelPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// A door path is matched as written, so it has nothing to escape and
	// nothing a router could read as a pattern.
	assistantDoorPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
)

// AccountChoice is one account a person may let an assistant work in, as the
// connect page is given it.
type AccountChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Alike is set where another account of the person has a name that looks the
	// same, so that only the ids tell them apart (ShownAccounts).
	Alike bool `json:"alike,omitempty"`
}

// AccountsFunc lists the accounts of one person.
type AccountsFunc func(ctx context.Context, userID string) ([]AccountChoice, error)

// ValidAssistantLabel reports whether label may name an assistant.
func ValidAssistantLabel(label string) bool {
	return assistantLabelPattern.MatchString(label)
}

// envAssistants reads MEMQL_ASSISTANT_CLIENTS, in which every client has a label.
func envAssistants() ([]RegisteredClient, error) {
	clients, err := envRegisteredClients(assistantClientsEnv)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		if client.Assistant == "" {
			return nil, fmt.Errorf("client %q has no assistant label: give it one, or list it in MEMQL_IDENTITY_REGISTERED_CLIENTS if it is no assistant", client.ClientId)
		}
	}
	return clients, nil
}

// envOrdinaryClients reads one of the settings for ordinary clients. A client there
// has no label, and is none of the assistants.
func envOrdinaryClients(setting string, assistants []RegisteredClient) ([]RegisteredClient, error) {
	clients, err := envRegisteredClients(setting)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		if client.Assistant != "" {
			return nil, fmt.Errorf("client %q has the assistant label %q: list an assistant in %s, and only there", client.ClientId, client.Assistant, assistantClientsEnv)
		}
		if slices.ContainsFunc(assistants, func(assistant RegisteredClient) bool { return assistant.ClientId == client.ClientId }) {
			return nil, fmt.Errorf("client %q is an assistant in %s: list it only there", client.ClientId, assistantClientsEnv)
		}
	}
	return clients, nil
}

// AssistantDoorURLFromEnv reads and checks MEMQL_ASSISTANT_DOOR_URL alone,
// for a node that need not be given the registered clients. It returns "" when the
// variable is unset.
func AssistantDoorURLFromEnv() (string, error) {
	door := strings.TrimSpace(os.Getenv(assistantDoorURLEnv))
	if door == "" {
		return "", nil
	}
	if _, err := assistantDoorPath(door); err != nil {
		return "", err
	}
	return door, nil
}

// AssistantSettingsFromEnv is a config with the two settings above alone, for a node that
// asks AssistantsOn and signs nobody in.
func AssistantSettingsFromEnv() (Config, error) {
	door, err := AssistantDoorURLFromEnv()
	if err != nil {
		return Config{}, err
	}
	clients, err := envAssistants()
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", assistantClientsEnv, err)
	}
	return Config{AssistantDoorURL: door, RegisteredClients: clients}, nil
}

// assistantDoorPath checks a door address and returns its path. The address
// must be in its normal form, the one a client's own URL library writes: what
// a client asks for is compared with it as text.
func assistantDoorPath(door string) (string, error) {
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("%s %q %s", assistantDoorURLEnv, door, why)
	}
	u, err := url.Parse(door)
	switch {
	case err != nil || u.Hostname() == "":
		return refuse("is not an absolute URL")
	case !secureOrLoopback(u):
		return refuse("must use https (http only on localhost, 127.0.0.1 and [::1])")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(door, "#"):
		return refuse("must have no user, query or fragment")
	case u.RawPath != "" || !assistantDoorPathPattern.MatchString(u.Path) || path.Clean(u.Path) != u.Path:
		return refuse("must have a plain path, such as /mcp")
	case u.Path == "/memql" || strings.HasPrefix(u.Path, "/memql/"):
		return refuse("must not use a path under /memql, which is the API's own")
	}
	origin, err := ValidateCORSOrigin(u.Scheme + "://" + u.Host)
	if err != nil || strings.HasPrefix(u.Port(), "0") {
		return refuse("must name one host by its DNS name or IP address, with an international name in its xn-- form, and a port (if any) from 1 to 65535 without leading zeros, such as https://api.example.com/mcp")
	}
	if normal := origin + u.Path; door != normal {
		return refuse(fmt.Sprintf("must be written %q", normal))
	}
	return u.Path, nil
}

// secureOrLoopback accepts https, and plain http only where the request does
// not leave the machine.
func secureOrLoopback(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && IsLoopbackHost(u.Hostname()))
}

// ValidateAssistants checks the door address, every client that carries an
// assistant label, and that entries sharing a client id agree on the label.
func (c Config) ValidateAssistants() error {
	if c.AssistantDoorURL != "" {
		if _, err := assistantDoorPath(c.AssistantDoorURL); err != nil {
			return err
		}
	}
	for _, client := range c.RegisteredClients {
		// FindClient answers with the first entry for an id. Every entry is
		// held to it, the unlabelled ones too, so no order of entries can
		// make an assistant's id resolve as an ordinary client's.
		if first := c.FindClient(client.ClientId); first.Assistant != client.Assistant {
			return fmt.Errorf("%s: client %q is listed twice, with the assistant labels %q and %q", assistantClientsEnv, client.ClientId, first.Assistant, client.Assistant)
		}
		if client.Assistant == "" {
			continue
		}
		if err := validateAssistantClient(client); err != nil {
			return fmt.Errorf("%s: client %q: %w", assistantClientsEnv, client.ClientId, err)
		}
	}
	return nil
}

func validateAssistantClient(client RegisteredClient) error {
	if !ValidAssistantLabel(client.Assistant) {
		return fmt.Errorf("assistant label %q must be a lowercase letter followed by at most 31 lowercase letters, digits or hyphens", client.Assistant)
	}
	if len(client.RedirectURIs) == 0 {
		return errors.New("an assistant needs a callback in redirectURIs")
	}
	for _, callback := range client.RedirectURIs {
		u, err := url.Parse(callback)
		switch {
		case err != nil || u.Hostname() == "" || !secureOrLoopback(u):
			return fmt.Errorf("assistant callback %q must be an https URL (http only on localhost, 127.0.0.1 and [::1])", callback)
		case u.User != nil || strings.Contains(callback, "#"):
			return fmt.Errorf("assistant callback %q must have no user or fragment", callback)
		}
	}
	return nil
}

// AssistantsOn reports whether the instance accepts an assistant: it has a
// door address and at least one assistant client.
func (c Config) AssistantsOn() bool {
	return c.AssistantDoorPath() != "" && slices.ContainsFunc(c.RegisteredClients, func(client RegisteredClient) bool {
		return client.Assistant != ""
	})
}

// AssistantClient returns the assistant registered under clientID. Only the
// instance's settings are read, never a stored client.
func (c Config) AssistantClient(clientID string) (RegisteredClient, bool) {
	client := c.FindClient(clientID)
	if client == nil || client.Assistant == "" {
		return RegisteredClient{}, false
	}
	return *client, true
}

// AssistantDoorPath returns the path of the door address, and "" when there is
// no usable address. It does not depend on the registered clients.
func (c Config) AssistantDoorPath() string {
	if c.AssistantDoorURL == "" {
		return ""
	}
	p, err := assistantDoorPath(c.AssistantDoorURL)
	if err != nil {
		return ""
	}
	return p
}

// AssistantResource says which door a connector address names. reservedName is
// "" for the instance's own door, and the name an account's live front door is
// under for that one.
//
// The address is accepted as written or not at all: it is the instance's door
// address, or https://api.<reserved name><door path>. canonical is the text
// that was accepted.
//
// An error is no answer. The address would be a front door's that is not on the
// list this node has, and the list could not be read again: whoever asked is to be
// told of a failure, and not that the address is wrong.
func (c Config) AssistantResource(ctx context.Context, doors *DoorResolver, resource string) (canonical, reservedName string, ok bool, err error) {
	name, ok := c.assistantDoorName(resource)
	if !ok {
		return "", "", false, nil
	}
	if name != "" {
		// Of a live door whose row names no account nobody could say in whose
		// account the assistant works.
		if account, _, unread := doors.lookup(ctx, name); account == "" {
			return "", "", false, unread
		}
	}
	return resource, name, true, nil
}

// assistantDoorName says which door an address would name, by its text alone:
// "" for the instance's own, and for a front door the name to look up.
func (c Config) assistantDoorName(resource string) (reservedName string, ok bool) {
	doorPath := c.AssistantDoorPath()
	if doorPath == "" {
		return "", false
	}
	if resource == c.AssistantDoorURL {
		return "", true
	}
	u, err := url.Parse(resource)
	if err != nil {
		return "", false
	}
	// The name is only a candidate. The address is written again from it and
	// compared whole, so no other spelling of a door's address is accepted.
	name, ok := frontdoor.AccountReservedNameFromHost(u.Host, frontdoor.AccountRoleAPI)
	if !ok || resource != "https://"+frontdoor.AccountRoleHost(frontdoor.AccountRoleAPI, name)+doorPath {
		return "", false
	}
	return name, true
}

// AssistantDoorOpen reports whether a connection in this account may have tokens
// for the address it was approved for: that is the instance's own door, or the
// live front door of that very account. The exchange asks, and every refresh.
//
// AN ADDRESS BELONGS TO SOMEBODY. The tokens of a connection are sent to it. Once
// it is no door here, or another account's, whoever has it by then would be sent
// them, and could use them here in the person's name.
//
// A NO IS FROM THE WHOLE LIST OF NOW, and an error is no answer. An assistant that
// hears no throws its connection away. The list that this node has may be a minute
// old, and may be cut short. So before a no it is read once more and to its end, and
// when that cannot be done the node has failed. A door that is on the list it has goes
// on, however old that is.
func (c Config) AssistantDoorOpen(ctx context.Context, doors *DoorResolver, resource, account string) (bool, error) {
	name, ok := c.assistantDoorName(resource)
	if !ok || name == "" {
		return ok, nil
	}
	if doors == nil {
		return false, errors.New("no list of the accounts' front doors is wired")
	}
	unread := doors.Load(ctx)
	if of, _ := doors.known(name); of != "" && of == account {
		return true, nil
	}
	var all map[string]string
	if unread == nil {
		all, unread = doors.readAll(ctx)
	}
	if unread != nil {
		return false, fmt.Errorf("read the accounts' front doors: %w", unread)
	}
	return all[name] != "" && all[name] == account, nil
}
