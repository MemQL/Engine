package identity

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"google.golang.org/protobuf/types/known/structpb"
)

// helper is a made-up assistant.
var helper = RegisteredClient{ClientId: "https://assistant.example/client.json",
	RedirectURIs: []string{"https://assistant.example/callback"}, Name: "Helper", Assistant: "helper"}

const helperDoor = "https://api.example.test/mcp"

func TestAssistantLabels(t *testing.T) {
	for label, want := range map[string]bool{
		"helper": true, "a": true, "helper-2": true, strings.Repeat("a", 32): true,
		"": false, "Helper": false, "9x": false, "-a": false, "has space": false,
		"helper\n": false, strings.Repeat("a", 33): false,
	} {
		if ValidAssistantLabel(label) != want {
			t.Errorf("%q: want %v", label, want)
		}
	}
}

func TestAssistantsNeedBothSettings(t *testing.T) {
	ordinary := RegisteredClient{ClientId: "board", RedirectURIs: []string{"https://board.example.test/cb"}}
	for name, tc := range map[string]struct {
		cfg  Config
		on   bool
		path string
	}{
		"nothing":   {Config{}, false, ""},
		"no door":   {Config{RegisteredClients: []RegisteredClient{helper}}, false, ""},
		"no client": {Config{AssistantDoorURL: helperDoor, RegisteredClients: []RegisteredClient{ordinary}}, false, "/mcp"},
		"both":      {Config{AssistantDoorURL: helperDoor, RegisteredClients: []RegisteredClient{ordinary, helper}}, true, "/mcp"},
	} {
		if got := tc.cfg.AssistantsOn(); got != tc.on {
			t.Errorf("%s: AssistantsOn() = %v, want %v", name, got, tc.on)
		}
		// The path follows the door address alone: a node that is not given
		// the registered clients still has to know it.
		if got := tc.cfg.AssistantDoorPath(); got != tc.path {
			t.Errorf("%s: AssistantDoorPath() = %q, want %q", name, got, tc.path)
		}
	}
}

var refusedDoors = []string{
	"http://api.example.test/mcp",
	"ftp://api.example.test/mcp",
	"api.example.test/mcp",
	"https:///mcp",
	"https://user@api.example.test/mcp",
	"https://api.example.test",
	"https://api.example.test/",
	"https://api.example.test/mcp/",
	"https://api.example.test/a/../mcp",
	"https://api.example.test/{any}",
	"https://api.example.test/m%63p",
	"https://api.example.test/mcp?x=1",
	"https://api.example.test/mcp?",
	"https://api.example.test/mcp#part",
	"https://api.example.test/mcp#",
	"https://api.example.test/memql",
	"https://api.example.test/memql/query",
}

var acceptedDoors = []string{
	helperDoor,
	"https://api.example.test/assistant/mcp",
	"https://xn--bcher-kva.example.test/mcp",
	"http://127.0.0.1:18463/mcp",
	"http://localhost:18463/mcp",
	"http://[::1]:18463/mcp",
}

func TestAssistantDoorURLFromEnv(t *testing.T) {
	t.Setenv("MEMQL_ASSISTANT_DOOR_URL", "")
	if got, err := AssistantDoorURLFromEnv(); got != "" || err != nil {
		t.Errorf("unset: got %q, %v; want nothing and no error", got, err)
	}
	for _, door := range acceptedDoors {
		t.Setenv("MEMQL_ASSISTANT_DOOR_URL", " "+door+" ")
		if got, err := AssistantDoorURLFromEnv(); got != door || err != nil {
			t.Errorf("%q: got %q, %v; want it accepted", door, got, err)
		}
	}
	for _, door := range refusedDoors {
		t.Setenv("MEMQL_ASSISTANT_DOOR_URL", door)
		got, err := AssistantDoorURLFromEnv()
		if got != "" || err == nil {
			t.Errorf("%q: got %q, %v; want a refusal", door, got, err)
			continue
		}
		if !strings.Contains(err.Error(), "MEMQL_ASSISTANT_DOOR_URL") {
			t.Errorf("%q: the refusal %q does not name the variable", door, err)
		}
	}
}

// A client sends the door address back and the two are compared as text, so
// the settings hold it in its one normal form. The refusal says what to write.
func TestTheDoorAddressHasOneSpelling(t *testing.T) {
	const aHost, aPort = "one host by its DNS name or IP address", "from 1 to 65535 without leading zeros"
	const asciiName = "an international name in its xn-- form"
	for door, want := range map[string]string{
		"https://API.example.test/mcp":         `"https://api.example.test/mcp"`,
		"HTTPS://api.example.test/mcp":         `"https://api.example.test/mcp"`,
		"https://api.example.test:443/mcp":     `"https://api.example.test/mcp"`,
		"https://api.example.test:/mcp":        `"https://api.example.test/mcp"`,
		"http://localhost:80/mcp":              `"http://localhost/mcp"`,
		"https://[2001:DB8:0::1]/mcp":          `"https://[2001:db8::1]/mcp"`,
		"https://api.example.test:99999/mcp":   aPort,
		"https://api.example.test:0/mcp":       aPort,
		"https://api.example.test:08443/mcp":   aPort,
		"https://*.example.test/mcp":           aHost,
		"https://api.example.test./mcp":        aHost,
		"https://bücher.example.test/mcp":      asciiName,
		"https://b%C3%BCcher.example.test/mcp": asciiName,
	} {
		t.Setenv("MEMQL_ASSISTANT_DOOR_URL", door)
		_, fromEnv := AssistantDoorURLFromEnv()
		for reader, err := range map[string]error{
			"AssistantDoorURLFromEnv": fromEnv,
			"ValidateAssistants":      Config{AssistantDoorURL: door}.ValidateAssistants(),
		} {
			if err == nil {
				t.Errorf("%s accepted %q", reader, door)
			} else if !strings.Contains(err.Error(), want) {
				t.Errorf("%s refused %q with %q; want it to say %s", reader, door, err, want)
			}
		}
	}
}

func TestTheDoorAddressIsReadWithTheSettings(t *testing.T) {
	t.Setenv("MEMQL_ASSISTANT_DOOR_URL", helperDoor)
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if cfg.AssistantDoorURL != helperDoor {
		t.Errorf("AssistantDoorURL = %q, want %q", cfg.AssistantDoorURL, helperDoor)
	}

	t.Setenv("MEMQL_ASSISTANT_DOOR_URL", "http://api.example.test/mcp")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("a door address that is not https loaded; want a refusal")
	}
}

func TestValidateAssistants(t *testing.T) {
	with := func(change func(*RegisteredClient)) Config {
		client := helper
		change(&client)
		return Config{AssistantDoorURL: helperDoor, RegisteredClients: []RegisteredClient{client}}
	}

	for _, door := range refusedDoors {
		cfg := Config{AssistantDoorURL: door, RegisteredClients: []RegisteredClient{helper}}
		if err := cfg.ValidateAssistants(); err == nil {
			t.Errorf("door %q was accepted", door)
		}
		if cfg.AssistantsOn() || cfg.AssistantDoorPath() != "" {
			t.Errorf("door %q turned assistants on", door)
		}
	}

	refused := map[string]Config{
		"label":       with(func(c *RegisteredClient) { c.Assistant = "Helper" }),
		"no callback": with(func(c *RegisteredClient) { c.RedirectURIs = nil }),
	}
	for _, callback := range []string{
		"http://assistant.example/callback",
		"assistant:/callback",
		"/callback",
		"https:///callback",
		"https://assistant.example/%zz",
		"https://user@assistant.example/callback",
		"https://assistant.example/callback#part",
		"https://assistant.example/callback#",
	} {
		// A good callback beside a bad one does not excuse the bad one.
		refused[callback] = with(func(c *RegisteredClient) {
			c.RedirectURIs = []string{"https://assistant.example/callback", callback}
		})
	}
	// One client id is one client: entries that disagree on whether it is an
	// assistant, or which, are refused whichever comes first.
	unlabelled, other := helper, helper
	unlabelled.Assistant, other.Assistant = "", "other"
	for name, clients := range map[string][]RegisteredClient{
		"unlabelled then labelled": {unlabelled, helper},
		"labelled then unlabelled": {helper, unlabelled},
		"one label then another":   {helper, other},
		"the other label first":    {other, helper},
	} {
		refused[name] = Config{AssistantDoorURL: helperDoor, RegisteredClients: clients}
	}
	for name, cfg := range refused {
		if err := cfg.ValidateAssistants(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), helper.ClientId) {
			t.Errorf("%s: the refusal %q does not name the client", name, err)
		}
	}

	accepted := map[string]Config{
		"helper": with(func(*RegisteredClient) {}),
		"loopback callbacks": with(func(c *RegisteredClient) {
			c.RedirectURIs = []string{"http://127.0.0.1/callback", "http://localhost/callback", "http://[::1]/callback"}
		}),
		"no door yet": {RegisteredClients: []RegisteredClient{helper}},
		"an ordinary client is not held to these rules": {RegisteredClients: []RegisteredClient{
			{ClientId: "board", RedirectURIs: []string{"http://board.example.test/cb"}},
		}},
	}
	for _, door := range acceptedDoors {
		accepted[door] = Config{AssistantDoorURL: door, RegisteredClients: []RegisteredClient{helper}}
	}
	for name, cfg := range accepted {
		if err := cfg.ValidateAssistants(); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// The sign-in node checks its settings with Validate, so the assistants are
// checked with them.
func TestValidateChecksTheAssistants(t *testing.T) {
	cfg := Config{Enabled: true, BaseURL: "http://localhost:8080", RegistrationMode: RegistrationModeInviteOnly,
		InternalDefaultRole: "reader", AllowEphemeralKey: true, RegisteredClients: []RegisteredClient{helper}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate with a good assistant: %v", err)
	}
	bad := helper
	bad.Assistant = "Helper"
	cfg.RegisteredClients = []RegisteredClient{bad}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted a bad assistant label")
	}
}

func TestAnAssistantClientIsOneTheSettingsName(t *testing.T) {
	cfg := Config{RegisteredClients: []RegisteredClient{
		{ClientId: "board", RedirectURIs: []string{"https://board.example.test/cb"}}, helper,
	}}
	got, ok := cfg.AssistantClient(helper.ClientId)
	if !ok || got.Assistant != "helper" || got.Name != "Helper" {
		t.Errorf("AssistantClient(helper) = %+v, %v", got, ok)
	}
	for _, id := range []string{"board", "unknown", ""} {
		if got, ok := cfg.AssistantClient(id); ok {
			t.Errorf("AssistantClient(%q) = %+v, want none", id, got)
		}
	}
}

// The settings that list clients: two for ordinary ones, and one for assistants.
const (
	ordinaryClients = "MEMQL_IDENTITY_REGISTERED_CLIENTS"
	extraClients    = "MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS"
	assistants      = "MEMQL_ASSISTANT_CLIENTS"
)

// loadClients reads the settings with these lists of clients, and none in the
// other ones.
func loadClients(t *testing.T, lists map[string]string) (Config, error) {
	t.Helper()
	for _, setting := range []string{ordinaryClients, extraClients, assistants} {
		t.Setenv(setting, lists[setting])
	}
	return LoadConfigFromEnv()
}

// The assistants come from a setting of their own. In the program they are
// registered clients like the others, after them.
func TestAssistantsAreListedInASettingOfTheirOwn(t *testing.T) {
	cfg, err := loadClients(t, map[string]string{
		ordinaryClients: `[{"clientId":"board","redirectURIs":["https://board.example.test/cb"]}]`,
		extraClients:    `[{"clientId":"cli","redirectURIs":["http://localhost/cb"]}]`,
		assistants: `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"name":"Helper","maxActiveSessions":2,"assistant":"helper"},
			{"clientId":"https://other.example/client.json","redirectURIs":["https://other.example/callback"],"assistant":"other"}]`,
	})
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	limited := helper
	limited.MaxActiveSessions = 2
	want := []RegisteredClient{
		{ClientId: "board", RedirectURIs: []string{"https://board.example.test/cb"}},
		{ClientId: "cli", RedirectURIs: []string{"http://localhost/cb"}},
		limited,
		{ClientId: "https://other.example/client.json", RedirectURIs: []string{"https://other.example/callback"}, Assistant: "other"},
	}
	if !reflect.DeepEqual(cfg.RegisteredClients, want) {
		t.Errorf("the registered clients are\n%+v, want\n%+v", cfg.RegisteredClients, want)
	}
	if err := cfg.ValidateAssistants(); err != nil {
		t.Errorf("refused: %v", err)
	}
	if cfg.AssistantDoorURL = helperDoor; !cfg.AssistantsOn() {
		t.Error("a door and the list do not switch assistants on")
	}
}

// AN ASSISTANT IS LISTED IN ITS OWN SETTING AND IN NO OTHER. A node that knows no
// labels reads the settings for ordinary clients too, and an assistant in them is
// an ordinary client to it. So an entry in the wrong list stops the start. The
// message says which client it is, where it stands and where an assistant goes.

// The entries these tests list, and the lists around them.
const (
	board      = `{"clientId":"board","redirectURIs":["https://board.example.test/cb"]}`
	labelled   = `{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"helper"}`
	unlabelled = `{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"]}`
	another    = `{"clientId":"https://other.example/client.json","redirectURIs":["https://other.example/callback"],"assistant":"other"}`
)

func listOf(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

// stopsTheStart holds that the settings are not read with these lists, whether the
// door is set or not, and that the message names each of the parts.
func stopsTheStart(t *testing.T, name string, lists map[string]string, parts ...string) {
	t.Helper()
	for _, door := range []string{"", helperDoor} {
		t.Setenv(assistantDoorURLEnv, door)
		_, err := loadClients(t, lists)
		if err == nil {
			t.Errorf("%s, with the door %q: read; want a refusal", name, door)
			continue
		}
		for _, part := range parts {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s, with the door %q: the refusal %q does not name %s", name, door, err, part)
			}
		}
	}
}

func TestALabelAmongTheOrdinaryClientsStopsTheStart(t *testing.T) {
	for _, setting := range []string{ordinaryClients, extraClients} {
		other := map[string]string{ordinaryClients: extraClients, extraClients: ordinaryClients}[setting]
		for name, lists := range map[string]map[string]string{
			"alone":                                {setting: listOf(labelled)},
			"behind an ordinary client":            {setting: listOf(board, labelled)},
			"behind its own entry without a label": {setting: listOf(unlabelled, labelled)},
			"without a label in the other list":    {setting: listOf(labelled), other: listOf(unlabelled)},
			"in the assistants' list as well":      {setting: listOf(labelled), assistants: listOf(labelled)},
			"another in the assistants' list":      {setting: listOf(labelled), assistants: listOf(another)},
			"a label that would be refused":        {setting: listOf(strings.Replace(labelled, `"helper"`, `" "`, 1))},
		} {
			stopsTheStart(t, setting+", "+name, lists, setting+":", helper.ClientId, "assistant label", assistants)
		}
	}
}

func TestAnAssistantThatIsAnOrdinaryClientTooStopsTheStart(t *testing.T) {
	for _, setting := range []string{ordinaryClients, extraClients} {
		other := map[string]string{ordinaryClients: extraClients, extraClients: ordinaryClients}[setting]
		for name, lists := range map[string]map[string]string{
			"alone in both":            {setting: listOf(unlabelled), assistants: listOf(labelled)},
			"behind others in both":    {setting: listOf(board, unlabelled), assistants: listOf(another, labelled)},
			"another in the third one": {setting: listOf(unlabelled), other: listOf(board), assistants: listOf(labelled)},
		} {
			stopsTheStart(t, setting+", "+name, lists, setting+":", helper.ClientId, assistants)
		}
	}
	stopsTheStart(t, "in all three", map[string]string{ordinaryClients: listOf(unlabelled), extraClients: listOf(unlabelled),
		assistants: listOf(labelled)}, helper.ClientId, assistants)
}

func TestAnAssistantWithoutALabelStopsTheStart(t *testing.T) {
	for name, list := range map[string]string{
		"no label":                  listOf(unlabelled),
		"behind one with a label":   listOf(another, unlabelled),
		"an empty label":            listOf(strings.Replace(labelled, `"helper"`, `""`, 1)),
		"beside its labelled entry": listOf(labelled, unlabelled),
	} {
		stopsTheStart(t, name, map[string]string{assistants: list}, assistants+":", helper.ClientId, ordinaryClients)
	}
}

// What is wrong in the list of the assistants is said of that list.
func TestABadListOfAssistantsIsNamed(t *testing.T) {
	for name, list := range map[string]string{
		"no JSON":          `{not json`,
		"no list":          `{"clientId":"https://assistant.example/client.json"}`,
		"a negative limit": `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"helper","maxActiveSessions":-1}]`,
		"no client id":     `[{"redirectURIs":["https://assistant.example/callback"],"assistant":"helper"}]`,
		"no callback":      `[{"clientId":"https://assistant.example/client.json","assistant":"helper"}]`,
		"a wildcard":       `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/*"],"assistant":"helper"}]`,
		"a bad label":      `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"Helper"}]`,
		"two labels":       `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"helper"},{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"other"}]`,
	} {
		cfg, err := loadClients(t, map[string]string{assistants: list})
		if err == nil {
			cfg.Enabled, cfg.BaseURL, cfg.RegistrationMode = true, "http://localhost:8080", RegistrationModeInviteOnly
			cfg.InternalDefaultRole, cfg.AllowEphemeralKey = "reader", true
			err = cfg.Validate()
		}
		if err == nil || !strings.Contains(err.Error(), assistants) || strings.Contains(err.Error(), ordinaryClients) {
			t.Errorf("%s: got %v, want a refusal that names %s alone", name, err, assistants)
		}
	}
}

// Two entries for one client id stay two, with one label.
func TestARepeatedAssistantHasOneLabel(t *testing.T) {
	const twice = `[{"clientId":"https://assistant.example/client.json","redirectURIs":["https://assistant.example/callback"],"assistant":"helper"},` +
		`{"clientId":"https://assistant.example/client.json","redirectURIs":["http://localhost/callback"],"assistant":"helper"}]`
	cfg, err := loadClients(t, map[string]string{assistants: twice})
	if err == nil {
		err = cfg.ValidateAssistants()
	}
	if err != nil {
		t.Fatalf("one label on both was refused: %v", err)
	}
	got, ok := cfg.AssistantClient(helper.ClientId)
	if !ok || len(cfg.RegisteredClients) != 2 || !reflect.DeepEqual(got.RedirectURIs, []string{"https://assistant.example/callback"}) {
		t.Errorf("AssistantClient = %+v, %v, of %+v", got, ok, cfg.RegisteredClients)
	}
}

// A request may name a loopback callback with a port the settings do not list.
// The rest of it is what is listed, to the letter.
func TestAnAssistantsLoopbackCallbackBringsOnlyItsPort(t *testing.T) {
	client := helper
	client.RedirectURIs = []string{"http://127.0.0.1/callback"}
	cfg := Config{RegisteredClients: []RegisteredClient{client}}
	for callback, want := range map[string]bool{
		"http://127.0.0.1/callback":            true,
		"http://127.0.0.1:53122/callback":      true,
		"http://user@127.0.0.1:53122/callback": false,
		"http://127.0.0.1:53122/callback#part": false,
		"http://127.0.0.1:53122/callback#":     false,
		"http://127.0.0.1:53122/callback?x=1":  false,
		"http://127.0.0.1:53122/callback?":     false,
		"http://127.0.0.1:/callback":           false,
		"http://localhost:53122/callback":      false,
	} {
		if got := cfg.AllowsRedirectURI(client.ClientId, callback); got != want {
			t.Errorf("AllowsRedirectURI(%q) = %v, want %v", callback, got, want)
		}
	}
}

// A connector address is one of the instance's doors, compared as text: its
// own, or the api. address of an account's live front door.
func TestAssistantResource(t *testing.T) {
	eng := &doorEngine{rows: []map[string]any{
		{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
		{"reservedName": "memql.new.test", "status": "issuing", "accountId": "v1:accounts:account:a3"},
		{"reservedName": "memql.nameless.test", "status": "live"},
	}}
	doors := NewDoorResolver(eng)
	cfg := Config{AssistantDoorURL: helperDoor}

	// The instance's own door needs no look at the others.
	if got, door, ok, err := cfg.AssistantResource(context.Background(), doors, helperDoor); !ok || err != nil || got != helperDoor || door != "" {
		t.Errorf("the instance's door: got %q, %q, %v, %v", got, door, ok, err)
	}
	if eng.calls != 0 {
		t.Errorf("the instance's door took %d reads of the live doors", eng.calls)
	}

	const accountDoor = "https://api.memql.acme.test/mcp"
	if got, door, ok, err := cfg.AssistantResource(context.Background(), doors, accountDoor); !ok || err != nil || got != accountDoor || door != "memql.acme.test" {
		t.Errorf("a live front door: got %q, %q, %v, %v", got, door, ok, err)
	}

	for _, resource := range []string{
		"",
		"%zz",
		"https://api.example.test",
		"https://api.example.test/other",
		"https://api.example.test/mcp/",
		"https://api.example.test/mcp?x=1",
		"https://api.example.test/mcp#",
		"https://api.example.test:443/mcp",
		"https://API.example.test/mcp",
		"http://api.example.test/mcp",
		"https://api.other.test/mcp",
		"https://api.memql.new.test/mcp",
		"https://api.memql.ghost.test/mcp",
		"https://api.memql.nameless.test/mcp", // live, for no account anybody can name
		"https://api.memql.acme.test",
		"https://api.memql.acme.test/other",
		"https://api.memql.acme.test/mcp/",
		"https://api.memql.acme.test/mcp?",
		"https://api.memql.acme.test:443/mcp",
		"https://api.memql.acme.test./mcp",
		"https://API.memql.acme.test/mcp",
		"https://api.MEMQL.acme.test/mcp",
		"https://user@api.memql.acme.test/mcp",
		"http://api.memql.acme.test/mcp",
		"https://id.memql.acme.test/mcp",
		"https://app.memql.acme.test/mcp",
		"https://memql.acme.test/mcp",
	} {
		if got, door, ok, err := cfg.AssistantResource(context.Background(), doors, resource); ok || err != nil || got != "" || door != "" {
			t.Errorf("%q was accepted, as %q of the door %q, or failed: %v", resource, got, door, err)
		}
	}

	// A front door has the path the instance's door has.
	cfg.AssistantDoorURL = "https://api.example.test/assistant/mcp"
	if _, door, ok, _ := cfg.AssistantResource(context.Background(), doors, "https://api.memql.acme.test/assistant/mcp"); !ok || door != "memql.acme.test" {
		t.Errorf("a front door under the configured path: got %q, %v", door, ok)
	}
	if _, _, ok, _ := cfg.AssistantResource(context.Background(), doors, accountDoor); ok {
		t.Error("a front door was accepted under a path that is not the configured one")
	}

	for name, resource := range map[string]string{"nothing": "", "an account's door": accountDoor} {
		if _, _, ok, _ := (Config{}).AssistantResource(context.Background(), doors, resource); ok {
			t.Errorf("an instance with no door accepted %s", name)
		}
	}
	if _, _, ok, _ := cfg.AssistantResource(context.Background(), nil, "https://api.memql.acme.test/assistant/mcp"); ok {
		t.Error("a front door was accepted with nothing to look it up in")
	}
}

// NOT READ IS NOT "NO SUCH DOOR". An address that would be a front door's is refused
// from a list that was read, and not from none and not from an old one. One that is on
// the list goes on, however old that is, and what needs no list is told without it.
func TestAnAddressIsNotRefusedByAListThatCannotBeRead(t *testing.T) {
	const accountDoor, ghostDoor = "https://api.memql.acme.test/mcp", "https://api.memql.ghost.test/mcp"
	unread := context.DeadlineExceeded
	eng := &doorEngine{err: unread, rows: []map[string]any{
		{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
	}}
	doors, cfg := NewDoorResolver(eng), Config{AssistantDoorURL: helperDoor}
	told := func(when, resource string, want bool, wantErr error) {
		t.Helper()
		if _, _, ok, err := cfg.AssistantResource(context.Background(), doors, resource); ok != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: %s is a door: %v, %v; want %v, %v", when, resource, ok, err, want, wantErr)
		}
	}
	for resource, want := range map[string]bool{helperDoor: true, "https://api.example.test/other": false, "https://id.memql.acme.test/mcp": false} {
		told("before any read worked", resource, want, nil)
	}
	told("before any read worked", accountDoor, false, unread)
	told("before any read worked", ghostDoor, false, unread)

	eng.err = nil
	told("once it was read", accountDoor, true, nil)
	told("once it was read", ghostDoor, false, nil)

	eng.err, doors.loaded = unread, doors.loaded.Add(-2*doorCacheTTL)
	told("when it is old and cannot be read again", accountDoor, true, nil)
	told("when it is old and cannot be read again", ghostDoor, false, unread)
}

// A connection may have tokens for the instance's own door, and for the live front
// door of its own account.
func TestAConnectionsAddressIsADoorOfItsAccount(t *testing.T) {
	const accountDoor, nobodysDoor = "https://api.memql.acme.test/mcp", "https://api.memql.nameless.test/mcp"
	eng := &doorEngine{rows: []map[string]any{
		{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
		{"reservedName": "memql.new.test", "status": "issuing", "accountId": "v1:accounts:account:a2"},
		{"reservedName": "memql.nameless.test", "status": "live"},
	}}
	doors, cfg := NewDoorResolver(eng), Config{AssistantDoorURL: helperDoor}
	for name, tc := range map[string]struct {
		resource, account string
		want              bool
	}{
		"the instance's own":               {helperDoor, "a1", true},
		"no address":                       {"", "a2", false},
		"another path":                     {"https://api.example.test/other", "a2", false},
		"the account's front door":         {accountDoor, "a2", true},
		"another account's":                {accountDoor, "a1", false},
		"one that is not live":             {"https://api.memql.new.test/mcp", "a2", false},
		"one that nobody has":              {"https://api.memql.ghost.test/mcp", "a2", false},
		"one of no account":                {nobodysDoor, "a2", false},
		"one of no account, in no account": {nobodysDoor, "", false},
	} {
		if got, err := cfg.AssistantDoorOpen(context.Background(), doors, tc.resource, tc.account); got != tc.want || err != nil {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, tc.want)
		}
	}
	for _, resource := range []string{"", helperDoor, accountDoor} {
		if got, err := (Config{}).AssistantDoorOpen(context.Background(), doors, resource, "a2"); got || err != nil {
			t.Errorf("an instance with no door: got %v, %v for %q", got, err, resource)
		}
	}
}

// A FRONT DOOR IS GONE ONLY WHEN THE LIST OF NOW SAYS SO, read once more for it.
// While the list cannot be read, or not again, one that is missing is a failure of
// this node and not an answer. One that is on the old list goes on, and so does
// whatever needs no list.
func TestADoorIsNotGoneBecauseTheListCannotBeRead(t *testing.T) {
	const accountDoor, ghostDoor = "https://api.memql.acme.test/mcp", "https://api.memql.ghost.test/mcp"
	eng := &doorEngine{err: context.DeadlineExceeded, rows: []map[string]any{
		{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
	}}
	doors, cfg := NewDoorResolver(eng), Config{AssistantDoorURL: helperDoor}
	expect := func(when string, reads int, resource, account string, want bool, failure error) {
		t.Helper()
		before := eng.calls
		got, err := cfg.AssistantDoorOpen(context.Background(), doors, resource, account)
		if got != want || !errors.Is(err, failure) || eng.calls != before+reads {
			t.Errorf("%s: got %v, %v after %d reads for %s in %s; want %v, %v after %d",
				when, got, err, eng.calls-before, resource, account, want, failure, reads)
		}
	}
	unreadable := func(when string, onTheList bool) {
		t.Helper()
		expect(when, 0, helperDoor, "a2", true, nil)
		expect(when, 0, "https://api.example.test/other", "a2", false, nil)
		if onTheList {
			expect(when, 1, accountDoor, "a2", true, nil)
		} else {
			expect(when, 1, accountDoor, "a2", false, context.DeadlineExceeded)
		}
		expect(when, 1, accountDoor, "a1", false, context.DeadlineExceeded)
		expect(when, 1, ghostDoor, "a2", false, context.DeadlineExceeded)
	}

	unreadable("before the first read", false)
	eng.err = nil
	expect("once it could be read", 1, accountDoor, "a2", true, nil)
	expect("within the minute", 1, accountDoor, "a1", false, nil)
	eng.err = context.DeadlineExceeded
	expect("when it cannot be read once more", 1, accountDoor, "a1", false, context.DeadlineExceeded)
	expect("when it cannot be read once more", 0, accountDoor, "a2", true, nil)
	doors.loaded = doors.loaded.Add(-2 * doorCacheTTL)
	unreadable("with an old list", true)
	eng.err = nil
	expect("once it could be read again", 2, ghostDoor, "a2", false, nil)

	// A door may have opened since the list was read, on another node.
	eng.rows = append(eng.rows, map[string]any{"reservedName": "memql.ghost.test", "status": "live", "accountId": "v1:accounts:account:a2"})
	expect("once it opened", 1, ghostDoor, "a2", true, nil)
	expect("from then on", 0, ghostDoor, "a2", true, nil)

	// The engine may give no more than a part of the list. That is as good as the whole
	// one for a door that is on it, and says nothing of the others.
	eng.rows, eng.cut = eng.rows[1:], true
	expect("with a part of the list", 0, accountDoor, "a2", true, nil)
	doors.loaded = doors.loaded.Add(-2 * doorCacheTTL)
	expect("with a part of the list", 1, ghostDoor, "a2", true, nil)
	before := eng.calls
	if got, err := cfg.AssistantDoorOpen(context.Background(), doors, accountDoor, "a2"); got || err == nil || eng.calls != before+1 {
		t.Errorf("with a part of the list: got %v, %v after %d reads; want an error after one", got, err, eng.calls-before)
	}

	doors = nil
	if got, err := cfg.AssistantDoorOpen(context.Background(), doors, accountDoor, "a2"); got || err == nil {
		t.Errorf("with no list at all: got %v, %v; want an error", got, err)
	}
	expect("with no list at all", 0, helperDoor, "a2", true, nil)
}

func TestAStoredClientIsNeverAnAssistant(t *testing.T) {
	row := oauthClientNode(helper.ClientId, `["https://assistant.example/callback"]`)
	row.Payload.Fields["assistant"] = structpb.NewStringValue("helper")
	cfg := Config{AssistantDoorURL: helperDoor}
	store := &Store{Engine: &resolverFakeEngine{nodes: []*memqlv1.MemoryNode{row}}}

	got := ResolveClient(context.Background(), cfg, store, helper.ClientId)
	if got == nil {
		t.Fatal("the stored client did not resolve")
	}
	if got.Assistant != "" {
		t.Errorf("a stored client resolved with the assistant label %q", got.Assistant)
	}
	if _, ok := cfg.AssistantClient(helper.ClientId); ok {
		t.Error("a stored client was taken for an assistant")
	}
}
