package app

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// approvals_test.go -- where an app can ask for approvals, and what it may put
// before a person. What becomes of a request is tested over real rows, in
// approvals_db_test.go.

// aDigest is the digest of what the tests ask for, and anotherDigest one of
// something else.
var (
	aDigest       = strings.Repeat("a1", 32)
	anotherDigest = strings.Repeat("a2", 32)
)

// lending is what the tests ask a person to approve.
func lending() ApprovalAsk {
	return ApprovalAsk{Says: `Lend "Ana's Mac" to Ben`, Details: []string{"Until tomorrow at 18:00"}, Digest: aDigest, Subject: "notices.noticeLend"}
}

// THE PAGE ON WHICH A PERSON ANSWERS IS THERE WITH A DOOR FOR ASSISTANTS, so an app
// asks for approvals in an instance that has one, while the node is being wired. The
// API node has the door. An app's own node has none, and goes by the setting.
func TestApprovalsAreForAnInstanceWithADoor(t *testing.T) {
	ownNode := func(door string) func(t *testing.T) *Wiring {
		return func(t *testing.T) *Wiring {
			t.Setenv(assistantDoorSetting, door)
			_, w := wiringOn(t, "notices")
			return w
		}
	}
	apiNode := func(change func(*App, *Wiring)) func(t *testing.T) *Wiring {
		return func(t *testing.T) *Wiring {
			a, w := apiNodeWithDoor(t, exampleDoor)
			change(a, w)
			return w
		}
	}
	for name, c := range map[string]struct {
		w    func(t *testing.T) *Wiring
		says string // "" where it works
	}{
		"the API node":               {apiNode(func(*App, *Wiring) {}), ""},
		"the API node, with no door": {apiNode(func(a *App, _ *Wiring) { a.assistantDoor = nil }), assistantDoorSetting + " is not set"},
		"the API node, with no authentication": {apiNode(func(a *App, _ *Wiring) {
			a.assistantDoor, a.authDisabled = nil, true
		}), "authentication is switched off"},
		"a wiring that returned":              {apiNode(func(_ *App, w *Wiring) { w.done = true }), "after its wiring returned"},
		"an app's own node":                   {ownNode(exampleDoor), ""},
		"an app's own node, with no door":     {ownNode(""), assistantDoorSetting + " is not set"},
		"an app's own node, with a wrong one": {ownNode("not an address"), assistantDoorSetting},
		"an app's own node, with no authentication": {func(t *testing.T) *Wiring {
			w := ownNode(exampleDoor)(t)
			w.app.authDisabled = true
			return w
		}, "authentication is switched off"},
	} {
		t.Run(name, func(t *testing.T) {
			w := c.w(t)
			approvals, err := w.Approvals()
			if c.says == "" {
				require.NoError(t, err)
				require.NotNil(t, approvals)
				return
			}
			require.ErrorContains(t, err, c.says)
			require.ErrorContains(t, err, "app notices:")
			require.Nil(t, approvals)
		})
	}
}

// AN INVITATION IS MADE WHERE ITS PAGE IS, so inviting asks what the sign-in node asks before
// it mounts its pages. A node whose settings name no assistant offers none.
func TestInvitingIsForAnInstanceWithThePageOfItsLink(t *testing.T) {
	const listed = `[{"clientId": "https://assistant.example/client.json", "redirectURIs": ["https://assistant.example/callback"], "assistant": "helper"}]`
	for name, c := range map[string]struct {
		door, clients, baseURL string
		change                 func(*App)
		says                   string // "" where there is a page
	}{
		"a door and an assistant":            {door: exampleDoor, clients: listed, baseURL: "https://identity.example.test"},
		"the address is read when it is due": {door: exampleDoor, clients: listed},
		"no door":                            {clients: listed, says: assistantDoorSetting + " is not set"},
		"no assistant":                       {door: exampleDoor, says: "MEMQL_ASSISTANT_CLIENTS names no assistant"},
		"an assistant without a label":       {door: exampleDoor, clients: `[{"clientId": "x", "redirectURIs": ["https://x.example/callback"]}]`, says: "MEMQL_ASSISTANT_CLIENTS"},
		"no web address to sign in at":       {door: exampleDoor, clients: listed, baseURL: "identity.example.test", says: "MEMQL_IDENTITY_BASE_URL"},
		"no authentication":                  {door: exampleDoor, clients: listed, change: func(a *App) { a.authDisabled = true }, says: "authentication is switched off"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(assistantDoorSetting, c.door)
			t.Setenv("MEMQL_ASSISTANT_CLIENTS", c.clients)
			t.Setenv("MEMQL_IDENTITY_BASE_URL", c.baseURL)
			own, _ := wiringOn(t, "notices")
			api, _ := apiNodeWithDoor(t, exampleDoor)
			if c.door == "" {
				api.assistantDoor = nil
			}
			for _, a := range []*App{own, api} {
				if c.change != nil {
					c.change(a)
				}
				err := a.checkInvitationPage()
				if c.says == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, c.says)
				}
			}
		})
	}
}

// WHAT A PERSON READS IS NEVER CUT. What is too long for the page is refused, because
// the end of it could be what matters. The error holds none of the text: names are in
// it.
func TestAnAskThatAPageCannotShowIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*ApprovalAsk)
		says   string
	}{
		"no sentence":                 {func(ask *ApprovalAsk) { ask.Says = "" }, "Says"},
		"a sentence that shows none":  {func(ask *ApprovalAsk) { ask.Says = " \u200b\n\u202e" }, "Says"},
		"a sentence that is too long": {func(ask *ApprovalAsk) { ask.Says = strings.Repeat("é", 301) }, "Says"},
		"too many lines":              {func(ask *ApprovalAsk) { ask.Details = slices.Repeat([]string{"a"}, 61) }, "Details"},
		"a line that is too long":     {func(ask *ApprovalAsk) { ask.Details = []string{"a", strings.Repeat("é", 121)} }, "Details"},
		"no digest":                   {func(ask *ApprovalAsk) { ask.Digest = "" }, "Digest"},
		"half a digest":               {func(ask *ApprovalAsk) { ask.Digest = aDigest[:32] }, "Digest"},
		"a digest in capitals":        {func(ask *ApprovalAsk) { ask.Digest = strings.ToUpper(aDigest) }, "Digest"},
		"no subject":                  {func(ask *ApprovalAsk) { ask.Subject = " " }, "Subject"},
		"five digits":                 {func(ask *ApprovalAsk) { ask.Number = "12345" }, "Number"},
		"no digits":                   {func(ask *ApprovalAsk) { ask.Number = "12345a" }, "Number"},
		"digits of another script":    {func(ask *ApprovalAsk) { ask.Number = "١٢٣٤٥٦" }, "Number"},
	} {
		ask := lending()
		tc.change(&ask)
		_, err := ask.shown()
		require.ErrorContains(t, err, tc.says, name)
		require.NotContains(t, err.Error(), "éé", name)
	}
	for name, change := range map[string]func(*ApprovalAsk){
		"the longest sentence": func(ask *ApprovalAsk) { ask.Says = strings.Repeat("é", 300) },
		"the most lines":       func(ask *ApprovalAsk) { ask.Details = slicesOf(4, strings.Repeat("é", 120)) },
		"no lines":             func(ask *ApprovalAsk) { ask.Details = nil },
		"a number":             func(ask *ApprovalAsk) { ask.Number = "042917" },
	} {
		ask := lending()
		change(&ask)
		shown, err := ask.shown()
		require.NoError(t, err, name)
		require.Equal(t, ask, shown, name)
	}
}

func slicesOf(n int, text string) (lines []string) {
	for range n {
		lines = append(lines, text)
	}
	return lines
}

// A name in a sentence was chosen by somebody. It adds no line to it and turns none of
// it round.
func TestAnAskIsShownOnItsOwnLines(t *testing.T) {
	ask := lending()
	ask.Says, ask.Details = "Lend \u202ecaM\u202c\nto  Ben", []string{"Until\ttomorrow", " ", "at 18:00"}
	shown, err := ask.shown()
	require.NoError(t, err)
	require.Equal(t, "Lend caM to Ben", shown.Says)
	require.Equal(t, []string{"Until tomorrow", "at 18:00"}, shown.Details)
}

// Whose request it is comes from the door and from nothing else.
func TestAnAssistantsApprovalNeedsARequestFromTheDoor(t *testing.T) {
	_, w := apiNodeWithDoor(t, exampleDoor)
	approvals, err := w.Approvals()
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "https://api.example.test/mcp", nil)
	_, err = approvals.Ask(r, lending())
	require.ErrorIs(t, err, errNotOfAnAssistant)
	state, err := approvals.Take(r, "r1", aDigest)
	require.ErrorIs(t, err, errNotOfAnAssistant)
	require.Empty(t, state)
}
