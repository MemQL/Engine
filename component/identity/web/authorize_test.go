package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

const (
	instanceDoor = "https://api.example.test/mcp"
	accountDoor  = "https://api.memql.acme.test/mcp"
	issuerHost   = "identity.example.test"
	doorHost     = "id.memql.acme.test"
)

// challenge is as long as a code challenge is.
var challenge = strings.Repeat("c", 43)

// helper is a made-up assistant.
var helper = identity.RegisteredClient{ClientId: "https://assistant.example/client.json",
	RedirectURIs: []string{"https://assistant.example/callback"}, Name: "Helper", Assistant: "helper"}

// board is an ordinary client of the settings: no assistant.
var board = identity.RegisteredClient{ClientId: "board", RedirectURIs: []string{"https://board.example.test/callback"}}

// tool is a made-up program on the person's own computer.
var tool = identity.RegisteredClient{ClientId: "example-tool", RedirectURIs: []string{"http://127.0.0.1:7421/callback"}, Name: "Example tool"}

// liveDoors stands one live front door in, memql.acme.test, and counts how
// often it is read. With failure set nothing can be read.
type liveDoors struct {
	reads   int
	failure error
}

func (d *liveDoors) Execute(context.Context, string) (*memql.ExecuteResult, error) {
	d.reads++
	if d.failure != nil {
		return nil, d.failure
	}
	return memql.NewResultWithOutput([]any{
		map[string]any{"reservedName": "memql.acme.test", "status": "live", "accountId": "v1:accounts:account:a2"},
	}), nil
}

// testServer serves an instance named Example that accepts one assistant, and whose
// settings name a tool.
func testServer(assistant identity.RegisteredClient) *Server {
	return &Server{
		Cfg: identity.Config{
			BaseURL:           "https://" + issuerHost,
			BrandName:         "Example",
			AssistantDoorURL:  instanceDoor,
			RegisteredClients: []identity.RegisteredClient{board, tool, assistant},
		},
		Doors:  identity.NewDoorResolver(&liveDoors{}),
		Logger: slog.New(slog.DiscardHandler),
	}
}

// issuerOf is what the metadata of s calls it, as an assistant reads it.
func issuerOf(t *testing.T, s *Server) string {
	t.Helper()
	w := httptest.NewRecorder()
	identity.OAuthServerMetadataHandler(s.Cfg).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	var says struct{ Issuer string }
	if err := json.Unmarshal(w.Body.Bytes(), &says); err != nil || says.Issuer == "" {
		t.Fatalf("the metadata names no issuer: %v: %s", err, w.Body)
	}
	return says.Issuer
}

func get(s *Server, host, target string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	s.Mount(mux)
	r := httptest.NewRequest(http.MethodGet, "https://"+host+target, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// authorize is a request the connect page answers, with change applied: a
// parameter it names replaces the one here.
func authorize(t *testing.T, change string) string {
	t.Helper()
	q := url.Values{
		"client_id":             {helper.ClientId},
		"redirect_uri":          {"https://assistant.example/callback"},
		"response_type":         {"code"},
		"state":                 {"s1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	changed, err := url.ParseQuery(change)
	if err != nil {
		t.Fatalf("change %q: %v", change, err)
	}
	maps.Copy(q, changed)
	return "/authorize?" + q.Encode()
}

// authorizeTool is a request that the page for a tool answers, with change applied
// in the same way.
func authorizeTool(t *testing.T, change string) string {
	t.Helper()
	q := url.Values{"client_id": {tool.ClientId}, "redirect_uri": tool.RedirectURIs, "response_mode": {"form_post"}}
	changed, err := url.ParseQuery(change)
	if err != nil {
		t.Fatalf("change %q: %v", change, err)
	}
	maps.Copy(q, changed)
	return authorize(t, q.Encode())
}

func TestAuthorize(t *testing.T) {
	cases := []struct {
		name, host, change    string
		status                int
		wantErr, wantLocation string
	}{
		{"unknown client gets a page", issuerHost, "client_id=https://other.example/c.json", 400, "", ""},
		{"no client gets a page", issuerHost, "client_id=", 400, "", ""},
		{"unlisted callback gets a page", issuerHost, "redirect_uri=https://assistant.example/else", 400, "", ""},
		{"no callback gets a page", issuerHost, "redirect_uri=", 400, "", ""},
		{"another client's callback gets a page", issuerHost, "redirect_uri=https://board.example.test/callback", 400, "", ""},
		{"an ordinary client is refused", issuerHost, "client_id=board&redirect_uri=https://board.example.test/callback", 400, "", ""},
		{"an unlisted callback is not told what else is wrong", issuerHost, "redirect_uri=https://assistant.example/else&response_type=token&code_challenge=", 400, "", ""},
		{"wrong response type", issuerHost, "response_type=token", 302, "unsupported_response_type", ""},
		{"no challenge", issuerHost, "code_challenge=", 302, "invalid_request", ""},
		{"plain challenge", issuerHost, "code_challenge_method=plain", 302, "invalid_request", ""},
		{"no challenge method", issuerHost, "code_challenge_method=", 302, "invalid_request", ""},
		{"wrong response type before no challenge", issuerHost, "response_type=token&code_challenge=", 302, "unsupported_response_type", ""},
		{"wrong response type before another resource", issuerHost, "response_type=token&resource=https://api.other.test/mcp", 302, "unsupported_response_type", ""},
		{"no challenge before another resource", issuerHost, "code_challenge=&resource=https://api.other.test/mcp", 302, "invalid_request", ""},
		{"two clients", issuerHost, "client_id=" + helper.ClientId + "&client_id=board", 400, "", ""},
		{"two callbacks", issuerHost, "redirect_uri=https://assistant.example/callback&redirect_uri=https://assistant.example/else", 400, "", ""},
		{"two states", issuerHost, "state=s1&state=s2", 302, "invalid_request", ""},
		{"two challenges", issuerHost, "code_challenge=" + challenge + "&code_challenge=other", 302, "invalid_request", ""},
		{"two challenge methods", issuerHost, "code_challenge_method=S256&code_challenge_method=S256", 302, "invalid_request", ""},
		{"two scopes", issuerHost, "scope=one&scope=two", 302, "invalid_request", ""},
		{"wrong response type on the door", doorHost, "response_type=token&resource=" + accountDoor, 302, "unsupported_response_type", ""},
		{"a response type twice before a wrong one", issuerHost, "response_type=token&response_type=token", 302, "invalid_request", ""},
		{"another host's resource", issuerHost, "resource=https://api.other.test/mcp", 302, "invalid_target", ""},
		{"another path", issuerHost, "resource=https://api.example.test/other", 302, "invalid_target", ""},
		{"a resource of no live door", issuerHost, "resource=https://api.memql.ghost.test/mcp", 302, "invalid_target", ""},
		{"two resources", issuerHost, "resource=" + instanceDoor + "&resource=" + accountDoor, 302, "invalid_target", ""},
		{"a door's resource goes to the door", issuerHost, "resource=" + accountDoor, 302, "", "https://id.memql.acme.test/authorize?"},
		{"the instance's resource goes to the issuer", doorHost, "resource=" + instanceDoor, 302, "", "https://identity.example.test/authorize?"},
		{"no resource is the instance's", doorHost, "", 302, "", "https://identity.example.test/authorize?"},
		{"the page", issuerHost, "", 200, "", ""},
		{"the page for the instance's resource", issuerHost, "resource=" + instanceDoor, 200, "", ""},
		{"the page on the door", doorHost, "resource=" + accountDoor, 200, "", ""},
		{"the page on a host written another way", "IDENTITY.example.test.:443", "", 200, "", ""},
		{"a host that is no live door", "id.memql.ghost.test", "", 404, "", ""},
		{"a host that is no live door, and its own resource", "id.memql.ghost.test", "resource=https://api.memql.ghost.test/mcp", 404, "", ""},
		{"another host of the door", "api.memql.acme.test", "resource=" + accountDoor, 404, "", ""},
		{"a host that holds the issuer's name", issuerHost + ".other.test", "", 404, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := authorize(t, tc.change)
			s := testServer(helper)
			w := get(s, tc.host, target)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body)
			}
			location := w.Header().Get("Location")
			switch {
			case tc.wantErr != "":
				if want := "https://assistant.example/callback?error=" + tc.wantErr + "&iss=" + url.QueryEscape(issuerOf(t, s)) + "&state=s1"; location != want {
					t.Errorf("sent to %q, want %q", location, want)
				}
			case tc.wantLocation != "":
				_, query, _ := strings.Cut(target, "?")
				if location != tc.wantLocation+query {
					t.Errorf("sent to %q, want %q with the same query", location, tc.wantLocation)
				}
			case location != "":
				t.Errorf("sent to %q, want no redirect", location)
			}
			if refused := strings.Contains(w.Body.String(), "This app is not allowed to connect here."); refused != (tc.status == 400) {
				t.Errorf("a %d that says the app is not allowed: %v", tc.status, refused)
			}
		})
	}
}

// withoutAssistants are two instances that accept no assistant: one has no door for
// one, and the other names none. A request and an invitation wait on each.
func withoutAssistants() map[string]*Server {
	noDoor, noAssistant := asking(nil), asking(nil)
	noDoor.Invitations, noAssistant.Invitations = oneInvitation{}, oneInvitation{}
	noAssistant.Cfg = testServer(board).Cfg
	noDoor.Cfg.AssistantDoorURL = ""
	return map[string]*Server{"no door": noDoor, "no assistant": noAssistant}
}

// The page of a person's connections, the one of a request that they are asked to
// approve and the one of an invitation are there while the instance accepts an
// assistant. The route of the connect page is there for the tools as well, and so are
// the files of the pages. It tells an assistant that it is not allowed to connect.
func TestWhatIsForAssistantsIsAbsentWhenTheyAreOff(t *testing.T) {
	for name, s := range withoutAssistants() {
		for _, target := range []string{"/connections", "/approve?request=r1", "/invitation?code=c1"} {
			if w := get(s, issuerHost, target); w.Code != http.StatusNotFound {
				t.Errorf("%s: GET %s = %d, want 404", name, target, w.Code)
			}
		}
		if w := get(s, issuerHost, authorize(t, "")); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "This app is not allowed to connect here.") {
			t.Errorf("%s: an assistant gets a %d, want the 400 page:\n%s", name, w.Code, w.Body)
		}
	}
}

// Where the settings give people no web address to sign in at, there is no page.
func TestThereAreNoPagesWithNowhereToSignIn(t *testing.T) {
	s := asking(nil)
	s.Invitations = oneInvitation{}
	s.Cfg.BaseURL = "ftp://" + issuerHost
	for _, target := range []string{authorize(t, ""), authorizeTool(t, ""), "/connections", "/approve?request=r1", "/invitation?code=c1", "/assistant/static/connect.js", "/assistant/static/tool.js", "/assistant/static/pages.css"} {
		if w := get(s, issuerHost, target); w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", target, w.Code)
		}
	}
}

// A refusal that goes back to the callback keeps what the callback's own
// address holds, and makes up no state.
func TestARefusalGoesBackToTheCallbackAsListed(t *testing.T) {
	listed := helper
	listed.RedirectURIs = []string{"https://assistant.example/callback?from=here"}
	s := testServer(listed)
	w := get(s, issuerHost,
		authorize(t, "redirect_uri=https://assistant.example/callback?from=here&state=&response_type=token"))
	if got, want := w.Header().Get("Location"),
		"https://assistant.example/callback?error=unsupported_response_type&from=here&iss="+url.QueryEscape(issuerOf(t, s)); got != want {
		t.Errorf("sent to %q, want %q", got, want)
	}
}

// An assistant is connected to many instances. It compares who answered with the
// issuer it knows, letter by letter. So what goes back to it names the issuer as
// the metadata does, however the settings write it and on whichever host the page
// was drawn.
func TestWhatGoesBackNamesTheIssuerLetterByLetter(t *testing.T) {
	for _, issuer := range []string{"https://identity.example.test/", "https://IDENTITY.example.test", "https://identity.example.test:8443", "http://identity.example.test"} {
		for host, resource := range map[string]string{issuerHost: instanceDoor, doorHost: accountDoor} {
			s := testServer(helper)
			s.Cfg.BaseURL = issuer
			refused := get(s, host, authorize(t, "code_challenge=&resource="+resource))
			cancel := cancelLink.FindStringSubmatch(get(s, host, authorize(t, "resource="+resource)).Body.String())
			if refused.Code != http.StatusFound || cancel == nil {
				t.Fatalf("%s on %s: refused with a %d, and the page's way back is %q", issuer, host, refused.Code, cancel)
			}
			for _, back := range []string{refused.Header().Get("Location"), html.UnescapeString(cancel[1])} {
				if u, err := url.Parse(back); err != nil || u.Query().Get("iss") != issuerOf(t, s) {
					t.Errorf("%s on %s: %q does not name the issuer %q", issuer, host, back, issuerOf(t, s))
				}
			}
		}
	}
}

func TestALoopbackCallbackMayUseAnyPort(t *testing.T) {
	local := helper
	local.RedirectURIs = []string{"http://127.0.0.1/callback"}
	s := testServer(local)

	w := get(s, issuerHost, authorize(t, "redirect_uri=http://127.0.0.1:53122/callback"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
	if got := dataOf(w)["callback"]; got != "http://127.0.0.1:53122/callback" {
		t.Errorf("the page holds the callback %q, without the port it was asked for", got)
	}

	for _, callback := range []string{
		"http://127.0.0.1:53122/else",
		"http://user@127.0.0.1:53122/callback",
		"http://127.0.0.1:53122/callback%23part",
		"http://127.0.0.1:53122/callback?code=x",
		"https://assistant.example/callback",
	} {
		if w := get(s, issuerHost, authorize(t, "redirect_uri="+callback)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", callback, w.Code)
		}
	}
}

var (
	dataAttribute = regexp.MustCompile(`\sdata-([a-z-]+)="([^"]*)"`)
	cancelLink    = regexp.MustCompile(`<a [^>]*href="([^"]*)"[^>]*>Cancel</a>`)
)

// dataOf returns the page's data- attributes as a script reads them.
func dataOf(w *httptest.ResponseRecorder) map[string]string {
	out := map[string]string{}
	for _, m := range dataAttribute.FindAllStringSubmatch(w.Body.String(), -1) {
		out[m[1]] = html.UnescapeString(m[2])
	}
	return out
}

func TestConnectPageSaysWhoAndWhere(t *testing.T) {
	for _, tc := range []struct{ host, change, connections string }{
		{issuerHost, "", "identity.example.test/connections"},
		{doorHost, "resource=" + accountDoor, "id.memql.acme.test/connections"},
	} {
		s := testServer(helper)
		w := get(s, tc.host, authorize(t, tc.change))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", tc.host, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("%s: Content-Type %q", tc.host, got)
		}
		body := w.Body.String()
		for _, want := range []string{
			"<h1>Example</h1>",
			"<bdi>Helper</bdi> wants to connect to <bdi>Example</bdi> and act as you.",
			"It will see and do what your role allows, in the apps offered to agent providers.",
			"It returns to assistant.example. You can end this at any time at " + tc.connections + ".",
			"Approve with your passkey</button>",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q:\n%s", tc.host, want, body)
			}
		}
		cancel := cancelLink.FindStringSubmatch(body)
		if cancel == nil {
			t.Fatalf("%s: the page has no link to cancel", tc.host)
		}
		if got, want := html.UnescapeString(cancel[1]),
			"https://assistant.example/callback?error=access_denied&iss="+url.QueryEscape(issuerOf(t, s))+"&state=s1"; got != want {
			t.Errorf("%s: Cancel goes to %q, want %q", tc.host, got, want)
		}
	}
}

// What the instance and the assistant are called when the settings do not say.
func TestConnectPageNamesWhatHasNoName(t *testing.T) {
	unnamed := helper
	unnamed.Name = ""
	s := testServer(unnamed)
	s.Cfg.BrandName = ""
	body := get(s, issuerHost, authorize(t, "")).Body.String()
	for _, want := range []string{"<h1>MemQL</h1>", "<bdi>helper</bdi> wants to connect to <bdi>MemQL</bdi> and act as you."} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not say %q:\n%s", want, body)
		}
	}
}

// A name may be written from right to left, or hold characters that turn whatever
// comes after it. It stands apart from the page's words and turns none of them.
func TestConnectPageKeepsNamesApartFromItsWords(t *testing.T) {
	turning := helper
	turning.Name = " Helper\u2069\u202e"
	s := testServer(turning)
	s.Cfg.BrandName = "\u202eExample\u2069"
	w := get(s, issuerHost, authorize(t, ""))
	for _, want := range []string{"<h1>Example</h1>", "<bdi>Helper</bdi> wants to connect to <bdi>Example</bdi> and act as you."} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page does not hold %q:\n%s", want, w.Body)
		}
	}
	if got := dataOf(w)["assistant"]; got != "Helper" {
		t.Errorf("the page's script is given the name %+q", got)
	}
}

// The page's script reads what was checked from one element. The callback has
// to come through as it was sent, because the next request is compared with it.
func TestConnectPageHoldsWhatWasChecked(t *testing.T) {
	const callback = "https://assistant.example/callback?to=a%2fb&n='1'&m=<2>"
	listed := helper
	listed.RedirectURIs = []string{callback}
	state := `s1"><script>x</script>&'`

	for _, tc := range []struct{ host, asked, held string }{
		{issuerHost, "", instanceDoor},
		{issuerHost, instanceDoor, instanceDoor},
		{doorHost, accountDoor, accountDoor},
	} {
		q := url.Values{"redirect_uri": {callback}, "state": {state}, "resource": {tc.asked}}
		w := get(testServer(listed), tc.host, authorize(t, q.Encode()))
		if w.Code != http.StatusOK {
			t.Fatalf("%s asking for %q: status %d, want 200", tc.host, tc.asked, w.Code)
		}
		want := map[string]string{
			"client-id":             helper.ClientId,
			"callback":              callback,
			"state":                 state,
			"code-challenge":        challenge,
			"code-challenge-method": "S256",
			"resource":              tc.held,
			"assistant":             "Helper",
		}
		if got := dataOf(w); !maps.Equal(got, want) {
			t.Errorf("%s asking for %q: the page holds\n%v\nwant\n%v", tc.host, tc.asked, got, want)
		}
		if n := strings.Count(w.Body.String(), "data-client-id="); n != 1 {
			t.Errorf("%d elements hold the parameters, want one", n)
		}
	}
}

func TestConnectPageEscapesWhatItShows(t *testing.T) {
	marked := helper
	marked.Name = "<b>x</b>"
	s := testServer(marked)
	s.Cfg.BrandName = "<i>y</i>"
	body := get(s, issuerHost, authorize(t, "state="+url.QueryEscape(`"><script>z</script>`))).Body.String()
	for _, markup := range []string{"<b>", "<i>", "<script>"} {
		if strings.Contains(body, markup) {
			t.Errorf("the page holds the markup %s:\n%s", markup, body)
		}
	}
	if want := "<bdi>&lt;b&gt;x&lt;/b&gt;</bdi> wants to connect to <bdi>&lt;i&gt;y&lt;/i&gt;</bdi> and act as you."; !strings.Contains(body, want) {
		t.Errorf("the page does not show the names as text:\n%s", body)
	}
}

// policyWithForms is the content security policy of a page whose forms go to origin.
func policyWithForms(origin string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action " + origin
}

// Every answer forbids whatever is not the instance's own file, is kept
// nowhere, and tells no other site which address led to it: the address holds
// what the assistant or the tool sent. No page stands in another's frame, and none
// but the page for a tool has a form that goes anywhere.
func TestEveryAnswerHasTheHeadersOfAPage(t *testing.T) {
	const nowhere, toTheTool = "'none'", "http://127.0.0.1:7421"
	for name, tc := range map[string]struct {
		host, target string
		status       int
		forms        string
	}{
		"the page":                        {issuerHost, authorize(t, ""), 200, nowhere},
		"the page of a refusal":           {issuerHost, authorize(t, "client_id=x"), 400, nowhere},
		"the page of a failure":           {doorHost, authorize(t, ""), 500, nowhere},
		"back to the callback":            {issuerHost, authorize(t, "response_type=token"), 302, nowhere},
		"on to the door":                  {issuerHost, authorize(t, "resource="+accountDoor), 302, nowhere},
		"no live door":                    {"id.memql.ghost.test", authorize(t, ""), 404, nowhere},
		"the page for a tool":             {issuerHost, authorizeTool(t, ""), 200, toTheTool},
		"the refusal of a tool":           {issuerHost, authorizeTool(t, "redirect_uri=http://127.0.0.1:7422/callback"), 400, nowhere},
		"the page of a failure of a tool": {doorHost, authorizeTool(t, ""), 500, nowhere},
		"back to the tool":                {issuerHost, authorizeTool(t, "response_mode=query"), 302, nowhere},
		"a tool, on to the issuer":        {doorHost, authorizeTool(t, ""), 302, nowhere},
		"the connections":                 {issuerHost, "/connections", 200, nowhere},
		"the connections, else":           {"id.memql.ghost.test", "/connections", 404, nowhere},
		"the passkeys":                    {issuerHost, "/passkeys", 200, nowhere},
		"the recovery key":                {issuerHost, "/recover", 200, nowhere},
		"the recovery key, else":          {doorHost, "/recover", 404, nowhere},
		"a request":                       {issuerHost, "/approve?request=r1", 200, nowhere},
		"no request":                      {issuerHost, "/approve?request=r2", 404, nowhere},
		"a request, else":                 {"id.memql.ghost.test", "/approve?request=r1", 404, nowhere},
		"the script":                      {issuerHost, "/assistant/static/connect.js", 200, nowhere},
		"the page of a letter":            {issuerHost, "/authorize/letter", 200, nowhere},
		"the page of a letter, else":      {doorHost, "/authorize/letter", 404, nowhere},
		"no such file":                    {issuerHost, "/assistant/static/else.js", 404, nowhere},
	} {
		s := asking(nil)
		s.EmailSignInAt = "https://app.example.test"
		if tc.status == 500 {
			s.Doors = identity.NewDoorResolver(&liveDoors{failure: errors.New("no list")})
		}
		w := get(s, tc.host, tc.target)
		if w.Code != tc.status {
			t.Errorf("%s: status %d, want %d", name, w.Code, tc.status)
		}
		for header, want := range map[string]string{
			"Content-Security-Policy": policyWithForms(tc.forms),
			"Cache-Control":           "no-store",
			"Referrer-Policy":         "no-referrer",
			"X-Content-Type-Options":  "nosniff",
			"X-Frame-Options":         "DENY",
		} {
			if got := w.Header().Get(header); got != want {
				t.Errorf("%s: %s is %q, want %q", name, header, got, want)
			}
		}
	}
}

// The policy allows no inline script or style, so a page that held one would
// lose it, and the instance's pages show nobody's logo.
func TestPagesHoldNothingInline(t *testing.T) {
	inline := regexp.MustCompile(`(?i)<style|<img|<svg|\sstyle\s*=|\son[a-z]+\s*=|javascript:`)
	scripts := regexp.MustCompile(`(?i)<script[^>]*>([^<]*)`)
	links := regexp.MustCompile(`(?:src|<link rel="stylesheet" href)="([^"]+)"`)
	for name, target := range map[string]string{
		"the connect page":     authorize(t, ""),
		"the page for a tool":  authorizeTool(t, ""),
		"a refusal":            authorize(t, "client_id=x"),
		"the connections page": "/connections",
		"the passkeys page":    "/passkeys",
		"the recovery page":    "/recover",
		"a request":            "/approve?request=r1",
		"no request":           "/approve?request=r2",
		"the page of a letter": "/authorize/letter",
	} {
		s := asking(nil)
		s.EmailSignInAt = "https://app.example.test"
		body := get(s, issuerHost, target).Body.String()
		if found := inline.FindString(body); found != "" {
			t.Errorf("%s holds %q:\n%s", name, found, body)
		}
		for _, script := range scripts.FindAllStringSubmatch(body, -1) {
			if !strings.Contains(script[0], " src=") || script[1] != "" {
				t.Errorf("%s holds an inline script: %q", name, script[0])
			}
		}
		files := links.FindAllStringSubmatch(body, -1)
		if len(files) == 0 {
			t.Errorf("%s loads no file", name)
		}
		for _, file := range files {
			if w := get(s, issuerHost, file[1]); w.Code != http.StatusOK {
				t.Errorf("%s loads %s, which answers %d", name, file[1], w.Code)
			}
		}
	}
}

func TestStaticFilesHaveTheirTypes(t *testing.T) {
	for file, want := range map[string]string{
		"connect.js":     "text/javascript; charset=utf-8",
		"add.js":         "text/javascript; charset=utf-8",
		"letter.js":      "text/javascript; charset=utf-8",
		"connections.js": "text/javascript; charset=utf-8",
		"page.js":        "text/javascript; charset=utf-8",
		"tool.js":        "text/javascript; charset=utf-8",
		"passkeys.js":    "text/javascript; charset=utf-8",
		"recover.js":     "text/javascript; charset=utf-8",
		"approve.js":     "text/javascript; charset=utf-8",
		"pages.css":      "text/css; charset=utf-8",
	} {
		for instance, s := range instances() {
			if file == "approve.js" && instance != "with assistants" {
				continue // it goes with its page: TestTheScriptSaysWhetherThereIsAnApprovalPage
			}
			w := get(s, issuerHost, "/assistant/static/"+file)
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != want || w.Body.Len() == 0 {
				t.Errorf("%s, %s: status %d, type %q, %d bytes; want 200, %q and its text",
					file, instance, w.Code, w.Header().Get("Content-Type"), w.Body.Len(), want)
			}
		}
	}
	for _, file := range []string{"", "connect", "connect.html", "..%2Fpages%2Fconnect.html", "%2e%2e%2fweb.go"} {
		if w := get(testServer(helper), issuerHost, "/assistant/static/"+file); w.Code != http.StatusNotFound {
			t.Errorf("%q: status %d, want 404", file, w.Code)
		}
	}
}

// reference finds the reference of a line of the log on a page.
var reference = regexp.MustCompile(`ERR-[0-9a-f]{32}`)

// A refusal leaves one line, which says what was wrong with the request. The
// page of one gives the person the line's reference. No line holds the state
// or the challenge: they are the assistant's, or the tool's.
func TestARefusalLeavesOneLineOnTheLog(t *testing.T) {
	const forTheTool = "client_id=example-tool&redirect_uri=http://127.0.0.1:7421/callback"
	for name, tc := range map[string]struct{ change, says string }{
		"unknown client":      {"client_id=https://other.example/c.json", "https://other.example/c.json"},
		"unlisted callback":   {"redirect_uri=https://assistant.example/else", "https://assistant.example/else"},
		"wrong response type": {"response_type=token", "unsupported_response_type"},
		"no challenge":        {"code_challenge_method=plain", "invalid_request"},
		"another resource":    {"resource=https://api.other.test/mcp", "https://api.other.test/mcp"},
		"two clients":         {"client_id=one&client_id=two", "invalid_request"},
		"two states":          {"state=first", "invalid_request"},

		"a tool, and another callback": {"client_id=example-tool&redirect_uri=http://127.0.0.1:7422/callback", "http://127.0.0.1:7422/callback"},
		"a tool, and another mode":     {forTheTool + "&response_mode=query", "response_mode=query"},
		"a tool, and a resource":       {forTheTool + "&response_mode=form_post&resource=" + instanceDoor, instanceDoor},
	} {
		var log bytes.Buffer
		s := testServer(helper)
		s.Logger = slog.New(slog.NewTextHandler(&log, nil))
		w := get(s, issuerHost, authorize(t, tc.change+"&state=kept-back"))
		if n := strings.Count(log.String(), "\n"); n != 1 || !strings.Contains(log.String(), tc.says) {
			t.Errorf("%s: want one line that says %q, got %d:\n%s", name, tc.says, n, log.String())
		}
		if strings.Contains(log.String(), "kept-back") || strings.Contains(log.String(), challenge) {
			t.Errorf("%s: the line holds what is the assistant's:\n%s", name, log.String())
		}
		if w.Code == http.StatusBadRequest {
			if ref := reference.FindString(w.Body.String()); ref == "" || !strings.Contains(log.String(), ref) {
				t.Errorf("%s: the page's reference %q is not the line's:\n%s", name, ref, log.String())
			}
		}
	}

	var log bytes.Buffer
	s := testServer(helper)
	s.Logger = slog.New(slog.NewTextHandler(&log, nil))
	get(s, issuerHost, authorize(t, ""))
	get(s, issuerHost, authorizeTool(t, ""))
	if log.Len() != 0 {
		t.Errorf("a page that was drawn left a line:\n%s", log.String())
	}
}

// NOT READ IS NOT "NO SUCH DOOR". While the front doors cannot be read, nobody can
// say that a host or an address is none of them. That is this node's failure: the
// person is asked to try again, with the reference of the one line that says why, and
// the assistant is told nothing. It works once the list can be read.
func TestAPageThatNeedsAnUnreadableListAsksForAnotherTry(t *testing.T) {
	for name, tc := range map[string]struct {
		host, target string
		then         int // what the same request gets once the list is there
	}{
		"the page for a front door, on the issuer's host": {issuerHost, authorize(t, "state=kept-back&resource="+accountDoor), 302},
		"the page for a front door, on its own host":      {doorHost, authorize(t, "state=kept-back&resource="+accountDoor), 200},
		"the page for no door, on a front door's host":    {doorHost, authorize(t, "state=kept-back"), 302},
		"the page for a tool, on a front door's host":     {doorHost, authorizeTool(t, "state=kept-back"), 302},
		"the connections, on a front door's host":         {doorHost, "/connections", 200},
		"a request, on a front door's host":               {doorHost, "/approve?request=r1", 200},
	} {
		var log bytes.Buffer
		doors, s := &liveDoors{failure: errors.New("the list is locked")}, asking(nil)
		s.Doors, s.Logger = identity.NewDoorResolver(doors), slog.New(slog.NewTextHandler(&log, nil))
		w := get(s, tc.host, tc.target)
		body := w.Body.String()
		if w.Code != http.StatusInternalServerError || w.Header().Get("Location") != "" {
			t.Errorf("%s: status %d, sent to %q; want a 500 page", name, w.Code, w.Header().Get("Location"))
		}
		if !strings.Contains(body, "<h1>Example</h1>") || !strings.Contains(body, ">Something went wrong. Please try again.</p>") || strings.Contains(body, "not allowed") {
			t.Errorf("%s: the page does not ask for another try:\n%s", name, body)
		}
		ref := reference.FindString(body)
		if n := strings.Count(log.String(), "\n"); n != 1 || ref == "" || !strings.Contains(log.String(), ref) || !strings.Contains(log.String(), "the list is locked") {
			t.Errorf("%s: want one line that says why, under the page's reference %q, got %d:\n%s", name, ref, n, log.String())
		}
		if strings.Contains(log.String(), "kept-back") || strings.Contains(log.String(), challenge) {
			t.Errorf("%s: the line holds what is the assistant's:\n%s", name, log.String())
		}
		doors.failure = nil
		if w := get(s, tc.host, tc.target); w.Code != tc.then {
			t.Errorf("%s: status %d once the list can be read, want %d", name, w.Code, tc.then)
		}
	}
}

// What the instance has of its own needs no list, and so no list that can be read:
// its door, and its sign-in host, also where that host is named as a front door's
// would be. An address that could be no door is still told so.
func TestTheInstancesOwnPagesNeedNoList(t *testing.T) {
	for _, issuer := range []string{issuerHost, "id.example.test"} {
		for target, want := range map[string]int{
			authorize(t, ""):                          200,
			authorize(t, "resource="+instanceDoor):    200,
			authorize(t, "resource=https://x.test/y"): 302,
			authorizeTool(t, ""):                      200,
			"/connections":                            200,
			"/approve?request=r1":                     200,
		} {
			s := asking(nil)
			s.Cfg.BaseURL = "https://" + issuer
			s.Doors = identity.NewDoorResolver(&liveDoors{failure: errors.New("no list")})
			if w := get(s, issuer, target); w.Code != want {
				t.Errorf("%s: %s: status %d, want %d", issuer, target, w.Code, want)
			}
		}
	}
}

// A stranger chooses what a request holds, and how much of it. The line of a
// refusal keeps the start of each value, cut between two characters.
func TestALongRequestLeavesAShortLine(t *testing.T) {
	long := "x" + strings.Repeat("é", 100_000)
	for name, sent := range map[string]url.Values{
		"a client and its callback": {"client_id": {long}, "redirect_uri": {long}},
		"a callback":                {"redirect_uri": {long}},
		"a response type":           {"response_type": {long}},
		"a challenge method":        {"code_challenge_method": {long}},
		"a resource":                {"resource": {long}},
		"two resources":             {"resource": {long, long}},
		"two clients":               {"client_id": {long, long}},
		"two callbacks":             {"redirect_uri": {long, long}},
		"a name, twice":             {long: {"1", "2"}},
		"a tool's response mode":    {"client_id": {tool.ClientId}, "redirect_uri": tool.RedirectURIs, "response_mode": {long}},
		"a tool's two resources":    {"client_id": {tool.ClientId}, "redirect_uri": tool.RedirectURIs, "response_mode": {"form_post"}, "resource": {long, long}},
	} {
		var log bytes.Buffer
		s := testServer(helper)
		s.Logger = slog.New(slog.NewTextHandler(&log, nil))
		get(s, issuerHost, authorize(t, sent.Encode()))
		if n := strings.Count(log.String(), "\n"); n != 1 || log.Len() > 1000 {
			t.Errorf("%s: %d lines of %d bytes, want one short line", name, n, log.Len())
			continue
		}
		// 200 bytes end in the middle of the hundredth é.
		if !strings.Contains(log.String(), "x"+strings.Repeat("é", 99)+"...") || strings.Contains(log.String(), `\x`) {
			t.Errorf("%s: the line does not hold the start of what was sent, marked as cut:\n%s", name, log.String())
		}
	}
}

// A stranger chooses the Host header and the resource, so neither may cost a
// read of its own: the live doors are read once for all of them, and not at all
// for the instance's own host and door.
func TestPagesReadTheLiveDoorsOnce(t *testing.T) {
	doors := &liveDoors{}
	s := testServer(helper)
	s.Doors = identity.NewDoorResolver(doors)

	get(s, issuerHost, authorize(t, ""))
	get(s, issuerHost, authorize(t, "resource="+instanceDoor))
	get(s, issuerHost, authorizeTool(t, ""))
	if doors.reads != 0 {
		t.Errorf("the instance's own pages took %d reads of the live doors", doors.reads)
	}
	for _, name := range []string{"memql.acme.test", "memql.ghost.test", "one.test", "two.test"} {
		get(s, issuerHost, authorize(t, "resource=https://api."+name+"/mcp"))
		get(s, "id."+name, authorize(t, "resource=https://api."+name+"/mcp"))
	}
	if doors.reads != 1 {
		t.Errorf("the live doors were read %d times, want once", doors.reads)
	}
}

// whatGoesBack is the callback of the tool with an error, and with who answers where
// the metadata says that an answer names them.
func whatGoesBack(t *testing.T, s *Server, code, state string) string {
	t.Helper()
	q := url.Values{"error": {code}}
	if state != "" {
		q.Set("state", state)
	}
	if s.Cfg.AssistantsOn() {
		q.Set("iss", issuerOf(t, s))
	}
	return tool.RedirectURIs[0] + "?" + q.Encode()
}

// instances are one that accepts assistants, and two that do not. A tool is answered
// the same at each, but for the issuer in what goes back to it.
func instances() map[string]*Server {
	all := withoutAssistants()
	all["with assistants"] = testServer(helper)
	return all
}

// A TOOL ON THE PERSON'S OWN COMPUTER asks to sign in as them, and the settings alone
// say which programs may. The checks are those of an assistant's request, in the same
// order: with a wrong client or callback the person gets a page, and whatever else is
// wrong goes back to the callback.
func TestAuthorizeATool(t *testing.T) {
	const toTheIssuer = "https://identity.example.test/authorize?"
	cases := []struct {
		name, host, change    string
		status                int
		wantErr, wantLocation string
	}{
		{"unknown client gets a page", issuerHost, "client_id=other", 400, "", ""},
		{"no client gets a page", issuerHost, "client_id=", 400, "", ""},
		{"a client that lists no callback on this computer", issuerHost, "client_id=board", 400, "", ""},
		{"a web app and its own callback", issuerHost, "client_id=board&redirect_uri=https://board.example.test/callback", 400, "", ""},
		{"an assistant with a tool's callback", issuerHost, "client_id=" + helper.ClientId, 400, "", ""},
		{"no callback gets a page", issuerHost, "redirect_uri=", 400, "", ""},
		{"a callback on another host", issuerHost, "redirect_uri=http://board.example.test:7421/callback", 400, "", ""},
		{"a callback on a host that starts like this computer", issuerHost, "redirect_uri=http://127.0.0.1.example.test:7421/callback", 400, "", ""},
		{"an unlisted callback over https", issuerHost, "redirect_uri=https://127.0.0.1:7421/callback", 400, "", ""},
		{"an unlisted port", issuerHost, "redirect_uri=http://127.0.0.1:7422/callback", 400, "", ""},
		{"an unlisted path", issuerHost, "redirect_uri=http://127.0.0.1:7421/else", 400, "", ""},
		{"an unlisted callback is not told what else is wrong", issuerHost, "redirect_uri=http://127.0.0.1:7422/callback&response_type=token&state=&response_mode=", 400, "", ""},
		{"two clients", issuerHost, "client_id=example-tool&client_id=example-tool", 400, "", ""},
		{"two callbacks", issuerHost, "redirect_uri=http://127.0.0.1:7421/callback&redirect_uri=http://127.0.0.1:7422/callback", 400, "", ""},

		{"two states", issuerHost, "state=s1&state=s2", 302, "invalid_request", ""},
		{"two challenges", issuerHost, "code_challenge=" + challenge + "&code_challenge=other", 302, "invalid_request", ""},
		{"two response modes", issuerHost, "response_mode=form_post&response_mode=form_post", 302, "invalid_request", ""},
		{"two scopes", issuerHost, "scope=one&scope=two", 302, "invalid_request", ""},
		{"wrong response type", issuerHost, "response_type=token", 302, "unsupported_response_type", ""},
		{"no challenge", issuerHost, "code_challenge=", 302, "invalid_request", ""},
		{"plain challenge", issuerHost, "code_challenge_method=plain", 302, "invalid_request", ""},
		{"no challenge method", issuerHost, "code_challenge_method=", 302, "invalid_request", ""},
		{"no response mode", issuerHost, "response_mode=", 302, "invalid_request", ""},
		{"the code in the address", issuerHost, "response_mode=query", 302, "invalid_request", ""},
		{"the code in the fragment", issuerHost, "response_mode=fragment", 302, "invalid_request", ""},
		{"the response mode in capitals", issuerHost, "response_mode=FORM_POST", 302, "invalid_request", ""},
		{"no state", issuerHost, "state=", 302, "invalid_request", ""},
		{"a state that begins with a blank", issuerHost, "state=%20s1", 302, "invalid_request", ""},
		{"a state that ends with a line break", issuerHost, "state=s1%0A", 302, "invalid_request", ""},
		{"a state of blanks", issuerHost, "state=%20%20", 302, "invalid_request", ""},
		{"the instance's door", issuerHost, "resource=" + instanceDoor, 302, "invalid_target", ""},
		{"a front door", issuerHost, "resource=" + accountDoor, 302, "invalid_target", ""},
		{"two resources", issuerHost, "resource=" + instanceDoor + "&resource=" + instanceDoor, 302, "invalid_target", ""},
		{"an empty resource and another", issuerHost, "resource=&resource=" + instanceDoor, 302, "invalid_target", ""},
		{"wrong response type before no response mode", issuerHost, "response_type=token&response_mode=", 302, "unsupported_response_type", ""},
		{"no challenge before a resource", issuerHost, "code_challenge=&resource=" + instanceDoor, 302, "invalid_request", ""},
		{"no response mode before a resource", issuerHost, "response_mode=&resource=" + instanceDoor, 302, "invalid_request", ""},
		{"a resource, at a front door", doorHost, "resource=" + accountDoor, 302, "invalid_target", ""},

		{"at a front door it goes to the issuer", doorHost, "", 302, "", toTheIssuer},
		{"a host that is no live door", "id.memql.ghost.test", "", 404, "", ""},
		{"another host of the door", "api.memql.acme.test", "", 404, "", ""},
		{"the page", issuerHost, "", 200, "", ""},
		{"the page with an empty resource, which is none", issuerHost, "resource=", 200, "", ""},
		{"the page with a blank in the state", issuerHost, "state=s%201", 200, "", ""},
		{"the page on a host written another way", "IDENTITY.example.test.:443", "", 200, "", ""},
	}
	for instance, s := range instances() {
		for _, tc := range cases {
			t.Run(tc.name+", "+instance, func(t *testing.T) {
				target := authorizeTool(t, tc.change)
				w := get(s, tc.host, target)
				if w.Code != tc.status {
					t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body)
				}
				want := ""
				switch _, query, _ := strings.Cut(target, "?"); {
				case tc.name == "no state":
					want = whatGoesBack(t, s, tc.wantErr, "")
				case tc.wantErr != "":
					sent, _ := url.ParseQuery(query)
					want = whatGoesBack(t, s, tc.wantErr, sent.Get("state"))
				case tc.wantLocation != "":
					want = tc.wantLocation + query
				}
				if got := w.Header().Get("Location"); got != want {
					t.Errorf("sent to %q, want %q", got, want)
				}
				if refused := strings.Contains(w.Body.String(), "This app is not allowed to connect here."); refused != (tc.status == 400) {
					t.Errorf("a %d that says the app is not allowed: %v", tc.status, refused)
				}
			})
		}
	}
}

// The page says which program it is and what a yes means, and nothing of what an
// assistant is told. It is the same on every instance, but for the issuer that "Cancel"
// names. The page's script reads what was checked from one element.
func TestThePageForAToolSaysWhoAsksAndForWhat(t *testing.T) {
	for instance, s := range instances() {
		w := get(s, issuerHost, authorizeTool(t, ""))
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: status %d, type %q; want the page", instance, w.Code, w.Header().Get("Content-Type"))
		}
		body := w.Body.String()
		for _, want := range []string{
			"<h1>Example</h1>",
			"<bdi>Example tool</bdi> on this computer wants to sign in as you.</p>",
			"<p>Go on only if you started it yourself. It can then do what you can do.</p>",
			"<p>If Safari asks about a non-secure form after the touch, press Send. The form goes to this computer only.</p>",
			`<button type="button">Sign in with your passkey</button>`,
			`<script src="/assistant/static/tool.js" type="module"></script>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q:\n%s", instance, want, body)
			}
		}
		for _, assistants := range []string{"Helper", "assistants", "connect", "act as you", "Approve", "You can end this"} {
			if strings.Contains(body, assistants) {
				t.Errorf("%s: the page says %q, which is an assistant's:\n%s", instance, assistants, body)
			}
		}
		if got, want := dataOf(w), map[string]string{
			"client-id": tool.ClientId, "callback": tool.RedirectURIs[0], "state": "s1",
			"code-challenge": challenge, "code-challenge-method": "S256",
		}; !maps.Equal(got, want) {
			t.Errorf("%s: the page holds\n%v\nwant\n%v", instance, got, want)
		}
		if n := strings.Count(body, "data-client-id="); n != 1 {
			t.Errorf("%s: %d elements hold the parameters, want one", instance, n)
		}
		cancel := cancelLink.FindStringSubmatch(body)
		if cancel == nil {
			t.Fatalf("%s: the page has no link to cancel", instance)
		}
		if got, want := html.UnescapeString(cancel[1]), whatGoesBack(t, s, "access_denied", "s1"); got != want {
			t.Errorf("%s: Cancel goes to %q, want %q", instance, got, want)
		}
	}
}

// The tool goes by its name in the settings, else by its id. Whatever a name, the
// callback or the state holds, it is text on the page and turns none of its words, and
// the script is handed the last two as they were sent.
func TestThePageForAToolShowsWhatItIsGivenAsText(t *testing.T) {
	const callback = "http://127.0.0.1:7421/callback?to=a%2fb&n='1'&m=<2>"
	state := `s1"><script>x</script>&'`
	for name, shown := range map[string]string{
		"":                              "example-tool",
		"\u3164":                        "example-tool",
		" Example\u2069 tool\u202e":     "Example tool",
		"<b>x</b>":                      "&lt;b&gt;x&lt;/b&gt;",
		`" onclick="x" data-callback="`: "&#34; onclick=&#34;x&#34; data-callback=&#34;",
	} {
		s := testServer(helper)
		named := tool
		named.Name, named.RedirectURIs = name, []string{callback}
		s.Cfg.RegisteredClients = []identity.RegisteredClient{named}
		w := get(s, issuerHost, authorizeTool(t, url.Values{"redirect_uri": {callback}, "state": {state}}.Encode()))
		if want := "<bdi>" + shown + "</bdi> on this computer wants to sign in as you.</p>"; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%q: status %d, and the page does not hold %q:\n%s", name, w.Code, want, w.Body)
		}
		if got := dataOf(w); got["callback"] != callback || got["state"] != state || len(got) != 5 {
			t.Errorf("%q: the page's script is given %v", name, got)
		}
		if strings.Contains(w.Body.String(), "<script>") {
			t.Errorf("%q: the page holds the markup of the state:\n%s", name, w.Body)
		}
	}
}

// The page's form goes to the tool that asked, and a browser lets it go nowhere else.
func TestThePageForAToolSendsItsFormToThatToolAlone(t *testing.T) {
	for callback, origin := range map[string]string{
		"http://127.0.0.1:7421/callback":              "http://127.0.0.1:7421",
		"http://localhost:7421/callback?from=here":    "http://localhost:7421",
		"http://127.0.0.1:53122/on-a-port-it-chooses": "http://127.0.0.1:53122",
	} {
		s := testServer(helper)
		listening := tool
		listening.RedirectURIs = []string{callback, "http://127.0.0.1/on-a-port-it-chooses"}
		s.Cfg.RegisteredClients = []identity.RegisteredClient{listening}
		w := get(s, issuerHost, authorizeTool(t, url.Values{"redirect_uri": {callback}}.Encode()))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", callback, w.Code)
		}
		if got, want := w.Header().Values("Content-Security-Policy"), policyWithForms(origin); len(got) != 1 || got[0] != want {
			t.Errorf("%s: the policy is %q, want %q", callback, got, want)
		}
	}
}

// A browser takes no IPv6 address in a page's policy, and holds back a form to one. So
// a tool that waits at such an address is told at once, and the person is not asked to
// touch a passkey for an answer that could not reach it.
func TestAToolAtAnIPv6AddressIsToldThatNoFormReachesIt(t *testing.T) {
	const callback = "http://[::1]:7421/callback"
	var log bytes.Buffer
	s := testServer(helper)
	s.Logger = slog.New(slog.NewTextHandler(&log, nil))
	listening := tool
	listening.RedirectURIs = []string{callback}
	s.Cfg.RegisteredClients = []identity.RegisteredClient{listening}
	w := get(s, issuerHost, authorizeTool(t, url.Values{"redirect_uri": {callback}}.Encode()))
	if got, want := w.Header().Get("Location"), callback+"?error=invalid_request&state=s1"; w.Code != http.StatusFound || got != want {
		t.Errorf("status %d, sent to %q; want 302 to %q", w.Code, got, want)
	}
	if line := log.String(); strings.Count(line, "\n") != 1 || !strings.Contains(line, "IPv6") {
		t.Errorf("the log does not say why:\n%s", line)
	}
}
