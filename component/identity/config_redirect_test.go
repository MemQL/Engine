package identity

import (
	"reflect"
	"testing"
)

func TestAllowsRedirectURI_LoopbackAnyPort(t *testing.T) {
	cfg := Config{
		RegisteredClients: []RegisteredClient{
			{
				ClientId: "cockpit",
				RedirectURIs: []string{
					"http://127.0.0.1/cockpit/callback",
					"http://localhost/cockpit/callback",
				},
			},
			{
				ClientId: "app",
				RedirectURIs: []string{
					"http://localhost:8080/auth/callback",
				},
			},
			{
				ClientId:     "desktop",
				RedirectURIs: []string{"http://127.0.0.1/desktop/callback"},
			},
		},
	}

	cases := []struct {
		name     string
		clientId string
		uri      string
		want     bool
	}{
		{
			name:     "loopback 127.0.0.1 with arbitrary port",
			clientId: "cockpit",
			uri:      "http://127.0.0.1:54321/cockpit/callback",
			want:     true,
		},
		{
			name:     "loopback localhost with arbitrary port",
			clientId: "cockpit",
			uri:      "http://localhost:60000/cockpit/callback",
			want:     true,
		},
		{
			name:     "loopback wrong path -- rejected",
			clientId: "cockpit",
			uri:      "http://127.0.0.1:54321/some/other/path",
			want:     false,
		},
		{
			name:     "loopback https scheme mismatch -- rejected",
			clientId: "cockpit",
			uri:      "https://127.0.0.1:54321/cockpit/callback",
			want:     false,
		},
		{
			name:     "non-loopback host -- exact match required",
			clientId: "app",
			uri:      "http://localhost:8080/auth/callback",
			want:     true,
		},
		{
			name:     "non-loopback wrong port -- exact match required, no flex",
			clientId: "app",
			uri:      "http://localhost:9090/auth/callback",
			want:     false,
		},
		{
			// An assistant is held to the host name its settings list, and so is
			// a tool on the sign-in page (LocalTool). Another client is not.
			name:     "loopback listed by number and asked for by name",
			clientId: "desktop",
			uri:      "http://localhost:53122/desktop/callback",
			want:     true,
		},
		{
			name:     "white space at a loopback host -- rejected",
			clientId: "cockpit",
			uri:      "http://%C2%A0127.0.0.1:54321/cockpit/callback",
			want:     false,
		},
		{
			name:     "unknown client -- rejected",
			clientId: "stranger",
			uri:      "http://127.0.0.1:54321/cockpit/callback",
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cfg.AllowsRedirectURI(tc.clientId, tc.uri)
			if got != tc.want {
				t.Errorf("AllowsRedirectURI(%q, %q) = %v, want %v", tc.clientId, tc.uri, got, tc.want)
			}
		})
	}
}

// A tool is a program on the person's own computer: a client that the settings
// name, with a callback there that they list, to the letter but for a port that they
// leave to it. Nobody else counts as one. An assistant asks for something else,
// whatever its callback is, and nothing here looks for a client that registered itself.
func TestALocalToolIsAClientOfTheSettingsWithACallbackOnThePersonsComputer(t *testing.T) {
	assistant := helper
	assistant.RedirectURIs = []string{"http://127.0.0.1:7421/callback"}
	tool := RegisteredClient{ClientId: "example-tool", Name: "Example tool", RedirectURIs: []string{
		"http://127.0.0.1:7421/callback", "http://[::1]:7421/callback", "http://localhost:7421/callback", "http://127.0.0.1/any-port",
		"http://127.0.0.1/any-port-too?from=here",
		"https://127.0.0.1:7421/callback", "https://board.example.test/callback", "http://board.example.test:7421/callback",
		"http://127.0.0.1.example.test:7421/callback", "http://user@127.0.0.1:7421/callback", "http://127.0.0.1:7421/callback#part",
		"example-tool://127.0.0.1:7421/callback",
	}}
	cfg := Config{RegisteredClients: []RegisteredClient{assistant, tool, {ClientId: "board", RedirectURIs: []string{"https://board.example.test/callback"}}}}

	for _, tc := range []struct {
		name, clientId, callback string
		want                     bool
	}{
		{"by number", tool.ClientId, "http://127.0.0.1:7421/callback", true},
		{"by number, in IPv6", tool.ClientId, "http://[::1]:7421/callback", true},
		{"by name", tool.ClientId, "http://localhost:7421/callback", true},
		{"on a port of its choice", tool.ClientId, "http://127.0.0.1:53122/any-port", true},
		{"on a port of its choice, with the listed query", tool.ClientId, "http://127.0.0.1:53122/any-port-too?from=here", true},

		{"on another port than the listed one", tool.ClientId, "http://127.0.0.1:53122/callback", false},
		{"at another path", tool.ClientId, "http://127.0.0.1:7421/else", false},
		{"listed, without a port", tool.ClientId, "http://127.0.0.1/any-port", false},
		{"listed, over https", tool.ClientId, "https://127.0.0.1:7421/callback", false},
		{"listed, for a web app", tool.ClientId, "https://board.example.test/callback", false},
		{"listed, on another computer", tool.ClientId, "http://board.example.test:7421/callback", false},
		{"listed, on a host that only starts like this computer", tool.ClientId, "http://127.0.0.1.example.test:7421/callback", false},
		{"listed, with a user", tool.ClientId, "http://user@127.0.0.1:7421/callback", false},
		{"listed, with a fragment", tool.ClientId, "http://127.0.0.1:7421/callback#part", false},
		{"listed, for no browser", tool.ClientId, "example-tool://127.0.0.1:7421/callback", false},
		{"with a user, on a port of its choice", tool.ClientId, "http://user@127.0.0.1:53122/any-port", false},
		{"with a fragment, on a port of its choice", tool.ClientId, "http://127.0.0.1:53122/any-port#", false},
		{"with a query of its own, on a port of its choice", tool.ClientId, "http://127.0.0.1:53122/any-port?iss=https://other.example.test", false},
		{"with more than the listed query, on a port of its choice", tool.ClientId, "http://127.0.0.1:53122/any-port-too?from=here&code=x", false},
		{"without the listed query, on a port of its choice", tool.ClientId, "http://127.0.0.1:53122/any-port-too", false},
		{"by name and not by the listed number, on a port of its choice", tool.ClientId, "http://localhost:53122/any-port", false},
		{"with white space at the host, on a port of its choice", tool.ClientId, "http://%C2%A0127.0.0.1:53122/any-port", false},
		{"on no port there is", tool.ClientId, "http://127.0.0.1:0/any-port", false},
		{"no callback", tool.ClientId, "", false},

		{"an assistant", assistant.ClientId, "http://127.0.0.1:7421/callback", false},
		{"a client that lists no such callback", "board", "http://127.0.0.1:7421/callback", false},
		{"a client the settings do not name", "registered-itself", "http://127.0.0.1:7421/callback", false},
		{"no client", "", "http://127.0.0.1:7421/callback", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := cfg.LocalTool(tc.clientId, tc.callback)
			if ok != tc.want {
				t.Fatalf("LocalTool(%q, %q) = %v, want %v", tc.clientId, tc.callback, ok, tc.want)
			}
			want := RegisteredClient{}
			if tc.want {
				want = tool
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("LocalTool(%q, %q) is %+v, want %+v", tc.clientId, tc.callback, got, want)
			}
		})
	}
}
