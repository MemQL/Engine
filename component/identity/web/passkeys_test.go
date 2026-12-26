package web

import (
	"net/http"
	"strings"
	"testing"
)

// The page is on each host that is somebody's sign-in host, on an instance that accepts no
// assistant too, and says whose instance this is and nothing about anybody.
func TestPasskeysPage(t *testing.T) {
	without := testServer(helper)
	without.Cfg.AssistantDoorURL = ""
	if On(without.Cfg) {
		t.Fatal("the instance accepts assistants")
	}
	for name, s := range map[string]*Server{"with assistants": testServer(helper), "without": without} {
		for _, host := range []string{issuerHost, doorHost} {
			w := get(s, host, "/passkeys")
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
				t.Fatalf("%s, %s: status %d, type %q; want the page", name, host, w.Code, w.Header().Get("Content-Type"))
			}
			body := w.Body.String()
			for _, want := range []string{
				"<h1>Example</h1>",
				"Passkeys that let you in here.</p>",
				"Show my passkeys with one of them</button>",
				`<script src="/assistant/static/passkeys.js" type="module"></script>`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("%s, %s: the page does not say %q:\n%s", name, host, want, body)
				}
			}
		}
	}
	for _, host := range []string{"id.memql.ghost.test", "api.memql.acme.test", "os.example.test"} {
		if w := get(testServer(helper), host, "/passkeys"); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", host, w.Code)
		}
	}
}
