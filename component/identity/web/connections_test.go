package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The connect page tells a person where they can end what they approve. The page
// is there, on each host that is somebody's sign-in host, and says whose
// instance this is and nothing about anybody: who is asking is not known before
// they touch their passkey.
func TestConnectionsPage(t *testing.T) {
	told := regexp.MustCompile(`You can end this at any time at ([^/\s]+)(/\S*)\.</p>`)
	for host, change := range map[string]string{issuerHost: "", doorHost: "resource=" + accountDoor} {
		s := testServer(helper)
		where := told.FindStringSubmatch(get(s, host, authorize(t, change)).Body.String())
		if where == nil || where[1] != host || where[2] != "/connections" {
			t.Fatalf("%s: the connect page sends people to %q", host, where)
		}
		w := get(s, where[1], where[2])
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: status %d, type %q; want the page", host, w.Code, w.Header().Get("Content-Type"))
		}
		body := w.Body.String()
		for _, want := range []string{
			"<h1>Example</h1>",
			"Agent providers that can act as you here.</p>",
			"Show my connections with your passkey</button>",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q:\n%s", host, want, body)
			}
		}
		if n := strings.Count(body, "<button"); n != 1 {
			t.Errorf("%s: the page has %d buttons, want one:\n%s", host, n, body)
		}
	}

	for _, host := range []string{"id.memql.ghost.test", "api.memql.acme.test", "os.example.test"} {
		if w := get(testServer(helper), host, "/connections"); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", host, w.Code)
		}
	}
}

func TestConnectionsPageEscapesTheInstancesName(t *testing.T) {
	s := testServer(helper)
	s.Cfg.BrandName = `<i>y</i>`
	body := get(s, issuerHost, "/connections").Body.String()
	if strings.Contains(body, "<i>") || !strings.Contains(body, "<h1>&lt;i&gt;y&lt;/i&gt;</h1>") {
		t.Errorf("the page does not show the name as text:\n%s", body)
	}
}
