package web

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/identity"
)

// The page says what it is for before anybody has touched a passkey, and nothing of
// how this instance stands: who is asking is not known by then.
func TestMasterKeyPage(t *testing.T) {
	w := get(testServer(helper), issuerHost, "/master-key")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("status %d, type %q; want the page", w.Code, w.Header().Get("Content-Type"))
	}
	body := w.Body.String()
	for _, want := range []string{
		"<h1>Example</h1>",
		"The master key of this instance</p>",
		"The secrets your apps store here, such as a mail connection or a repository's token, are sealed with one key. " +
			"If somebody else may have it, an owner can replace it here. Nobody is signed out, and nothing stops.</p>",
		"Show where it stands</button>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not say %q:\n%s", want, body)
		}
	}
	if n := strings.Count(body, "<button"); n != 1 {
		t.Errorf("the page has %d buttons, want one:\n%s", n, body)
	}

	s := testServer(helper)
	s.Cfg.BrandName = `<i>y</i>`
	if body := get(s, issuerHost, "/master-key").Body.String(); strings.Contains(body, "<i>") || !strings.Contains(body, "<h1>&lt;i&gt;y&lt;/i&gt;</h1>") {
		t.Errorf("the page does not show the instance's name as text:\n%s", body)
	}
}

// THE INSTANCE'S KEY IS NO ACCOUNT'S BUSINESS. The page is on the host where the
// instance's own people sign in. An account's front door answers as it does to a path
// that nobody serves, and so does every other host. No door is asked for: the page
// is on none of them, also when nobody can read which there are.
func TestTheMasterKeyPageIsOnTheInstancesOwnHostAlone(t *testing.T) {
	doors := &liveDoors{failure: errors.New("no list")}
	s := testServer(helper)
	s.Doors = identity.NewDoorResolver(doors)
	for _, host := range []string{doorHost, "id.memql.ghost.test", "api.memql.acme.test", "os.example.test", issuerHost + ".other.test"} {
		w, none := get(s, host, "/master-key"), get(s, host, "/assistant/static/none.js")
		if w.Code != http.StatusNotFound || w.Body.String() != none.Body.String() {
			t.Errorf("%s: status %d, %q; want what a page that is not there answers, %q", host, w.Code, w.Body, none.Body)
		}
	}
	if doors.reads > 0 {
		t.Errorf("the front doors were read %d times, want never", doors.reads)
	}
	if w := get(s, strings.ToUpper(issuerHost)+".:443", "/master-key"); w.Code != http.StatusOK {
		t.Errorf("the instance's own host, written another way: status %d, want the page", w.Code)
	}
}
