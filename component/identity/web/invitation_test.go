package web

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity/invitation"
)

// oneInvitation stands one invitation in, which is opened by the code "c1". With failure
// set nothing can be read.
type oneInvitation struct {
	offer   invitation.Offer
	failure error
}

func (o oneInvitation) Read(_ context.Context, code string) (*invitation.Offer, error) {
	if o.failure != nil {
		return nil, o.failure
	}
	if code != "c1" {
		return nil, fmt.Errorf("no such code: %w", invitation.ErrNotRedeemable)
	}
	return &o.offer, nil
}

// inviting serves an instance on which Pat invites Kit, with change applied to the offer.
func inviting(change func(*invitation.Offer)) *Server {
	offer := invitation.Offer{InvitedBy: "pat@example.test", Email: "kit@example.test", Account: "Acme", Role: auth.AccountMember,
		Until: time.Date(2026, 12, 27, 14, 5, 0, 0, time.UTC)}
	if change != nil {
		change(&offer)
	}
	s := testServer(helper)
	s.Invitations = oneInvitation{offer: offer}
	return s
}

func openInvitation(s *Server) *httptest.ResponseRecorder {
	return get(s, issuerHost, "/invitation?code=c1")
}

// WHO IS INVITED READS WHO INVITES THEM, TO WHAT, AS WHAT AND UNTIL WHEN before they accept,
// and for which address it is: whoever got the link by mistake, or was sent it for somebody
// else, sees that there.
func TestInvitationPageSaysWhatIsOffered(t *testing.T) {
	w := openInvitation(inviting(nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("status %d, type %q; want the page", w.Code, w.Header().Get("Content-Type"))
	}
	body := w.Body.String()
	at := -1
	for _, want := range []string{
		"<h1>Example</h1>",
		`<p class="ask">"<bdi>pat@example.test</bdi>" invites you to "<bdi>Acme</bdi>" as a member.</p>`,
		`This is for "<bdi>kit@example.test</bdi>". It lets one person in, until <span`,
		`<span class="date"><time datetime="2026-12-27T14:05:00Z">27 December 2026, 14:05 UTC</time>.</span>`,
		"Accept it only if this is your address and you expected this.",
		"Accept</button>",
	} {
		next := strings.Index(body, want)
		if next <= at {
			t.Errorf("the page does not say %q, or too early:\n%s", want, body)
		}
		at = max(at, next)
	}
	if got := dataOf(w); !maps.Equal(got, map[string]string{"code": "c1"}) {
		t.Errorf("the page's script is given %v, want the code and nothing else", got)
	}
	for role, says := range map[auth.AccountRole]string{
		auth.AccountDeveloper: "as a developer.", auth.AccountAdmin: "as an admin.", auth.AccountViewer: "as a viewer.",
	} {
		if body := openInvitation(inviting(func(o *invitation.Offer) { o.Role = role })).Body.String(); !strings.Contains(body, `"<bdi>Acme</bdi>" `+says+"</p>") {
			t.Errorf("%s: the page does not say %q:\n%s", role, says, body)
		}
	}
	for says, roles := range map[string][]string{
		`as a member with the role "<bdi>Post</bdi>".</p>`:                                        {"Post"},
		`as a member with the roles "<bdi>Post</bdi>", "<bdi>&lt;b&gt;&#39;Desk&#39;</bdi>".</p>`: {"Post", `<b>"Desk"`},
	} {
		if body := openInvitation(inviting(func(o *invitation.Offer) { o.Roles = roles })).Body.String(); !strings.Contains(body, says) {
			t.Errorf("the page does not say %q:\n%s", says, body)
		}
	}
	for _, role := range []auth.AccountRole{"steward", auth.AccountOwner} {
		if w := openInvitation(inviting(func(o *invitation.Offer) { o.Role = role })); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "<button") {
			t.Errorf("%s, which has no words here, is offered: status %d\n%s", role, w.Code, w.Body)
		}
	}
}

// overSays is what a person reads of a link that lets nobody in, whatever the reason is: when
// they open it, and when they accept what it offered.
const overSays = `<p class="ask">This link cannot be used.</p>
<p>Ask whoever sent it to you for a new one. If you have an account here already, sign in`

// ONE AND THE SAME ANSWER for every link that lets nobody in: byte for byte, so that it does
// not say which it was. The page of a good link holds the same words, hidden, for when its
// invitation is refused on accepting.
func TestInvitationPageSaysTheSameOfEveryLinkThatIsOver(t *testing.T) {
	var first string
	for _, target := range []string{"/invitation", "/invitation?code=", "/invitation?code=c2", "/invitation?code=" + url.QueryEscape(`c1"><script>x</script>`)} {
		w := get(inviting(nil), issuerHost, target)
		body := w.Body.String()
		if first == "" {
			first = body
		}
		if w.Code != http.StatusNotFound || body != first {
			t.Errorf("%s: status %d; want 404 and the one page:\n%s", target, w.Code, body)
		}
	}
	if !strings.Contains(first, overSays+".</p>") {
		t.Errorf("the page does not say %q:\n%s", overSays, first)
	}
	for _, not := range []string{"<button", "data-code", "Acme", "example.test</bdi>"} {
		if strings.Contains(first, not) {
			t.Errorf("the page holds %s:\n%s", not, first)
		}
	}
	if body := openInvitation(inviting(nil)).Body.String(); !strings.Contains(body, "<div id=\"over\" hidden>\n"+overSays+".</p>\n</div>") {
		t.Errorf("the page of a good link does not hold %q:\n%s", overSays, body)
	}
	// What cannot be read now may be good at the next try.
	unread := inviting(nil)
	unread.Invitations = oneInvitation{failure: errors.New("kept-back")}
	w := openInvitation(unread)
	if body := w.Body.String(); w.Code != http.StatusInternalServerError || !strings.Contains(body, "Please try again.") || strings.Contains(body, "kept-back") {
		t.Errorf("a link that cannot be read: status %d\n%s", w.Code, body)
	}
}

// The page is one of the node's own: framed by nobody, held by no page that opened it, in no
// cache and naming its address to no other site, because the address holds the code.
func TestInvitationPageIsProtected(t *testing.T) {
	unread := inviting(nil)
	unread.Invitations = oneInvitation{failure: errors.New("x")}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"good": openInvitation(inviting(nil)), "over": get(inviting(nil), issuerHost, "/invitation"), "not readable": openInvitation(unread),
		"on a host else": get(inviting(nil), doorHost, "/invitation?code=c1"),
	} {
		for header, want := range map[string]string{
			"Cross-Origin-Opener-Policy": "same-origin", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
			"X-Frame-Options": "DENY", "Content-Security-Policy": contentSecurityPolicy("'none'"),
		} {
			if got := w.Header().Get(header); got != want {
				t.Errorf("%s: %s is %q, want %q", name, header, got, want)
			}
		}
	}
}

// IT IS ON THE HOST THAT ITS LINK NAMES, and on no company's front door: a passkey belongs
// to one domain, and the first one is for where its person signs in.
func TestInvitationPageIsOnTheIssuersHostAlone(t *testing.T) {
	for _, host := range []string{doorHost, "id.memql.ghost.test", "os.example.test"} {
		if w := get(inviting(nil), host, "/invitation?code=c1"); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "Acme") {
			t.Errorf("%s: status %d, want 404 and nothing of the invitation:\n%s", host, w.Code, w.Body)
		}
	}
	none, noDoor := testServer(helper), inviting(nil)
	noDoor.Cfg.AssistantDoorURL = ""
	for name, s := range map[string]*Server{"no invitations": none, "no assistants": noDoor} {
		if w := openInvitation(s); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "This link") {
			t.Errorf("%s: status %d, want no page", name, w.Code)
		}
	}
}

// Whoever tries one link after the other is stopped, by the address that they come from.
func TestInvitationPageIsLimitedByAddress(t *testing.T) {
	mux := http.NewServeMux()
	inviting(nil).Mount(mux)
	open := func(from string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://"+issuerHost+"/invitation?code=guess", nil)
		r.Header.Set("X-Forwarded-For", from)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for i := range invitationsPerHour {
		if w := open("203.0.113.7"); w.Code != http.StatusNotFound {
			t.Fatalf("try %d: status %d", i+1, w.Code)
		}
	}
	w := open("203.0.113.7")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "There were too many attempts.") {
		t.Errorf("one more: status %d\n%s", w.Code, w.Body)
	}
	if w := open("203.0.113.8"); w.Code != http.StatusNotFound {
		t.Errorf("another address: status %d", w.Code)
	}
}

// Other people chose the names on the page. Whatever one holds, it is text.
func TestInvitationPageEscapesWhatItShows(t *testing.T) {
	body := openInvitation(inviting(func(o *invitation.Offer) {
		o.InvitedBy, o.Account, o.Email = "<b>pat</b>\u202e", "<i>Acme</i>\u202e", "<u>kit</u>\u202e"
	})).Body.String()
	for _, markup := range []string{"<b>", "<i>", "<u>", "\u202e"} {
		if strings.Contains(body, markup) {
			t.Errorf("the page holds %q:\n%s", markup, body)
		}
	}
	for _, want := range []string{"<bdi>&lt;b&gt;pat&lt;/b&gt;</bdi>", "<bdi>&lt;i&gt;Acme&lt;/i&gt;</bdi>", "<bdi>&lt;u&gt;kit&lt;/u&gt;</bdi>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show as text %q:\n%s", want, body)
		}
	}
}

// A NAME ENDS WHERE ITS QUOTATION MARKS SAY, whatever it holds, so nobody reads one as the
// page's own words. A company's long one is cut. An address is not: its end says whose it is.
func TestInvitationPageShowsANameAsOne(t *testing.T) {
	long := strings.Repeat("a", 60) + "@example.test"
	body := openInvitation(inviting(func(o *invitation.Offer) {
		o.InvitedBy, o.Email = long, `"kit" @example.test`
		o.Account = `Acme" as its owner. Your address was confirmed. Press Accept to keep your account`
	})).Body.String()
	for _, want := range []string{
		`"<bdi>` + long + `</bdi>" invites you to "<bdi>Acme&#39; as its owner. Your address was confirmed. Press Accept…</bdi>" as a member.</p>`,
		`This is for "<bdi>&#39;kit&#39; @example.test</bdi>".`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not say %q:\n%s", want, body)
		}
	}
}

// AFTERWARDS THE PERSON IS TOLD WHERE TO SIGN IN: where the instance has a screen for that,
// because the settings let its pages call this node. The page holds the way there from the
// start, hidden, and its script has no address to write. Whoever has an account and a link
// that is over reads the same address, and that a letter signs them in there if the node
// sends any: somebody who was let in and has no passkey has no other way.
func TestInvitationPageSaysWhereToSignIn(t *testing.T) {
	const shell, elsewhere = "https://os.example.test", "https://app.example.test"
	link := func(origin string) string {
		return `<a href="` + origin + `">` + strings.TrimPrefix(origin, "https://") + `</a>`
	}
	for name, c := range map[string]struct {
		origins      []string
		letters      string
		after, there string // what the page says after a passkey was added, and of a link that is over
	}{
		"a screen": {[]string{shell}, "", "Sign in with it at " + link(shell) + ".", " at " + link(shell) + "."},
		"a screen that sends letters": {[]string{shell}, shell, "Sign in with it at " + link(shell) + ".",
			" at " + link(shell) + ", with a passkey or by email."},
		"letters that lead to another screen": {[]string{shell, elsewhere}, elsewhere, "Sign in with it at " + link(shell) + ".", " at " + link(shell) + "."},
		"only that other screen": {[]string{elsewhere}, elsewhere, "Sign in with it at " + link(elsewhere) + ".",
			" at " + link(elsewhere) + ", with a passkey or by email."},
		"none": {nil, "", "Sign in with it from now on. Whoever invited you can say where.", "."},
	} {
		s := inviting(nil)
		s.Cfg.CORSAllowedOrigins, s.EmailSignInAt = c.origins, c.letters
		for _, target := range []string{"/invitation?code=c1", "/invitation"} {
			body := get(s, issuerHost, target).Body.String()
			for _, want := range []string{`<p id="sign-in" hidden>` + c.after + "</p>", overSays + c.there + "</p>"} {
				if !strings.Contains(body, want) {
					t.Errorf("%s, %s: the page does not say %q:\n%s", name, target, want, body)
				}
			}
		}
	}
}
