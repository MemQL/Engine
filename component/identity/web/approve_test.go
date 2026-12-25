package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

// oneRequest stands one request in, which is opened by the id "r1". With failure set
// nothing can be read.
type oneRequest struct {
	row     map[string]any
	failure error
}

func (o oneRequest) Execute(_ context.Context, query string) (*memql.ExecuteResult, error) {
	if o.failure != nil {
		return nil, o.failure
	}
	if query != `query approvalRequestByHash(requestHash: "`+identity.HashSessionToken("r1")+`")` {
		return memql.NewResultWithOutput([]any{}), nil
	}
	return memql.NewResultWithOutput([]any{o.row}), nil
}

// asking serves an instance on which an assistant asks for one thing, with change
// applied to what it asks.
func asking(change map[string]any) *Server {
	row := map[string]any{
		"id": "v1:identity:approvalRequest:q1", "createdAt": "2026-12-01T00:00:00Z",
		"requestHash": identity.HashSessionToken("r1"),
		"says":        `Lend "Ana's Mac" to Ben`, "details": []any{"From today at 18:00", "Until tomorrow at 18:00"},
		"digest": "kept-back-digest", "subject": "notices.kept-back", "number": "",
		"assistant": "Helper", "userId": "v1:identity:user:kept-back", "sessionId": "v1:identity:authSession:kept-back", "account": "kept-back",
		"state": "waiting", "expiresAt": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano),
	}
	maps.Copy(row, change)
	s := testServer(helper)
	s.Store = &identity.Store{Engine: oneRequest{row: row}}
	return s
}

// byADevice is a request that a device makes.
var byADevice = map[string]any{"assistant": "", "userId": "", "sessionId": "", "account": "", "number": "042917"}

func openRequest(s *Server) *httptest.ResponseRecorder {
	return get(s, issuerHost, "/approve?request=r1")
}

// THE PERSON READS WHAT THEY APPROVE BEFORE THEY TOUCH ANYTHING: who asks, on which
// instance, and the sentence with its details. It is so on each sign-in host, because a
// passkey belongs to one.
func TestApprovePageSaysWhatIsAsked(t *testing.T) {
	for _, host := range []string{issuerHost, doorHost} {
		w := get(asking(nil), host, "/approve?request=r1")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: status %d, type %q; want the page", host, w.Code, w.Header().Get("Content-Type"))
		}
		body := w.Body.String()
		at := -1
		for _, want := range []string{
			"<h1>Example</h1>",
			"<bdi>Helper</bdi> asks you to approve this in <bdi>Example</bdi>:</p>",
			`<p class="ask">Lend &#34;Ana&#39;s Mac&#34; to Ben</p>`,
			"<p>From today at 18:00</p>",
			"<p>Until tomorrow at 18:00</p>",
			"Approve it only if you asked for it.",
			"Approve with your passkey</button>",
			"Decline</button>",
		} {
			next := strings.Index(body, want)
			if next < 0 {
				t.Errorf("%s: the page does not say %q:\n%s", host, want, body)
			} else if next < at {
				t.Errorf("%s: the page says %q too early:\n%s", host, want, body)
			}
			at = max(at, next)
		}
		if strings.Contains(body, "number") {
			t.Errorf("%s: the page speaks of a number, and there is none:\n%s", host, body)
		}
		if strings.Contains(body, "kept-back") {
			t.Errorf("%s: the page says whose request it is, or what is for the machines:\n%s", host, body)
		}
		if got := dataOf(w); !maps.Equal(got, map[string]string{"request": "r1"}) {
			t.Errorf("%s: the page's script is given %v, want the request's id and nothing else", host, got)
		}
	}
	for _, host := range []string{"id.memql.ghost.test", "api.memql.acme.test", "os.example.test"} {
		if w := get(asking(nil), host, "/approve?request=r1"); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "Mac") {
			t.Errorf("%s: status %d, want 404 and nothing of the request:\n%s", host, w.Code, w.Body)
		}
	}
}

// A device's request is approved by whoever touches. So the page says that a device
// asks, and has the person type the number that it shows. THE PAGE DOES NOT HOLD THAT
// NUMBER: somebody who was sent the page of a stranger's device cannot read it there.
func TestApprovePageAsksForTheNumberOfADevice(t *testing.T) {
	w := openRequest(asking(byADevice))
	body := w.Body.String()
	at := -1
	for _, want := range []string{
		"A device asks you to approve this in <bdi>Example</bdi>:</p>",
		`<p class="ask" id="asked">Lend `,
		"Type the six digits that your device shows",
		`<input id="digits" inputmode="numeric" enterkeyhint="go" autocomplete="off" aria-describedby="asked" autofocus></label>`,
		"Read them on the device itself, never in a message or a chat. If your device shows none, decline.",
		"Approve with your passkey</button>",
	} {
		next := strings.Index(body, want)
		if next <= at {
			t.Errorf("the page does not say %q, or too early:\n%s", want, body)
		}
		at = max(at, next)
	}
	for _, not := range []string{"042917", "Helper"} {
		if strings.Contains(body, not) {
			t.Errorf("the page holds %s:\n%s", not, body)
		}
	}
	if got := dataOf(w); !maps.Equal(got, map[string]string{"request": "r1", "from": "device"}) {
		t.Errorf("the page's script is given %v, want the request's id and that a device asks", got)
	}

	// One that shows no number has none to be asked for.
	silent := maps.Clone(byADevice)
	silent["number"] = ""
	if body := openRequest(asking(silent)).Body.String(); strings.Contains(body, "digits") || !strings.Contains(body, "A device asks you") {
		t.Errorf("a device without a number:\n%s", body)
	}
}

// WHAT BECAME OF A REQUEST IS WHAT THE PAGE SAYS, whenever it is opened: in a second
// tab, ten minutes later or the next day. It has no button then, and no longer says
// what was asked.
func TestApprovePageSaysWhatBecameOfARequest(t *testing.T) {
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339Nano) }
	over, longAgo := at(-time.Second), at(-identity.ApprovalServesAfter)
	device := func(change map[string]any) map[string]any {
		maps.Copy(change, byADevice)
		return change
	}
	approved := []string{"Approved. Go back to the page you came from, which finishes it."}
	used := []string{"This request was approved and used.", "Opening it again changes nothing."}
	declined := []string{"This request was declined.", "Nothing was changed."}
	ended := []string{"This request has ended.", "Nothing was changed.", "ask for it again"}
	for name, tc := range map[string]struct {
		change map[string]any
		says   []string
		waits  bool // the page has the script that goes on asking for a link
	}{
		"approved, for a device":       {device(map[string]any{"state": "approved"}), []string{"Approved. Go back to your device, which finishes it."}, false},
		"a wrong number, five times":   {device(map[string]any{"wrongNumbers": 5}), []string{"This request has ended.", "A wrong number was typed five times.", "Nothing was changed.", "start again on your device"}, false},
		"the same, long ago":           {device(map[string]any{"wrongNumbers": 5, "expiresAt": over}), []string{"This request has ended.", "A wrong number was typed five times."}, false},
		"declined, for a device":       {device(map[string]any{"state": "declined", "wrongNumbers": 4}), declined, false},
		"used, by a device":            {device(map[string]any{"state": "taken"}), used, false},
		"approved":                     {map[string]any{"state": "approved"}, approved, true},
		"approved, and used":           {map[string]any{"state": "taken"}, used, true},
		"used in the last second":      {map[string]any{"state": "taken", "expiresAt": over}, used, true},
		"approved, and used long ago":  {map[string]any{"state": "taken", "expiresAt": longAgo}, used, false},
		"declined":                     {map[string]any{"state": "declined"}, declined, false},
		"declined, long ago":           {map[string]any{"state": "declined", "expiresAt": over}, declined, false},
		"left":                         {map[string]any{"expiresAt": over}, ended, false},
		"approved, and never finished": {map[string]any{"state": "approved", "expiresAt": over}, ended, false},
	} {
		w := openRequest(asking(tc.change))
		body := w.Body.String()
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", name, w.Code)
		}
		for _, want := range append(tc.says, "<h1>Example</h1>") {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q:\n%s", name, want, body)
			}
		}
		for _, not := range []string{"<button", "<input", "Mac", "Helper", "approve.js", "042917"} {
			if strings.Contains(body, not) {
				t.Errorf("%s: the page still holds %s:\n%s", name, not, body)
			}
		}
		// A browser may drop the page while the person is with their assistant, and load it
		// again. Then it goes on where it was, if it is the one that was touched in.
		data, script := map[string]string{}, 0
		if tc.waits {
			data, script = map[string]string{"request": "r1"}, 1
		}
		if got := dataOf(w); !maps.Equal(got, data) {
			t.Errorf("%s: the page's script is given %v, want %v", name, got, data)
		}
		if n := strings.Count(body, "<script"); n != script || script == 1 && !strings.Contains(body, `<script src="/assistant/static/approved.js" type="module">`) {
			t.Errorf("%s: %d scripts, want %d:\n%s", name, n, script, body)
		}
	}

	for _, target := range []string{"/approve", "/approve?request=", "/approve?request=r2", "/approve?request=" + url.QueryEscape(`r1" || true`)} {
		w := get(asking(nil), issuerHost, target)
		if body := w.Body.String(); w.Code != http.StatusNotFound || !strings.Contains(body, "There is no such request.") ||
			!strings.Contains(body, "Opening this page changes nothing.") || strings.Contains(body, "<button") {
			t.Errorf("%s: status %d; want a page that says there is none:\n%s", target, w.Code, body)
		}
	}
}

// THE PAGE THAT OPENED THIS ONE CANNOT SEND IT ELSEWHERE. A tab stays in the hand of the
// page that opened it, unless this one lets nobody hold it. The page of an assistant could
// then put another request in its place between the reading and the touch. So the header is
// on every answer here, also on the one that a reload or the script draws after the touch.
// The connect page is without it: an assistant may open that one in a window and wait for it.
func TestNobodyHoldsTheTabOfARequest(t *testing.T) {
	const header = "Cross-Origin-Opener-Policy"
	unread := asking(nil)
	unread.Store = nil
	for name, w := range map[string]*httptest.ResponseRecorder{
		"waiting":        openRequest(asking(nil)),
		"of a device":    openRequest(asking(byADevice)),
		"approved":       openRequest(asking(map[string]any{"state": "approved"})),
		"used":           openRequest(asking(map[string]any{"state": "taken"})),
		"declined":       openRequest(asking(map[string]any{"state": "declined"})),
		"on a door":      get(asking(nil), doorHost, "/approve?request=r1"),
		"no request":     get(asking(nil), issuerHost, "/approve"),
		"not readable":   openRequest(unread),
		"on a host else": get(asking(nil), "id.memql.ghost.test", "/approve?request=r1"),
	} {
		if got := w.Header().Get(header); got != "same-origin" {
			t.Errorf("%s: %s is %q, want same-origin", name, header, got)
		}
	}
	for _, target := range []string{authorize(t, ""), "/connections", "/assistant/static/approve.js"} {
		if got := get(testServer(helper), issuerHost, target).Header().Get(header); got != "" {
			t.Errorf("%s: %s is %q, want none", target, header, got)
		}
	}
}

// THE PAGE SAYS FOR WHICH COMPANY, beside the instance, when a person's assistant works in
// one that is called something else. Its name was chosen by somebody.
func TestApprovePageNamesTheCompany(t *testing.T) {
	for name, want := range map[string]string{
		"Acme":              "asks you to approve this for <bdi>Acme</bdi> in <bdi>Example</bdi>:</p>",
		"<b>Acme</b>\u202e": "asks you to approve this for <bdi>&lt;b&gt;Acme&lt;/b&gt;</bdi> in <bdi>Example</bdi>:</p>",
		"Example":           "asks you to approve this in <bdi>Example</bdi>:</p>",
		"":                  "asks you to approve this in <bdi>Example</bdi>:</p>",
	} {
		if body := openRequest(asking(map[string]any{"accountName": name})).Body.String(); !strings.Contains(body, want) {
			t.Errorf("%q: the page does not say %q:\n%s", name, want, body)
		}
	}
}

// A program that is about to send somebody to the page asks for its script first, by HEAD
// and with no request to name, to learn whether there is a page here. So the two are served
// together or not at all.
func TestTheScriptSaysWhetherThereIsAnApprovalPage(t *testing.T) {
	noDoor, noAssistant, noAddress := asking(nil), testServer(board), asking(nil)
	noDoor.Cfg.AssistantDoorURL = ""
	noAddress.Cfg.BaseURL = ""
	for name, c := range map[string]struct {
		s    *Server
		want int
	}{
		"assistants are on":  {asking(nil), http.StatusOK},
		"no door":            {noDoor, http.StatusNotFound},
		"no assistant":       {noAssistant, http.StatusNotFound},
		"nowhere to sign in": {noAddress, http.StatusNotFound},
	} {
		for method, target := range map[string]string{http.MethodGet: "/approve?request=r1", http.MethodHead: "/assistant/static/approve.js"} {
			mux := http.NewServeMux()
			c.s.Mount(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(method, "https://"+issuerHost+target, nil))
			if w.Code != c.want {
				t.Errorf("%s: %s %s = %d, want %d", name, method, target, w.Code, c.want)
			}
		}
	}
}

// Other people chose the names in a sentence. Whatever one holds, it is text.
func TestApprovePageEscapesWhatItShows(t *testing.T) {
	s := asking(map[string]any{
		"says":      `Lend <b>"x"</b> & </p><button>Approve</button><script>z</script> to 'Ben'`,
		"details":   []any{`<i>until</i> "tomorrow"`},
		"number":    `<u>1</u>`,
		"assistant": "<em>Helper</em>",
	})
	s.Cfg.BrandName = "<s>Example</s>"
	w := openRequest(s)
	body := w.Body.String()
	for _, markup := range []string{"<b>", "<i>", "<u>", "<em>", "<s>", "<script>"} {
		if strings.Contains(body, markup) {
			t.Errorf("the page holds the markup %s:\n%s", markup, body)
		}
	}
	for _, want := range []string{
		`<p class="ask" id="asked">Lend &lt;b&gt;&#34;x&#34;&lt;/b&gt; &amp; &lt;/p&gt;&lt;button&gt;Approve&lt;/button&gt;&lt;script&gt;z&lt;/script&gt; to &#39;Ben&#39;</p>`,
		"&lt;i&gt;until&lt;/i&gt; &#34;tomorrow&#34;",
		"<bdi>&lt;em&gt;Helper&lt;/em&gt;</bdi> asks you",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show as text %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "&lt;u&gt;") {
		t.Errorf("the page holds the number of the device:\n%s", body)
	}
	if n := strings.Count(body, "<button"); n != 2 {
		t.Errorf("the page has %d buttons, want its two:\n%s", n, body)
	}

	marked := `r"><script>x</script>`
	if w := get(asking(nil), issuerHost, "/approve?request="+url.QueryEscape(marked)); strings.Contains(w.Body.String(), "<script>x") {
		t.Errorf("the page of no request holds what its address held:\n%s", w.Body)
	}
}

// A name in a sentence may be written from right to left. The characters after it that
// have no direction of their own, such as a number, would then move to its other side,
// and the person would read another sentence than the one that they approve. So every
// stretch of such a name stands apart. What only turns the text is not shown at all.
func TestApprovePageKeepsASentenceInItsOrder(t *testing.T) {
	const hebrew, arabic = "שלום עולם", "مرحبا"
	body := openRequest(asking(map[string]any{
		"says":    "Lend " + hebrew + " 15 to " + arabic + "\u202e, 3 days\u2067",
		"details": []any{"To " + arabic + ": 2"},
	})).Body.String()
	for _, want := range []string{
		`<p class="ask">Lend <bdi>` + hebrew + `</bdi> 15 to <bdi>` + arabic + `</bdi>, 3 days</p>`,
		`<p>To <bdi>` + arabic + `</bdi>: 2</p>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not hold %q:\n%s", want, body)
		}
	}
	for _, turns := range []string{"\u202e", "\u2067"} {
		if strings.Contains(body, turns) {
			t.Errorf("the page holds %+q", turns)
		}
	}
}

func TestIsolatedKeepsEveryCharacter(t *testing.T) {
	for text, want := range map[string]int{
		"":                         0,
		"Lend a Mac to Ben":        1,
		"שלום":                     1,
		"שלום Mac":                 2,
		"a שלום b עולם":            4,
		"a שלום עולם":              2, // one name of two words
		"שלום \u200b":              2,
		"a \U0001e900\U0001e922 b": 3, // Adlam, beyond the first plane
	} {
		parts, whole := isolated(text), ""
		for _, part := range parts {
			whole += part.Text
		}
		if whole != text || len(parts) != want {
			t.Errorf("%q is cut into %d parts, %+v; want %d that make it up", text, len(parts), parts, want)
		}
	}
}

// NOT READ IS NOT "NO SUCH REQUEST": the person is asked to try again, under the
// reference of the one line that says why. The line does not hold the id, which opens
// the request.
func TestApprovePageThatCannotReadTheRequestAsksForAnotherTry(t *testing.T) {
	for name, store := range map[string]*identity.Store{
		"the read fails": {Engine: oneRequest{failure: errors.New("the table is locked")}},
		"no store":       nil,
	} {
		var log bytes.Buffer
		s := testServer(helper)
		s.Store, s.Logger = store, slog.New(slog.NewTextHandler(&log, nil))
		w := get(s, issuerHost, "/approve?request=kept-back")
		body := w.Body.String()
		if w.Code != http.StatusInternalServerError || !strings.Contains(body, ">Something went wrong. Please try again.</p>") {
			t.Errorf("%s: status %d; want a page that asks for another try:\n%s", name, w.Code, body)
		}
		if ref := reference.FindString(body); strings.Count(log.String(), "\n") != 1 || ref == "" || !strings.Contains(log.String(), ref) {
			t.Errorf("%s: want one line under the page's reference %q:\n%s", name, ref, log.String())
		}
		if strings.Contains(log.String(), "kept-back") || strings.Contains(log.String(), identity.HashSessionToken("kept-back")) {
			t.Errorf("%s: the line holds the id of the request:\n%s", name, log.String())
		}
	}
	var log bytes.Buffer
	s := asking(nil)
	s.Logger = slog.New(slog.NewTextHandler(&log, nil))
	openRequest(s)
	get(s, issuerHost, "/approve?request=nobodys")
	if log.Len() != 0 {
		t.Errorf("a page that was drawn left a line:\n%s", log.String())
	}
}
