package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// Whoever cannot sign in any more adds a passkey here with their recovery key, on an instance
// that accepts no assistant too. The page says what that ends and when it waits, before
// anything is typed, and it holds nothing about anybody. It is on the issuer's host alone: the
// passkey belongs to the host on which it is made.
func TestRecoverPage(t *testing.T) {
	without := testServer(helper)
	without.Cfg.AssistantDoorURL = ""
	for name, s := range map[string]*Server{"with assistants": testServer(helper), "without": without} {
		w := get(s, issuerHost, "/recover")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: status %d, type %q; want the page", name, w.Code, w.Header().Get("Content-Type"))
		}
		if got := w.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
			t.Errorf("%s: another page can hold this one: %q", name, got)
		}
		body := w.Body.String()
		for _, want := range []string{
			"<h1>Example</h1>",
			"Come back in with your recovery key.</p>",
			"ends every passkey and every sign-in that you had before.</p>",
			`<input type="text" name="recovery-key" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false">`,
			"Add a passkey</button>",
			`<p id="sign-in" hidden>Sign in with it from now on. Then get a new recovery key: this one is used up.</p>`,
			`<script src="/assistant/static/recover.js" type="module"></script>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q:\n%s", name, want, body)
			}
		}
	}
	for places, want := range map[bool]string{
		false: `<p class="hint">If something else can still sign you in, the key waits for a day, and the owners are told. Any sign-in of yours calls that off.</p>`,
		true: `<p class="hint">If something else can still sign you in, the key waits for a day. The day begins when the letter about it has gone out to you. ` +
			`If no letter comes, tell whoever runs the instance. Any sign-in of yours calls that off.</p>`,
	} {
		undo := auth.SetPlacesDecide(places)
		body := get(testServer(helper), issuerHost, "/recover").Body.String()
		undo()
		if !strings.Contains(body, want) || strings.Count(body, `class="hint"`) != 1 {
			t.Errorf("places decide %t: the page does not say %q:\n%s", places, want, body)
		}
	}
	for _, host := range []string{doorHost, "id.memql.ghost.test", "os.example.test"} {
		if w := get(testServer(helper), host, "/recover"); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", host, w.Code)
		}
	}
	const shell = "https://os.example.test"
	s := testServer(helper)
	s.Cfg.CORSAllowedOrigins, s.EmailSignInAt = []string{shell}, shell
	if body := get(s, issuerHost, "/recover").Body.String(); !strings.Contains(body, `Sign in with it at <a href="`+shell+`">os.example.test</a>.`) {
		t.Errorf("the page does not say where to sign in afterwards:\n%s", body)
	}
}

// THE KEY STAYS IN ITS FIELD, and goes to the node in a header alone. It is good again after a
// day, so nothing keeps it for whoever comes to this browser next.
func TestTheRecoveryKeyStaysInItsField(t *testing.T) {
	script := scripts(t)["recover.js"]
	for part, times := range map[string]int{"const typed = key.value.trim();": 1, "key.value": 1, "typed": 3, "addPasskey(`Recovery ${typed}`)": 1} {
		if n := strings.Count(script, part); n != times {
			t.Errorf("recover.js holds %q %d times, want %d", part, n, times)
		}
	}
	for _, not := range []string{"post", "fetch(", "history", "location", "Storage", "JSON", "dataset"} {
		if strings.Contains(script, not) {
			t.Errorf("recover.js holds %q", not)
		}
	}
}

// WHOEVER HAS TO WAIT IS TOLD UNTIL WHEN, by the time that the node gives and by no other, and
// what calls it off. The node that answers may be of another release than the page.
func TestTheRecoverPageSaysWhenTheKeyOpens(t *testing.T) {
	script := scripts(t)["recover.js"]
	for _, want := range []string{
		"if (error.code !== \"recovery_waits\") {\n\t\t\t\t\tthrow error;",
		"waits(error.answer);",
		"if (!opensAt) {\n\t\tthrow ",
		"if (letterOwed) {\n\t\tshow(",
		"begins once the letter that tells you so has gone out.",
		"If no letter goes out at all, tell whoever runs the instance.",
		`So it opens nothing before ", at(opensAt), "."`,
		"if (!typed) {\n\t\t\t\tthrow new Told(",
		`any sign-in of yours before then calls it off."`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("recover.js does not hold %q", want)
		}
	}
}

// A BROWSER THAT CANNOT MAKE A PASSKEY SAYS SO FIRST. The key would go out for nothing, and
// begin a day of waiting.
func TestABrowserWithoutPasskeysTakesNoRecoveryKey(t *testing.T) {
	script := scripts(t)["recover.js"]
	want := "if (!window.PublicKeyCredential) {\n\tactions.replaceWith(" +
		`paragraph("", "This browser cannot make a passkey. Open this page in another one."));` + "\n} else {\n"
	before, after, found := strings.Cut(script, want)
	if !found {
		t.Fatalf("recover.js does not hold %q", want)
	}
	if strings.Contains(before, ".onclick") || !strings.Contains(after, ".onclick") {
		t.Error("recover.js takes a key before it asks for passkeys")
	}
}
