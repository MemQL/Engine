package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// lettersFrom is a node that sends letters to the people who sign in at shell.
func lettersFrom(shell string) *Server {
	s := testServer(helper)
	s.EmailSignInAt = shell
	return s
}

// THE CONNECT PAGE OFFERS A LETTER ONLY WHERE ONE GOES OUT: not on an instance that sends none
// or lets people in with a passkey alone, not on the host of a front door, where a letter does
// not lead, and not to a tool on somebody's computer.
func TestTheConnectPageOffersALetterOnlyWhereOneGoesOut(t *testing.T) {
	const offer = "Sign in by email</button>"
	passkeysOnly := lettersFrom("https://app.example.test")
	passkeysOnly.Cfg.DeployProvider = "docker-local"
	for name, tc := range map[string]struct {
		s            *Server
		host, target string
		offered      bool
	}{
		"letters go out":      {lettersFrom("https://app.example.test"), issuerHost, authorize(t, ""), true},
		"no letters":          {testServer(helper), issuerHost, authorize(t, ""), false},
		"a front door's host": {lettersFrom("https://app.example.test"), doorHost, authorize(t, "resource="+accountDoor), false},
		"a tool":              {lettersFrom("https://app.example.test"), issuerHost, authorizeTool(t, ""), false},
	} {
		w := get(tc.s, tc.host, tc.target)
		if got := strings.Contains(w.Body.String(), offer); w.Code != http.StatusOK || got != tc.offered {
			t.Errorf("%s: status %d, offered %v, want %v", name, w.Code, got, tc.offered)
		}
	}
}

// The page that a letter opens is there on the same terms, and holds nothing of the letter:
// what opens it stands behind the # of the address, which no browser sends.
func TestThePageOfALetterIsThereWhereLettersGoOut(t *testing.T) {
	off := lettersFrom("https://app.example.test")
	off.Cfg.AssistantDoorURL = ""
	for name, tc := range map[string]struct {
		s      *Server
		host   string
		status int
	}{
		"letters go out":      {lettersFrom("https://app.example.test"), issuerHost, http.StatusOK},
		"no letters":          {testServer(helper), issuerHost, http.StatusNotFound},
		"no assistants":       {off, issuerHost, http.StatusNotFound},
		"a front door's host": {lettersFrom("https://app.example.test"), doorHost, http.StatusNotFound},
		"another host":        {lettersFrom("https://app.example.test"), "elsewhere.example", http.StatusNotFound},
	} {
		if w := get(tc.s, tc.host, "/authorize/letter"); w.Code != tc.status {
			t.Errorf("%s: status %d, want %d", name, w.Code, tc.status)
		}
	}
	body := get(lettersFrom("https://app.example.test"), issuerHost, "/authorize/letter").Body.String()
	for _, want := range []string{`src="/assistant/static/letter.js"`, `class="skeleton"`, "<h1>Example</h1>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not hold %q:\n%s", want, body)
		}
	}
}

// WHOEVER ASKS FOR A LETTER READS NOTHING ABOUT THE ADDRESS, and that a passkey is needed. There
// is no way past the passkey: what follows a letter offers to add one, or to go back.
func TestTheScriptsOfALetterSayWhatItIsFor(t *testing.T) {
	scripts := scripts(t)
	for name, parts := range map[string][]string{
		"connect.js": {
			"If this address can sign in here, a letter is on its way. ",
			`named(asked.assistant), " needs a passkey. `,
			`postHere("/authorize/letter/request"`,
			`postHere("/authorize/letter/redeem"`,
			`await postHere("/authorize/letter/cancel", { letter }, AbortSignal.timeout(5000))`,
			"if (!ended(page, code, answer)) {",
		},
		"add.js": {
			`named(assistant), " needs a passkey."`,
			"passkeyAhead(`Enrolment ${enrolmentCode}`)",
			"location.assign(returnTo)",
			"if (!window.PublicKeyCredential) {",
			"This browser cannot make a passkey, so nothing was approved.",
			`"Back to the sign-in page"`,
			`enrolment_already_used: "This letter was used already. Go back and use your new passkey, or ask for a new letter.",`,
			`persist_failed: "Your new passkey could not be stored. Go back, and ask for a new letter.",`,
			`"This letter is used up."`,
			`if (code === "letter_spent") {`,
			`if (code === "access_changed") {`,
			`"Your access changed while you followed this letter."`,
			`"Go back and start again."`,
			"ask for a new letter.",
		},
		"page.js": {
			"signal,", // what gives a request up, so that its late answer changes no cookie
		},
		"letter.js": {
			`history.replaceState(null, "", location.pathname);`,
			`letter_over: ["This link cannot be used any more."`,
			`request_ended: ["This request has ended.", "Nothing was approved. `,
			`"Generate code"`,
			"This letter was asked for in another browser.",
			"if (ended(page, code, answer)) {",
		},
	} {
		for _, part := range parts {
			if !strings.Contains(scripts[name], part) {
				t.Errorf("%s does not hold %q", name, part)
			}
		}
	}
	for _, name := range []string{"add.js", "letter.js"} {
		for _, not := range []string{"Not now", "/authorize/approve", "redirectTo", "sessionStorage", "localStorage", "touchPasskey"} {
			if strings.Contains(scripts[name], not) {
				t.Errorf("%s holds %q", name, not)
			}
		}
	}
	// WHAT THE CODE GIVES STANDS ABOVE THE BUTTON THAT MAKES IT, and beside the code.
	letter := scripts["letter.js"]
	const warns = `"Whoever has this code can add a passkey to your account and sign in as you. Give it to nobody."`
	offers, shows := strings.Index(letter, "function offerCode("), strings.Index(letter, "function showCode(")
	if strings.Count(letter, warns) != 1 || offers < 0 || shows < offers ||
		!strings.Contains(letter[offers:shows], "warning(),\n") || !strings.Contains(letter[shows:], "warning(),\n") {
		t.Error("letter.js does not warn above the button and beside the code")
	}
	if strings.Contains(letter, "You asked for this letter") {
		t.Error("letter.js says that its reader asked for the letter, which it cannot know")
	}
	// Only the letter's own requests take the cookie that binds it along.
	if n := strings.Count(scripts["page.js"], `"same-origin"`); n != 1 {
		t.Errorf(`page.js holds "same-origin" %d times, want once`, n)
	}
}

// SAFARI MAKES A PASSKEY ONLY RIGHT AFTER A PRESS, and not after a request to the node. So the
// page that follows a letter has what the browser needs before it shows the button.
func TestAPasskeyIsMadeRightAfterThePress(t *testing.T) {
	scripts := scripts(t)
	holdsInOrder(t, scripts["add.js"], "export async function addAndGoBack(",
		"const passkey = passkeyAhead(`Enrolment ${enrolmentCode}`);", "await passkey.ask(", `button("", "Add a passkey"`, "await passkey.add();")
	for _, name := range []string{"connect.js", "letter.js"} {
		if !strings.Contains(scripts[name], "await addAndGoBack(page, await postHere(") {
			t.Errorf("%s does not wait until the page is ready", name)
		}
	}
	_, add, _ := strings.Cut(scripts["page.js"], "export async function addPasskey(")
	first, _, _ := strings.Cut(add, ".create({")
	if n := strings.Count(first, "await "); n != 2 { // for the node where nothing is given, and for the passkey itself
		t.Errorf("addPasskey awaits %d times until it makes the passkey, want 2", n)
	}
}

// WHAT THE NODE GAVE IS GOOD FOR ONE PRESS. A device may put a new passkey in the place of the
// one that it has, and the node may refuse the new one. So nothing is kept past a press, past the
// time of the letter's code, or from before the page was left.
func TestWhatThePasskeyNeedsIsKeptForOnePress(t *testing.T) {
	script := scripts(t)["page.js"]
	_, ahead, _ := strings.Cut(script, "export function passkeyAhead(")
	ahead, _, _ = strings.Cut(ahead, "\n}\n")
	holdsInOrder(t, ahead, "const drop = () => {", "\t\tasking = undefined;\n", "\t\tkept = undefined;\n", "\t};\n")
	holdsInOrder(t, ahead, "async function ask(", "{\n\t\tdrop();\n", "if (Date.now() >= until) {", "if (asking === mine) {", "kept = begun;")
	holdsInOrder(t, ahead, "async function add()", "const begun = Date.now() < until ? kept : undefined;\n\t\tdrop();\n",
		"return await addPasskey(authorization, begun);", "} catch (error) {", "ask(", "throw error;")
	for _, again := range []string{
		"document.addEventListener(\"visibilitychange\", () => {\n\t\tif (document.visibilityState === \"visible\") {\n\t\t\task(",
		"window.addEventListener(\"pageshow\", ({ persisted }) => {\n\t\tif (persisted) {\n\t\t\task(",
	} {
		if !strings.Contains(ahead, again) {
			t.Errorf("passkeyAhead does not hold %q", again)
		}
	}
}

// THE LETTER IS USED UP BEFORE THE NODE IS ASKED, so a line that stands still must not keep the
// button from the page.
func TestAskingAheadOfThePressIsGivenUp(t *testing.T) {
	script := scripts(t)["page.js"]
	holdsInOrder(t, script, "async function ask(seconds = 5) {", "asking = mine;", "setTimeout(() => mine.abort(), seconds * 1000)",
		"await begin(authorization, mine.signal);", "if (asking === mine && seconds === 5) {", "ask(30);")
	holdsInOrder(t, script, "const drop = () => {", "asking?.abort();", "asking = undefined;")
}

// AN INVITATION AND A RECOVERY KEY ASK AT EACH PRESS. The same link or key may be open on two
// pages, and the node refuses the second before the browser makes anything.
func TestAnInvitationAndARecoveryKeyAskAtEachPress(t *testing.T) {
	scripts := scripts(t)
	holdsInOrder(t, scripts["page.js"], "export async function addPasskey(authorization, begun) {\n",
		"const { challengeId, creationOptions } = begun ?? (await begin(authorization));\n", ".create({")
	for name, once := range map[string]string{
		"invitation.js": "await addPasskey(`Enrolment ${accepted.enrolmentCode}`);",
		"recover.js":    "await addPasskey(`Recovery ${typed}`);",
	} {
		if strings.Count(scripts[name], "addPasskey(") != 1 || !strings.Contains(scripts[name], once) {
			t.Errorf("%s adds a passkey in another way than %q", name, once)
		}
	}
	for name, script := range scripts {
		if name != "page.js" && name != "add.js" && strings.Contains(script, "passkeyAhead") {
			t.Errorf("%s asks for a passkey ahead of the press", name)
		}
	}
}

func holdsInOrder(t *testing.T, script string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		_, rest, found := strings.Cut(script, part)
		if !found {
			t.Errorf("the script does not hold %q, or not in this order", part)
			return
		}
		script = rest
	}
}

// What the letter's page says comes a moment after the page. Its heading stays where it is.
func TestTheLettersPageDoesNotMoveWhenItsAnswerComes(t *testing.T) {
	if want := "#letter {\n\talign-self: start;\n"; !strings.Contains(get(testServer(helper), issuerHost, "/assistant/static/pages.css").Body.String(), want) {
		t.Errorf("pages.css does not hold %q", want)
	}
}

// ON THE PAGES IT IS "AGENT PROVIDERS". What code, settings and addresses call them stays.
func TestNoPageSaysAssistant(t *testing.T) {
	s := asking(nil)
	s.EmailSignInAt = "https://app.example.test"
	words := regexp.MustCompile(`>[^<]*[Aa]ssistant[^<]*<`)
	for _, target := range []string{authorize(t, ""), "/authorize/letter", "/connections", "/passkeys", "/recover", "/approve?request=r1"} {
		if found := words.FindString(strings.ReplaceAll(get(s, issuerHost, target).Body.String(), "assistant.example", "")); found != "" {
			t.Errorf("%s says %s", target, found)
		}
	}
	told := regexp.MustCompile(`"[^"\n/]*\b[Aa]ssistants?\b[^"\n/]*"`)
	comment := regexp.MustCompile(`(?m)^\s*//.*$`)
	for name, script := range scripts(t) {
		for _, found := range told.FindAllString(comment.ReplaceAllString(script, ""), -1) {
			if strings.Contains(found, " ") && !strings.Contains(found, "assistant)") {
				t.Errorf("%s says %s", name, found)
			}
		}
	}
}
