package web

import (
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"testing"
)

// scripts returns the pages' scripts as a browser gets them, by name.
func scripts(t *testing.T) map[string]string {
	t.Helper()
	names, err := fs.Glob(files, "static/*.js")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, name := range names {
		w := get(testServer(helper), issuerHost, "/assistant/"+name)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
			t.Fatalf("%s: status %d, type %q", name, w.Code, w.Header().Get("Content-Type"))
		}
		out[path.Base(name)] = w.Body.String()
	}
	return out
}

// What a page's script shows comes from the settings of an instance, from the
// people who named their accounts, and from an address somebody opened. It
// writes all of it as text: no way to have it read as HTML or run as a script
// is in there, not even in a comment.
func TestThePageScriptWritesTextOnly(t *testing.T) {
	scripts := scripts(t)
	for name, script := range scripts {
		for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "eval(", "Function("} {
			if strings.Contains(script, sink) {
				t.Errorf("%s holds %s", name, sink)
			}
		}
	}
	// A script that shows nothing would pass the lines above.
	for name, parts := range map[string][]string{
		"connect.js":     {"textContent", "/authorize/approve"},
		"connections.js": {"textContent", "/connections/end"},
		"passkeys.js":    {"textContent", "/passkeys/remove", "/passkeys/find"},
		"approve.js":     {"textContent", "/approve/decline"},
		"link.js":        {"append(", "/approve/link"},
		"invitation.js":  {"textContent", "/invitation/accept"},
		"recover.js":     {"textContent", "addPasskey("},
	} {
		for _, part := range parts {
			if !strings.Contains(scripts[name], part) {
				t.Errorf("%s holds no %s", name, part)
			}
		}
	}
}

// A name that somebody chose stands in an element of its own, which keeps the
// direction of its characters to itself. Written into a sentence as text, it
// could turn the words around it.
func TestNoScriptWritesANameIntoASentence(t *testing.T) {
	intoText := regexp.MustCompile(`\$\{[^}]*\b(name|assistant|person|account)\b[^}]*\}`)
	scripts := scripts(t)
	for name, script := range scripts {
		if found := intoText.FindString(script); found != "" {
			t.Errorf("%s writes %s into a sentence", name, found)
		}
	}
	for name, parts := range map[string][]string{
		"page.js":        {`createElement("bdi")`, "append(named(name))"},
		"connect.js":     {"named(person)", "named(asked.assistant)", "accountName("},
		"connections.js": {"named(assistant)", "accountName("},
		"passkeys.js":    {"named(label)", "named(person)", "named(address)"},
		"link.js":        {`"Send this to ", named(whom), ". It works until "`},
		"invitation.js":  {`"Now add a passkey for ", named(accepted.email), ". `},
	} {
		for _, part := range parts {
			if !strings.Contains(scripts[name], part) {
				t.Errorf("%s holds no %s", name, part)
			}
		}
	}
}

// A node that could not read something may be able to by the next try. So a script asks
// the person for one, as a page does that could not be drawn for that reason. It gives
// them the reference for when that does not help.
func TestAScriptAsksForAnotherTryWhenTheNodeCouldNotRead(t *testing.T) {
	if want := `answer.errorCode === "lookup_failed" ? "Something went wrong. Please try again. Reference:" : answer.error`; !strings.Contains(scripts(t)["page.js"], want) {
		t.Errorf("page.js does not hold %q", want)
	}
}

// Whoever is refused for who they are, or for the accounts they are in, reads which it
// was. The pages say the same of somebody who was switched off.
func TestWhoeverIsRefusedReadsWhichItWas(t *testing.T) {
	scripts := scripts(t)
	for name, says := range map[string]map[string]string{
		"connect.js": {
			"person_inactive": "You no longer have access here.",
			"no_place":        "You have no place in this organization, so you cannot do this here.",
			"no_account":      "You are not in any account here.",
			"not_in_account":  "You are not in this account.",
		},
		"connections.js": {"person_inactive": "You no longer have access here."},
		"passkeys.js": {
			"person_inactive":         "You no longer have access here.",
			"last_way_in":             "This is your only way in, so it was not removed. Add another passkey first, and then remove this one.",
			"unknown_person":          "Nobody here has this address.",
			"instance_owner_required": "Only the owner of this instance can remove the passkey of somebody else.",
		},
		"recover.js": {
			"recovery_invalid":          "This is not a recovery key of this instance. Please check that you have all of it.",
			"recovery_already_redeemed": "This recovery key is used up. Each one works once. If you have just made a passkey with it, sign in with that one.",
			"recovery_deactivated":      "This recovery key is over, because a newer one took its place or the instance has another owner.",
			"recovery_called_off":       "Somebody signed in as you just now, which called this off. Nothing was changed.",
			"account_not_active":        "You no longer have access here.",
			"persist_failed":            "Your new passkey could not be stored. Please try again.",
		},
		"invitation.js": {
			"account_not_active": "You no longer have access here.",
			"enrolment_revoked":  "Somebody went on with this link somewhere else. Please try again.",
		},
		"approve.js": {
			"person_inactive":    "You no longer have access here.",
			"no_place":           "You have no place in this organization, so you cannot do this here.",
			"request_of_another": "This request is not yours to approve. Nothing was changed.",
			"address_not_shown":  "You cannot approve this yet, because you came in by the link of an invitation. Sign in once by email or through the directory, and add a passkey. Then try again here.",
			"number_missing":     "Type the six digits that your device shows.",
			"number_wrong":       "That is not the number that your device shows. Nothing was approved. After five wrong tries this request ends.",
		},
	} {
		for code, words := range says {
			if line := code + `: "` + words + `",`; !strings.Contains(scripts["page.js"]+scripts[name], line) {
				t.Errorf("%s does not hold %s, and neither does page.js", name, line)
			}
		}
	}
}

// Somebody who signs in by a mailed link may have no passkey to try again with. A browser
// does not say which it was, so whoever used none reads how to come to one.
func TestWhoeverHasNoPasskeyReadsHowToComeToOne(t *testing.T) {
	if want := `"No passkey was used. Please try again. If you have none here yet, ask an administrator for a link that adds one."`; !strings.Contains(scripts(t)["page.js"], want) {
		t.Errorf("page.js does not hold %s", want)
	}
}

// AN ANSWER WITHOUT A LIST IS NOT AN EMPTY LIST. The node that answers may be of
// another release than the page, and its success may hold neither the person's
// connections nor a ticket. A page that made an empty list of that would tell a
// person that no assistant can act as them, when three can.
func TestTheConnectionsPageShowsNoListItWasNotGiven(t *testing.T) {
	script := scripts(t)["connections.js"]
	if want := "if (!ticket || !connections) {\n\t\tthrow "; !strings.Contains(script, want) {
		t.Errorf("connections.js does not hold %q", want)
	}
	if made := regexp.MustCompile(`connections\s*(=|\?\?|\|\|)\s*\[`).FindString(script); made != "" {
		t.Errorf("connections.js makes up a list: %s", made)
	}
}

// The same of the page that shows passkeys: it would tell a person that none lets them in.
func TestThePasskeysPageShowsNoListItWasNotGiven(t *testing.T) {
	script := scripts(t)["passkeys.js"]
	if want := "if (!ticket || !passkeys) {\n\t\tthrow "; !strings.Contains(script, want) {
		t.Errorf("passkeys.js does not hold %q", want)
	}
	if made := regexp.MustCompile(`passkeys\s*(=|\?\?|\|\|)\s*\[`).FindString(script); made != "" {
		t.Errorf("passkeys.js makes up a list: %s", made)
	}
	// Whether more has ended than what was opened with the passkey is the node's to say.
	if want := `answer.everySignInEnded ? "Every sign-in has ended, `; !strings.Contains(script, want) {
		t.Errorf("passkeys.js does not hold %q", want)
	}
}

// AN ANSWER THAT DOES NOT SAY "APPROVED" IS NO APPROVAL. The node that answers may be
// of another release than the page. A page that went by the touch alone would send a
// person away from something that waits for them.
func TestTheApprovePageSaysApprovedWhenTheNodeDoes(t *testing.T) {
	script := scripts(t)["approve.js"]
	for _, want := range []string{
		"if (!approved) {\n\t\t\tthrow ",
		`"Approved. Go back to the page you came from, which finishes it."`,
		`"Approved. Go back to your device, which finishes it."`,
		`"Declined. Nothing was changed."`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("approve.js does not hold %q", want)
		}
	}
}

// The digits that a person typed go along as the touch begins, and only the node knows
// whether they are right. The field keeps digits alone, so that a number copied with a
// space in it is taken too.
func TestTheApprovePageSendsTheDigitsThatWereTyped(t *testing.T) {
	script := scripts(t)["approve.js"]
	for _, want := range []string{
		`touchPasskey({ purpose: "approve", request, number: digits?.value })`,
		`digits.value = digits.value.replace(/\D/g, "").slice(0, 6);`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("approve.js does not hold %q", want)
		}
	}
}

// THE LINK STAYS IN THE TAB OF THE TOUCH. What reads it is kept where no other tab, and no
// later visit, finds it. It goes in the body of a request and never in an address, and the
// link itself is shown as text in a field, not as something to follow.
func TestTheLinkOfAnApprovalStaysInItsTab(t *testing.T) {
	scripts := scripts(t)
	link := scripts["link.js"]
	for _, want := range []string{
		`post("/approve/link", { request, key })`,
		"sessionStorage.setItem(kept(request), key)",
		"sessionStorage.removeItem(kept(request))",
		`error.code === "approval_ended"`,
		"navigator.clipboard.writeText(url)",
	} {
		if !strings.Contains(link, want) {
			t.Errorf("link.js does not hold %q", want)
		}
	}
	for name, script := range scripts {
		for _, not := range []string{"localStorage", "document.cookie", "console.", ".href", "window.open"} {
			if strings.Contains(script, not) {
				t.Errorf("%s holds %s", name, not)
			}
		}
	}
	if want := "awaitLink(page, request, linkKey);"; !strings.Contains(scripts["approve.js"], want) {
		t.Errorf("approve.js does not hold %q", want)
	}
}

// WHOEVER ACCEPTS WHAT CANNOT BE ACCEPTED reads what whoever opens a link that is over reads,
// and no reason. The node drew it.
func TestWhoeverIsNotLetInReadsTheOneAnswer(t *testing.T) {
	if want := "invitation_over: () => show(over),"; !strings.Contains(scripts(t)["invitation.js"], want) {
		t.Errorf("invitation.js does not hold %q", want)
	}
}

// WHAT ADDS THE FIRST PASSKEY STAYS IN THE PAGE, for as long as it is good, and goes in a
// header and never in an address. The link gives another one until its person has a passkey:
// when the time of this one is over, or when they open the page again. So its code stays in
// the address until then, and nobody is told to ask an administrator. That it is added stays
// with this page, for whoever loads it anew, and not with the tab: another link that is opened
// there says what it is itself.
func TestWhatAddsTheFirstPasskeyStaysInThePage(t *testing.T) {
	script := scripts(t)["invitation.js"]
	for _, want := range []string{
		`accepted ??= await post("/invitation/accept", { code })`,
		"addPasskey(`Enrolment ${accepted.enrolmentCode}`);\n\t\t\thistory.replaceState({ added: true }, \"\", location.pathname);",
		"if (!code) {\n\tif (history.state?.added) {\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("invitation.js does not hold %q", want)
		}
	}
	for _, not := range []string{"dministrator", "JSON", "localStorage", "sessionStorage"} {
		if strings.Contains(script, not) {
			t.Errorf("invitation.js holds %q", not)
		}
	}
}

// A BROWSER THAT CANNOT MAKE A PASSKEY IS TOLD BEFORE ANYTHING IS ACCEPTED, and offers no
// "Accept". A link in a message often opens in the browser of the app it came by.
func TestABrowserWithoutPasskeysAcceptsNothing(t *testing.T) {
	script := scripts(t)["invitation.js"]
	want := "} else if (!window.PublicKeyCredential) {\n\tactions.replaceWith(" +
		`paragraph("", "This browser cannot make a passkey. Open this link in another one."));` + "\n} else {\n"
	if !strings.Contains(script, want) {
		t.Errorf("invitation.js does not hold %q", want)
	}
	if before, _, _ := strings.Cut(script, "window.PublicKeyCredential"); strings.Contains(before, `actions.querySelector("button")`) {
		t.Error("invitation.js offers to accept before it asks for passkeys")
	}
}

// What a request has become since its page was drawn is for the node to say: it was
// answered in another tab, or its ten minutes are over. The page is drawn anew then,
// and does not guess.
func TestTheApprovePageIsDrawnAnewWhenItsRequestHasEnded(t *testing.T) {
	if want := "if (code === \"approval_ended\") {\n\t\tlocation.reload();"; !strings.Contains(scripts(t)["approve.js"], want) {
		t.Errorf("approve.js does not hold %q", want)
	}
}

// The first use of a connection is that it was made. Until the next one the page has
// one time to show, and shows it once. It goes by what a person would read, which is
// the same for two moments of one minute.
func TestTheConnectionsPageShowsOneTimeOnce(t *testing.T) {
	script := scripts(t)["connections.js"]
	if want := `shown(lastUsed) === shown(since) ? "" : when("Last used", lastUsed)`; !strings.Contains(script, want) {
		t.Errorf("connections.js does not hold %q", want)
	}
}

// THE CODE NEVER STANDS IN AN ADDRESS. The node answers a touch with the callback and
// the code in one, and the page for a tool never goes there: the address bar, the
// history and whoever reads either would have the code. It hands the tool the code, the
// tool's state and who answers in one form, which it sends once. The form is made of
// parts. None of it is there before the person has touched their passkey, and none stays
// once it is sent: the browser has what it sends by then.
func TestTheToolsPageHandsTheCodeOverInAForm(t *testing.T) {
	script := scripts(t)["tool.js"]
	for _, want := range []string{
		`import { take, Told, touchPasskey } from "./page.js";`,
		`createElement("form")`,
		`form.method = "post";`,
		`form.action = asked.callback;`,
		`["code", "state", "iss"]`,
		`createElement("input")`,
		"document.body.append(form);\n\tform.submit();\n\tform.remove();\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("tool.js does not hold %s", want)
		}
	}
	for _, address := range []string{"location", "history", "window.open", "href", "fetch(", "console."} {
		if strings.Contains(script, address) {
			t.Errorf("tool.js holds %s", address)
		}
	}
	for _, once := range []string{".submit()", ".onclick = ", "await touchPasskey("} {
		if n := strings.Count(script, once); n != 1 {
			t.Errorf("tool.js holds %s %d times, want once", once, n)
		}
	}
	page := get(testServer(helper), issuerHost, authorizeTool(t, "")).Body.String()
	for _, tag := range []string{"<form", "<input"} {
		if strings.Contains(page, tag) {
			t.Errorf("the page holds a %s> before anybody touched a passkey:\n%s", tag, page)
		}
	}
}

// THE FORM WAITS FOR THE PASSKEY'S WINDOW TO GO. While the browser's own window for the
// passkey stands, Safari cannot ask whether to send a form to an http address, and sends
// nothing. The page has the focus back once that window has gone, so the script waits
// until it has. The wait has an end: whoever went to another window meanwhile gets the
// form sent all the same.
func TestTheToolsPageWaitsForThePasskeysWindowToGo(t *testing.T) {
	script := scripts(t)["tool.js"]
	for _, want := range []string{
		"await passkeyWindowGone();\n\tdocument.body.append(form);\n\tform.submit();\n",
		"if (!document.hasFocus()) {\n",
		`window.addEventListener("focus", resolve, { once: true });`,
		"setTimeout(resolve, 5000);\n",
		"\t}\n\tawait new Promise((resolve) => setTimeout(resolve, 300));\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("tool.js does not hold %q", want)
		}
	}
}

// WHOEVER STAYS ON THE PAGE CAN GO ON. Safari can ask the person whether to send a form
// to an http address, and a browser tells the page nothing of a no. So a page that is
// still there some seconds after it sent the form ends the step with words for the
// person: they say what to press while the question stands, and what to do after a no.
// A step that ends so gives the button back.
func TestTheToolsPageComesBackWhenTheBrowserStaysOnIt(t *testing.T) {
	scripts := scripts(t)
	for name, parts := range map[string][]string{
		"tool.js": {
			"form.remove();\n\tawait new Promise((resolve) => setTimeout(resolve, 3000));\n\tthrow new Told(",
			`"Your browser has not left this page yet. If it asks about a non-secure form, press Send. If you said no there and the tool still waits, sign in again."`,
			"\t\t\tawait handOver(redirectTo);\n\t\t},\n",
		},
		"page.js": {
			"await step();\n\t} catch (error) {\n\t\tconst words = error instanceof Told ? error.words : ",
			"setDisabled(false);",
		},
	} {
		for _, part := range parts {
			if !strings.Contains(scripts[name], part) {
				t.Errorf("%s does not hold %q", name, part)
			}
		}
	}
}

// What a passkey signs names the host, and not the page on it. So one script
// prompts for all of them, with options it asked the node for, and none takes
// anything from the page's address or from another window.
func TestOneScriptPromptsAndNoneListensToOthers(t *testing.T) {
	var prompting []string
	for name, script := range scripts(t) {
		if strings.Contains(script, "navigator.credentials") {
			prompting = append(prompting, name)
		}
		for _, outside := range []string{"location.search", "location.hash", "location.href", "document.URL", "URLSearchParams", "onmessage", `"message"`, "opener"} {
			if name == "letter.js" && outside == "location.hash" {
				continue // what its letter opens stands there, and goes to the node alone
			}
			if strings.Contains(script, outside) {
				t.Errorf("%s reads %s", name, outside)
			}
		}
	}
	if letter := scripts(t)["letter.js"]; strings.Count(letter, "location.hash") != 1 {
		t.Error("letter.js does not read its address once")
	}
	if len(prompting) != 1 {
		t.Errorf("%q prompt for a passkey, want one script", prompting)
	}
}

// A script that asks for a file the node does not serve, or for a name the file does
// not give out, would leave its page without a word when a button is pressed.
func TestWhatAScriptImportsIsServed(t *testing.T) {
	imports := regexp.MustCompile(`(?m)^import \{ (.*) \} from "\./([^"]+)";$`)
	exports := regexp.MustCompile(`(?m)^export (?:async function|function|class|const) (\w+)`)
	scripts, imported := scripts(t), 0
	for name, script := range scripts {
		for _, line := range imports.FindAllStringSubmatch(script, -1) {
			imported++
			names, file := strings.Split(line[1], ", "), line[2]
			if scripts[file] == "" {
				t.Errorf("%s imports %s, which is not served", name, file)
			}
			given := map[string]bool{}
			for _, export := range exports.FindAllStringSubmatch(scripts[file], -1) {
				given[export[1]] = true
			}
			for _, wanted := range names {
				if !given[wanted] {
					t.Errorf("%s takes %s from %s, which does not give it out", name, wanted, file)
				}
			}
		}
		if n := strings.Count(script, "import "); n != len(imports.FindAllString(script, -1)) {
			t.Errorf("%s has an import that this test does not read", name)
		}
	}
	if imported == 0 {
		t.Error("no script imports anything")
	}
}
