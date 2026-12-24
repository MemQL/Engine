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
// was. Both pages say the same of somebody who was switched off.
func TestWhoeverIsRefusedReadsWhichItWas(t *testing.T) {
	scripts := scripts(t)
	for name, says := range map[string]map[string]string{
		"connect.js": {
			"person_inactive": "You no longer have access here.",
			"no_account":      "You are not in any account here.",
			"not_in_account":  "You are not in this account.",
		},
		"connections.js": {"person_inactive": "You no longer have access here."},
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

// The first use of a connection is that it was made. Until the next one the page has
// one time to show, and shows it once. It goes by what a person would read, which is
// the same for two moments of one minute.
func TestTheConnectionsPageShowsOneTimeOnce(t *testing.T) {
	script := scripts(t)["connections.js"]
	if want := `shown(lastUsed) === shown(since) ? "" : when("Last used", lastUsed)`; !strings.Contains(script, want) {
		t.Errorf("connections.js does not hold %q", want)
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
			if strings.Contains(script, outside) {
				t.Errorf("%s reads %s", name, outside)
			}
		}
	}
	if len(prompting) != 1 {
		t.Errorf("%q prompt for a passkey, want one script", prompting)
	}
}

// A script that asks for a file the node does not serve would leave its page
// without a word when a button is pressed.
func TestWhatAScriptImportsIsServed(t *testing.T) {
	imports := regexp.MustCompile(`(?m)^import .* from "\./([^"]+)";$`)
	scripts, imported := scripts(t), 0
	for name, script := range scripts {
		for _, file := range imports.FindAllStringSubmatch(script, -1) {
			imported++
			if scripts[file[1]] == "" {
				t.Errorf("%s imports %s, which is not served", name, file[1])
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
