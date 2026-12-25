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
		"master-key.js":  {"textContent", "/master-key/state", "/master-key/start"},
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
// could turn the words around it. That goes for the name of a node, a table or a kind
// of record as well.
func TestNoScriptWritesANameIntoASentence(t *testing.T) {
	intoText := regexp.MustCompile(`\$\{[^}]*\b(name|assistant|person|account|node|kind|type)\b[^}]*\}`)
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
		"master-key.js":  {"named(name)", "named(id)"},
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

// WHAT THE PAGE OF THE MASTER KEY SAYS decides which key an owner throws away. What a
// person does next is the node's own sentence, and the page adds only what it was told.
// It never says itself that a key can go.
func TestTheMasterKeysPageSaysNoMoreThanItWasTold(t *testing.T) {
	script := scripts(t)["master-key.js"]
	for what, want := range map[string]string{
		"an answer that does not say where it stands is an error": "function show({ masterKey: is, nothingBegan }) {\n\tif (!is?.state) {\n\t\tthrow ",
		"what stood under the old key is told once there was an end, and something was sealed again": "function underTheOldKey({ finishedAt, sealedAgain, credentials = [], counted = [] }) {\n" +
			"\tif (!finishedAt || !(sealedAgain > 0)) {\n\t\treturn [];\n\t}\n",
		"and it stands there whatever the state is": "\trenew(toReplace, underTheOldKey(is));\n",
		"while something needs the old key, it says what that is and no more": "\tif (is.state === \"held\") {\n" +
			"\t\tlines.push(list((is.heldBy ?? []).map((name) => aboutHolder(name, is))));\n\t}\n",
		"both keys stand above the button that starts it": "\tif (is.state === \"ready\") {\n" +
			"\t\tlines.push(paragraph(\"The key \", marked(is.from), \" goes, and \", marked(is.to), \" takes its place.\"));\n\t}\n",
		"a node with one key stands there with its mark":             `return ["holds one key, ", marked(`,
		"nobody can look again while a node keeps it from beginning": `if (is.state === "done" && !is.heldBy?.length) {`,
		"those nodes are named":                                      "\tif (is.state === \"done\" && is.heldBy?.length) {\n",
		"a start that has begun nothing says so":                     "renew(news, newsOf(is, nothingBegan));",
		"and names the nodes that are in the way": "\tif (nothingBegan?.waitsFor?.length) {\n\t\treturn [\n" +
			"\t\t\tparagraph(\"Nothing has begun: every node has to hold both keys first, in the same order. These are in the way:\"),\n" +
			"\t\t\tlistOfNodes(nothingBegan.waitsFor, is),\n",
		"a sign-in node with one key is asked where it stands now": "\t\t\t\tif (code === \"no_second_key\") {\n\t\t\t\t\task().then(",
		"the list says until when it is there": "\tif (credentials.length) {\n\t\tparts.push(\n" +
			"\t\t\tparagraph(\"Replace each of these where it comes from. Finish the list before you add another key: it is gone after that.\"),\n",
		"what is only counted is nothing to replace": "\tif (counted.length) {\n\t\tparts.push(\n" +
			"\t\t\tparagraph(credentials.length ? \"Sealed with the old key as well, by number:\" : \"Sealed with the old key, by number:\"),\n",
		"when it is quiet, it says since when":                          `when("The work last made progress", is.quietSince)`,
		"how far it is reads the same for one value and for a thousand": "`${sealedAgain.toLocaleString()} ${sealedAgain === 1 ? \"value\" : \"values\"} sealed again ",
		"when somebody looks again, that is of every look":              "sealed again ${finishedAt ? \"in all\" : \"so far\"}.`",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("%s: master-key.js does not hold %q", what, want)
		}
	}
	if n := strings.Count(script, "underTheOldKey("); n != 2 {
		t.Errorf("master-key.js holds underTheOldKey %d times, want what it is and one use", n)
	}
	if made := regexp.MustCompile(`\bstate(:|\s*=[^=]|\s*(\?\?|\|\|))`).FindString(script); made != "" {
		t.Errorf("master-key.js makes up a state: %s", made)
	}
	words := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(script, "")
	if found := regexp.MustCompile(`(?i)\bcan (\w+ )?go\b|\btak(e|en|ing) (\w+ )*away\b|\bno longer need|\bremove (it|the)\b`).FindString(words); found != "" {
		t.Errorf("master-key.js says itself that a key can go: %q", found)
	}
}

// NOTHING STARTS WITHOUT A PRESS. The one request that starts it is in what the button
// does, and no script presses a button for the person. One script sends a form, once, and
// it is on the page for a tool (TestTheToolsPageHandsTheCodeOverInAForm).
func TestTheMasterKeyIsReplacedByAPressAlone(t *testing.T) {
	scripts := scripts(t)
	const press = "\tbutton.onclick = () =>\n\t\ttake(\n\t\t\tasync () => {\n\t\t\t\tconst answer = await post(\"/master-key/start\", { ticket });\n"
	if script := scripts["master-key.js"]; !strings.Contains(script, press) || strings.Count(script, "/master-key/start") != 1 {
		t.Errorf("master-key.js does not ask for a start in this place alone: %q", press)
	}
	for name, script := range scripts {
		if given := strings.Count(script, ".onclick = () =>"); given != strings.Count(script, "onclick") {
			t.Errorf("%s does more with what a button does than to say it", name)
		}
		for _, presses := range []string{".click(", "dispatchEvent", "requestSubmit", ".submit("} {
			if strings.Contains(script, presses) && (name != "tool.js" || presses != ".submit(") {
				t.Errorf("%s holds %s", name, presses)
			}
		}
	}
}

// NO COOKIE GOES ALONG AND NONE IS KEPT: these pages sign nobody in. One request does it
// for all of them. And what a script was given, a ticket above all, stays in the memory
// of its page.
func TestNoScriptKeepsWhatItWasGiven(t *testing.T) {
	scripts, requests := scripts(t), 0
	for name, script := range scripts {
		requests += strings.Count(script, "fetch(")
		for _, keeps := range []string{`"include"`, `"same-origin"`, "document.cookie", "cookieStore", "localStorage", "sessionStorage", "indexedDB", "XMLHttpRequest", "sendBeacon", "EventSource", "WebSocket"} {
			if strings.Contains(script, keeps) {
				t.Errorf("%s holds %s", name, keeps)
			}
		}
	}
	if want := "await fetch(path, {\n\t\tmethod: \"POST\",\n\t\tcredentials: \"omit\",\n"; requests != 1 || !strings.Contains(scripts["page.js"], want) {
		t.Errorf("the scripts send requests in %d places; want one alone, in page.js, that holds %q", requests, want)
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
