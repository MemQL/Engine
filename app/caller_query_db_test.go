package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/server"
)

// caller_query_db_test.go -- the calls an app behind a door runs: as whom, in
// which account, and what comes back. On a whole API node over a real
// database, with an app that keeps notes and serves the door
// (caller_query_fixture_db_test.go).

// THE ANSWERS OF POST /memql/query ARE THE ONES IT GAVE BEFORE a door's calls
// went down the same stream: every header and every byte, recorded then.
func TestQueryStillAnswersAsBefore(t *testing.T) { bothWays(t, queryStillAnswersAsBefore) }

func queryStillAnswersAsBefore(t *testing.T) {
	n := startNotesNode(t)
	n.user = n.notesPerson(t, "writer")
	token, app := n.signIn(t, n.cluster, n.user).first, n.plugin(t)
	person, err := n.store.LookupUserById(n.ctx, n.user)
	require.NoError(t, err)
	for _, title := range []string{"one", "three", "two"} {
		n.note(t, home(), title)
	}

	// What differs from one run to the next, by the name it has below.
	named := func(body string) string {
		for _, varies := range []struct{ name, pattern string }{
			{"PERSON", regexp.QuoteMeta(memql.BareShortId(n.user))},
			{"EMAIL", regexp.QuoteMeta(person.PrimaryEmail)},
			{"REFERENCE", `ERR-[0-9a-f]{32}`},
			{"WHEN", `\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`},
			{"CURSOR", `eyJ[\w-]+`},
		} {
			body = regexp.MustCompile(varies.pattern).ReplaceAllString(body, varies.name)
		}
		return body
	}
	const (
		words   = `Something went wrong. Contact an administrator with this reference.`
		refused = `{"error":"` + words + `","error_id":"REFERENCE"}` + "\n"
	)
	failed := func(code, more string) string {
		return `{"errors":[{"code":"` + code + `","message":"` + words + `","metadata":{` + more + `"errorId":"REFERENCE"}}]}`
	}
	// inside is a call of a builtin that ends with what a call of its own does.
	inside := func(call string) func() string {
		return func() string {
			app.acts = func(ctx context.Context) error {
				_, err := app.engine.Execute(ctx, call)
				return fmt.Errorf("inside: %w", err)
			}
			return queryBody(t, "builtin acts()", "")
		}
	}
	in := "" // they own no account
	if auth.PlacesDecide() {
		in = home()
	}
	cursor := ""
	for _, c := range []struct {
		name string
		body func() string
		code int
		says string
	}{
		{"a page of rows", func() string { return queryBody(t, "query notesAll()", "") }, http.StatusOK,
			`{"result":{"data":[{"accountId":"` + home() + `","id":"n-one","title":"one"},{"accountId":"` + home() + `","id":"n-three","title":"three"}],"meta":{"cursor":"CURSOR","hasMore":true}}}`},
		{"the next page", func() string { return queryBody(t, "query notesAll()", cursor) }, http.StatusOK,
			`{"result":{"data":[{"accountId":"` + home() + `","id":"n-two","title":"two"}]}}`},
		{"a cursor that is none", func() string { return queryBody(t, "query notesAll()", "nonsense") }, http.StatusOK, failed("Internal", "")},
		{"the cursor of another order", func() string { return queryBody(t, "query notesBackwards()", cursor) }, http.StatusOK, failed("Internal", "")},
		{"no rows", func() string { return queryBody(t, `query notesOf(account: "a9")`, "") }, http.StatusOK, `{"result":{}}`},
		{"a builtin", func() string { return queryBody(t, "builtin whoAsks()", "") }, http.StatusOK,
			`{"result":{"data":[{"whoAsks":{"concept":"integration:doornotes","createdAt":"WHEN","createdBy":"","id":"whoAsks","payload":` +
				`{"account":"` + in + `","accountIsKnown":true,"accountSetBy":"default","assistant":{"Account":"","Label":"","SessionID":"","UserID":""},"isAssistant":false,"role":"` + works("writer") + `","user":"PERSON"},` +
				`"provenance":null,"schema":null,"type":"object"}}]}}`},
		{"a write", func() string { return queryBody(t, `mutation writeNote(noteId: "n-four", title: "four")`, "") }, http.StatusOK,
			`{"result":{"bundle":{"nodes":[{"concept":"v1:doornotes:note","createdAt":"WHEN","createdBy":"EMAIL","id":"n-four","payload":{"accountId":"self","ownerUserId":"PERSON","title":"four"},` +
				`"schema":{"$id":"v1:doornotes:note","$schema":"http://json-schema.org/draft-07/schema#","additionalProperties":false,"description":"A note, of one account.",` +
				`"properties":{"accountId":{"type":"string"},"ownerUserId":{"type":"string"},"title":{"type":"string"}},"type":"object"},"type":"object"}],"rootIds":["n-four"]}}}`},
		{"a function there is not", func() string { return queryBody(t, "query nothingOfTheKind()", "") }, http.StatusOK, failed("Internal", "")},
		{"an argument left out", func() string { return queryBody(t, "builtin help()", "") }, http.StatusOK, failed("InvalidArgument", `"code":"INVALID_ARGUMENT",`)},
		{"what the role does not hold", func() string { return queryBody(t, "builtin ownersOnly()", "") }, http.StatusOK, failed("PermissionDenied", `"code":"capability_not_held",`)},
		{"a handler that fails", func() string { return queryBody(t, "builtin breaks()", "") }, http.StatusOK, failed("Internal", "")},
		{"one whose own call names no function", inside("query nothingOfTheKind()"), http.StatusOK, failed("Internal", "")},
		{"one whose own call leaves an argument out", inside("builtin help()"), http.StatusOK, failed("InvalidArgument", `"code":"INVALID_ARGUMENT",`)},
		{"one whose own call the role does not hold", inside("builtin ownersOnly()"), http.StatusOK, failed("PermissionDenied", `"code":"capability_not_held",`)},
		{"one that fails in the words of a refusal", func() string {
			app.acts = func(context.Context) error { return errors.New(readsLikeARefusal) }
			return queryBody(t, "builtin acts()", "")
		}, http.StatusOK, failed("Internal", `"code":"INVALID_ARGUMENT",`)},
		{"a blank query", func() string { return queryBody(t, "  ", "") }, http.StatusBadRequest, refused},
		{"no body", func() string { return "" }, http.StatusBadRequest, refused},
		{"no JSON", func() string { return "{" }, http.StatusBadRequest, refused},
	} {
		code, header, body := n.post(t, "/memql/query", token, c.body())
		if found := regexp.MustCompile(`"cursor":"([^"]+)"`).FindStringSubmatch(body); found != nil {
			cursor = found[1]
		}
		require.Equal(t, c.code, code, "%s: %s", c.name, body)
		require.Equal(t, c.says, named(body), c.name)
		header.Del("Date")
		require.Equal(t, http.Header{
			"Content-Type": {"application/json"}, "Content-Length": {fmt.Sprint(len(body))},
			"Permissions-Policy": {"geolocation=(), microphone=(), camera=()"}, "Referrer-Policy": {"strict-origin-when-cross-origin"},
			"X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"DENY"},
		}, header, c.name)
	}
	require.NotEmpty(t, cursor)
}

// readsLikeARefusal is a failure of the node's own. The engine reads a code for
// a wrong argument out of its words (memql.WrapError).
const readsLikeARefusal = "the archive requires an argument it was not started with"

// WHAT A CALL AT THE DOOR ANSWERS IS WHAT THE PERSON IS ANSWERED when they ask
// it themselves, page by page: neither a row more nor one less.
func TestADoorCallRunsAsThePerson(t *testing.T) { bothWays(t, aDoorCallRunsAsThePerson) }

func aDoorCallRunsAsThePerson(t *testing.T) {
	n := connected(t, "writer", home())
	for _, title := range []string{"one", "three", "two"} {
		n.note(t, home(), title)
	}
	for owner, text := range map[string]string{n.user: "mine", n.person(t, "writer"): "somebody else's"} {
		n.asTheApp(t, fmt.Sprintf(`insert("v1:doornotes:diary", id="d-%s", payload={"ownerUserId":%q,"text":%q})`, memql.BareShortId(owner), owner, text))
	}
	n.asTheApp(t, `insert("v1:doornotes:card", id="c-one", payload={"about":{"id":"n-one","concept":"v1:doornotes:note","payload":{"title":"one"}}})`)
	own, assistant := n.signIn(t, n.cluster, n.user).first, n.token(t, nil)

	for _, c := range []struct {
		operation string
		args      map[string]any
		call      string // the same, as the person writes it
		pages     [][]map[string]any
	}{
		{"notesAll", nil, "query notesAll()", [][]map[string]any{{noteRow(home(), "one"), noteRow(home(), "three")}, {noteRow(home(), "two")}}},
		{"notesOf", map[string]any{"account": home()}, fmt.Sprintf("query notesOf(account: %q)", home()), [][]map[string]any{{noteRow(home(), "one"), noteRow(home(), "three"), noteRow(home(), "two")}}},
		{"notesOf", map[string]any{"account": "a9"}, `query notesOf(account: "a9")`, [][]map[string]any{nil}},
		{"diaryAll", map[string]any{}, "query diaryAll()", [][]map[string]any{{{"id": "d-" + memql.BareShortId(n.user), "text": "mine"}}}},
		// This row holds nothing but what looks like a node, as a builtin's answer does.
		{"cardsAll", nil, "query cardsAll()", [][]map[string]any{{{"about": map[string]any{"id": "n-one", "concept": "v1:doornotes:note", "payload": map[string]any{"title": "one"}}}}}},
	} {
		cursor := ""
		for i, page := range c.pages {
			theirs := n.ask(t, own, c.call, cursor)
			got, err := n.operate(t, assistant, c.operation, c.args, cursor)
			require.NoError(t, err, c.call)
			require.Equal(t, theirs.Rows, got.Rows, "%s, page %d", c.call, i+1)
			require.Equal(t, page, got.Rows, "%s, page %d", c.call, i+1)
			require.Equal(t, i+1 < len(c.pages), got.HasMore, "%s, page %d", c.call, i+1)
			require.Equal(t, got.HasMore, got.Cursor != "", "%s, page %d", c.call, i+1)
			cursor = got.Cursor
		}
	}
	// A builtin's answer is one page, also when what its handler read has more.
	n.plugin(t).acts = func(ctx context.Context) error {
		read, err := n.app.engine.Execute(ctx, "query notesAll()")
		require.NoError(t, err)
		require.True(t, read.Meta.HasMore)
		return nil
	}
	got, err := n.operate(t, assistant, "acts", nil, "")
	require.NoError(t, err)
	require.Zero(t, got)
}

// THE CONNECTION'S ACCOUNT IS THE ONE ITS CALLS WORK IN, whichever account the
// person works in themselves, and no call changes it.
func TestADoorCallWorksInTheConnectionsAccount(t *testing.T) {
	rolesDecide(t)
	n := connected(t, "writer", "a1", "a2")
	n.note(t, "a1", "one")
	n.note(t, "a2", "two")
	assistant := n.inAccount(t, "a2")
	assistants := func(titles ...string) {
		t.Helper()
		got, err := n.operate(t, assistant, noteApp+".notesHere", nil, "")
		require.NoError(t, err)
		var want []map[string]any
		for _, title := range titles {
			want = append(want, noteRow("a2", title))
		}
		require.ElementsMatch(t, want, got.Rows)
	}
	// A session of the person's own that starts now, and what it answers.
	persons := func() {
		t.Helper()
		got := n.ask(t, n.signIn(t, n.cluster, n.user).first, "builtin notesHere()", "")
		require.Len(t, got.Rows, 1)
		require.Len(t, got.Rows[0], 1)
		require.Contains(t, got.Rows[0], "v1:doornotes:note:n-one", "the person works in a1")
	}
	persons()
	assistants("two")

	refusal := n.refused(t, assistant, `builtin accountSwitch(accountId: "a1")`)
	require.Equal(t, auth.PersonSessionRequired, refusal.Code)
	assistants("two")
	persons()
}

// NO CALL AT THE DOOR RUNS IN NO ACCOUNT: it is bound to the connection's, or
// it is not run. An app that keeps accounts apart compares the call's account
// with a row's, and a call that names none has every account of its person.
func TestEveryDoorCallIsBoundToTheConnectionsAccountOrRefused(t *testing.T) {
	rolesDecide(t)
	n := connected(t, "writer", "a1", "a2")
	n.give(t, n.person(t, "writer"), "a3")
	app := n.plugin(t)
	writes := func(title string) string {
		return fmt.Sprintf(`builtin jotDown(noteId: "n-%s", title: %q)`, title, title)
	}

	for title, account := range map[string]string{"one": "a1", "two": "a2", "three": "v1:accounts:account:a2"} {
		assistant, bound := n.inAccount(t, account), memql.BareShortId(account)
		got, err := n.operate(t, assistant, "whoAsks", nil, "")
		require.NoError(t, err, account)
		require.Equal(t, true, got.Rows[0]["accountIsKnown"], account)
		require.Equal(t, bound, got.Rows[0]["account"], account)
		// What a call writes is that account's, though the call does not say so.
		_, err = n.run(t, assistant, writes(title), "")
		require.NoError(t, err, account)
		got, err = n.operate(t, assistant, noteApp+".notesHere", nil, "")
		require.NoError(t, err, account)
		require.Contains(t, got.Rows, noteRow(bound, title), account)
	}

	ran, written := app.asked.Load(), n.titles(t)
	// Another person's account, nobody's, and the instance's own.
	for _, account := range []string{"a3", "a9", "self"} {
		for _, call := range []string{"builtin whoAsks()", writes("four")} {
			require.Equal(t, memql.CodeCapabilityNotHeld, n.refused(t, n.inAccount(t, account), call).Code, "%s in %s", call, account)
		}
	}
	require.Equal(t, ran, app.asked.Load(), "a refused call was run")
	require.Equal(t, written, n.titles(t), "a refused call wrote")
}

// AN ASSISTANT CHANGES SOMETHING ONLY THROUGH A BUILTIN, whose handler can ask
// who is calling. A call that writes by itself is judged by its person's role
// alone, and they may make it: at the door it is refused, however it is spelled.
func TestACallThatWritesByItselfIsRefusedAtTheDoor(t *testing.T) {
	bothWays(t, aCallThatWritesByItselfIsRefusedAtTheDoor)
}

func aCallThatWritesByItselfIsRefusedAtTheDoor(t *testing.T) {
	n := connected(t, "writer", home())
	n.note(t, home(), "there")
	own, assistant := n.signIn(t, n.cluster, n.user).first, n.token(t, nil)
	titled := func(call, title string) string { return strings.ReplaceAll(call, "TITLE", fmt.Sprintf("%q", title)) }

	for name, call := range map[string]string{
		"a mutation":                `mutation writeNote(noteId: "n-1", title: TITLE)`,
		"one that updates":          `mutation retitleNote(noteId: "n-there", title: TITLE)`,
		"one by its name alone":     `writeNote(noteId: "n-2", title: TITLE)`,
		"one with the word builtin": `builtin writeNote(noteId: "n-3", title: TITLE)`,
		"one with the word query":   `query writeNote(noteId: "n-4", title: TITLE)`,
		"one behind a comment":      "// query notesAll()\n(mutation writeNote(noteId: \"n-5\", title: TITLE));",
		"one inside an expression":  `count(mutation writeNote(noteId: "n-6", title: TITLE))`,
		"an insert() literal":       `insert("v1:doornotes:note", id="n-7", payload={"title":TITLE})`,
		"a logic":                   `logic keepNote(noteId: "n-8", title: TITLE)`,
		"a logic in an expression":  `paginate(logic keepNote(noteId: "n-9", title: TITLE), 1)`,
		"a logic with another word": `builtin keepNote(noteId: "n-10", title: TITLE)`,
	} {
		t.Run(name, func(t *testing.T) {
			if auth.PlacesDecide() && strings.HasPrefix(call, "insert(") {
				// Outside of every action the owner alone writes.
				_, _, body := n.post(t, "/memql/query", own, queryBody(t, titled(call, name), ""))
				require.Contains(t, body, codes.PermissionDenied.String())
				require.NotContains(t, n.titles(t), name)
			} else {
				n.ask(t, own, titled(call, name), "")
				require.Contains(t, n.titles(t), name, "the person's own call")
			}

			its := name + ", the assistant's"
			refusal := n.refused(t, assistant, titled(call, its))
			require.Equal(t, memql.CodeCapabilityNotHeld, refusal.Code)
			require.Equal(t, http.StatusForbidden, refusal.Status)
			lines := n.log.linesWith(refusal.Reference)
			require.Len(t, lines, 1)
			require.Contains(t, lines[0], "only through a builtin")
			require.NotContains(t, n.titles(t), its)
		})
	}

	// There is no update() literal: the name is read as a function's, and
	// changes nothing for the person either.
	update := titled(`update("v1:doornotes:note", id="n-there", payload={"title":TITLE})`, "nobody's")
	_, _, body := n.post(t, "/memql/query", own, queryBody(t, update, ""))
	require.Contains(t, body, codes.Internal.String())
	require.Equal(t, string(memql.ErrorCodeUnknownFunction), n.refused(t, assistant, update).Code)
	require.NotContains(t, n.titles(t), "nobody's")
}

// WHAT A BUILTIN'S HANDLER WRITES FOR AN ASSISTANT IS WRITTEN, as it is for the
// person: by the same mutation they may call themselves, and in their name.
func TestABuiltinWritesForAnAssistantAsForThePerson(t *testing.T) {
	bothWays(t, aBuiltinWritesForAnAssistantAsForThePerson)
}

func aBuiltinWritesForAnAssistantAsForThePerson(t *testing.T) {
	n := connected(t, "writer", home())
	stored := func(title string) (row struct{ CreatedBy, Account string }) {
		t.Helper()
		require.NoError(t, n.db.NewRaw(`SELECT "createdBy", payload->>'accountId' FROM "MemoryNodes" WHERE id = ?`, "v1:doornotes:note:n-"+title).
			Scan(n.ctx, &row.CreatedBy, &row.Account))
		return row
	}

	n.ask(t, n.signIn(t, n.cluster, n.user).first, `builtin jotDown(noteId: "n-theirs", title: "theirs")`, "")
	got, err := n.operate(t, n.token(t, nil), "jotDown", map[string]any{"noteId": "n-its", "title": "its"}, "")
	require.NoError(t, err)
	require.Equal(t, []map[string]any{{"forAnAssistant": true}}, got.Rows)
	theirs := stored("theirs")
	require.NotEmpty(t, theirs.CreatedBy)
	require.Equal(t, home(), memql.BareShortId(theirs.Account))
	require.Equal(t, theirs, stored("its"))
}

// A CHANGE OF THE PERSON'S ROLE SHOWS AT THE NEXT CALL. It also ends the
// tokens handed out before it, so the assistant has to refresh first.
func TestAssistantCallSeesARoleChange(t *testing.T) { bothWays(t, assistantCallSeesARoleChange) }

func assistantCallSeesARoleChange(t *testing.T) {
	n := connected(t, "admin", home())
	const needsAdmin = "builtin languageStatus()"
	before := n.token(t, nil)
	_, err := n.run(t, before, needsAdmin, "")
	require.NoError(t, err)

	n.isAViewer(t, n.user)
	code, header, body := n.post(t, "/mcp", before, "")
	require.Equal(t, http.StatusUnauthorized, code, body)
	require.Equal(t, examplePointer, header.Get("WWW-Authenticate"))

	now := n.token(t, nil)
	refusal := n.refused(t, now, needsAdmin)
	require.Equal(t, memql.CodeCapabilityNotHeld, refusal.Code)
	require.Equal(t, http.StatusForbidden, refusal.Status)
	// It is the role that was refused: the account is still theirs.
	got, err := n.operate(t, now, "whoAsks", nil, "")
	require.NoError(t, err)
	require.Equal(t, works("viewer"), got.Rows[0]["role"])
}

// Where places decide a connection works in the organization's account. In one for a client's
// account, their own included, no call is run and nothing is written.
func TestAConnectionForAClientsAccountDoesNothingWherePlacesDecide(t *testing.T) {
	n := connected(t, "writer", "a2")
	app := n.plugin(t)
	_, err := n.operate(t, n.inAccount(t, primaryAccount), "whoAsks", nil, "")
	require.NoError(t, err)
	ran, written := app.asked.Load(), n.titles(t)
	for _, account := range []string{"a2", "a9"} {
		for _, call := range []string{"builtin whoAsks()", `builtin jotDown(noteId: "n-four", title: "four")`} {
			require.Equal(t, memql.CodeCapabilityNotHeld, n.refused(t, n.inAccount(t, account), call).Code, "%s in %s", call, account)
		}
	}
	require.Equal(t, ran, app.asked.Load(), "a refused call was run")
	require.Equal(t, written, n.titles(t), "a refused call wrote")
}

// A PERSON WHO LEFT THE CONNECTION'S ACCOUNT has no call run for them there,
// nor in another account of theirs.
func TestAssistantCallRefusedAfterLeavingTheAccount(t *testing.T) {
	rolesDecide(t)
	n := connected(t, "writer", "a1", "a2")
	n.note(t, "a1", "one")
	n.note(t, "a2", "two")
	assistant := n.inAccount(t, "a2")
	_, err := n.run(t, assistant, "builtin notesHere()", "")
	require.NoError(t, err)

	n.give(t, n.person(t, "writer"), "a2")
	for _, call := range []string{"builtin notesHere()", "query notesAll()", "builtin whoAsks()"} {
		refusal := n.refused(t, assistant, call)
		require.Equal(t, memql.CodeCapabilityNotHeld, refusal.Code, call)
		require.Equal(t, http.StatusForbidden, refusal.Status, call)
	}
}

// WHOEVER IS OUT CHANGES NOTHING ABOUT WHO MAY DO WHAT THROUGH THEIR ASSISTANT.
//
// The door asks about the connection and its person at each request, and an app may be
// at work on one for a while. So the stream of a call asks as it opens, and the engine
// asks once more where the call changes who may do what: at an operation of its own, and
// at what a builtin writes in the instance's name. The app is told what ended the
// connection, or that the call failed where a builtin of its own was at work by then,
// unless that one asked before it changed anything. Somebody suspended is in no account
// either, which every call asks for.
func TestWhoeverIsOutChangesNothingThroughTheirAssistant(t *testing.T) {
	bothWays(t, whoeverIsOutChangesNothingThroughTheirAssistant)
}

func whoeverIsOutChangesNothingThroughTheirAssistant(t *testing.T) {
	n := connected(t, "admin", home())
	type told struct {
		code   string
		status int
		logged string
	}
	// The change is a role that they make or, where places decide, somebody's name.
	operation, instance, them := "roleCreate", "mutation createRole", ""
	changes := func(name string, rank int) map[string]any {
		return map[string]any{"slug": name, "name": name, "rank": rank, "grants": []any{map[string]any{"verb": "read", "resource": "data"}}}
	}
	isStored := `concept = 'v1:rbac:role' AND payload->>'slug' = ?`
	another, superseded := map[string]any{"role": "developer"}, told{"token_revoked", http.StatusUnauthorized, "token revoked"}
	still := superseded // a developer may do the same, and a member not
	if auth.PlacesDecide() {
		operation, instance, them = "setUserDisplayName", "mutation updateUser", memql.BareShortId(n.person(t, "viewer"))
		changes = func(name string, _ int) map[string]any { return map[string]any{"userId": them, "displayName": name} }
		isStored = `concept = 'v1:identity:user' AND payload->>'displayName' = ?`
		another, still = map[string]any{"place": "member"}, told{memql.CodeCapabilityNotHeld, http.StatusForbidden, "setUserDisplayName"}
	}
	app, made := n.plugin(t), 0
	revoked := told{"session_revoked", http.StatusUnauthorized, "session revoked"}
	for how, out := range map[string]struct {
		happens func(t *testing.T, person, connection string)
		// What the app is told where the call's stream opens after that, and where it
		// was open before.
		opens, open told
	}{
		"somebody who is still in": {happens: func(*testing.T, string, string) {}},
		"somebody suspended": {func(t *testing.T, person, _ string) { n.deactivate(t, person) },
			told{"account_not_active", http.StatusUnauthorized, "account not active"},
			told{memql.CodeCapabilityNotHeld, http.StatusForbidden, "not in the account this connection was made for"}},
		"a connection that ended":  {func(t *testing.T, _, connection string) { n.revoke(t, connection) }, revoked, revoked},
		"somebody of another role": {func(t *testing.T, person, _ string) { n.change(t, person, another) }, superseded, still},
	} {
		inside := told{"Internal", http.StatusInternalServerError, out.opens.logged}
		// runs has a builtin of the app's make this call, once happens was called.
		runs := func(r *http.Request, call string, role map[string]any, as func(context.Context) (context.Context, error), happens func()) error {
			app.acts = func(ctx context.Context) error {
				happens()
				text, err := langparser.RenderCall(call, role)
				if err != nil {
					return err
				}
				if ctx, err = as(ctx); err == nil {
					_, err = app.engine.Execute(ctx, text)
				}
				return err
			}
			_, err := n.calls.Run(r, "acts", nil, "")
			return err
		}
		for when, c := range map[string]struct {
			// makes has the app make this role, and calls happens on the way.
			makes func(t *testing.T, r *http.Request, role map[string]any, happens func()) error
			told  told
		}{
			"before the call": {func(_ *testing.T, r *http.Request, role map[string]any, happens func()) error {
				happens()
				_, err := n.engines.Run(r, operation, role, "")
				return err
			}, out.opens},
			"once the call's stream is open": {func(t *testing.T, r *http.Request, role map[string]any, happens func()) error {
				n.onceOpen(t, happens)
				_, err := n.engines.Run(r, operation, role, "")
				return err
			}, out.open},
			"where a builtin asks first": {func(_ *testing.T, r *http.Request, role map[string]any, happens func()) error {
				return runs(r, "builtin "+operation, role, func(ctx context.Context) (context.Context, error) { return ctx, auth.CredentialStands(ctx) }, happens)
			}, out.opens},
			"while a builtin is at work": {func(_ *testing.T, r *http.Request, role map[string]any, happens func()) error {
				return runs(r, "builtin "+operation, role, func(ctx context.Context) (context.Context, error) { return ctx, nil }, happens)
			}, inside},
			"while one writes for the instance": {func(_ *testing.T, r *http.Request, role map[string]any, happens func()) error {
				delete(role, "grants")
				if them != "" {
					role = map[string]any{"userId": them, "payload": map[string]any{"displayName": role["displayName"]}}
				}
				return runs(r, instance, role, func(ctx context.Context) (context.Context, error) {
					return memql.ContextAsInstance(auth.ContextWithInternalOrigin(ctx), "system:app:"+noteApp)
				}, happens)
			}, inside},
		} {
			t.Run(how+", "+when, func(t *testing.T) {
				made++
				slug, connection := fmt.Sprintf("helpers-%d", made), fmt.Sprintf("c%d", made)
				n.user = n.person(t, "admin")
				n.connect(t, connection, n.user)
				assistant := n.token(t, func(in *identity.AssistantIssueInput) {
					in.SessionId, in.Account, in.AccountName = connection, primaryAccount, "Primary"
				})
				_, err := n.atTheDoor(t, assistant, func(r *http.Request) (QueryResult, error) {
					return QueryResult{}, c.makes(t, r, changes(slug, 50+made),
						func() { out.happens(t, n.user, connection) })
				})
				var stored int
				require.NoError(t, n.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE `+isStored, slug).Scan(n.ctx, &stored))
				if out.opens == (told{}) {
					require.NoError(t, err)
					require.Equal(t, 1, stored)
					return
				}
				require.Zero(t, stored, "the change was made")
				n.requireAnswer(t, err, c.told.code, c.told.status, c.told.logged)
			})
		}
	}
}

// A BUILTIN KNOWS IT ANSWERS AN ASSISTANT, whose, and in which account, and one
// that insists on the person themselves refuses it.
func TestAHandlerSeesTheAssistant(t *testing.T) { bothWays(t, aHandlerSeesTheAssistant) }

func aHandlerSeesTheAssistant(t *testing.T) {
	second := home()
	if !auth.PlacesDecide() {
		second = "a2"
	}
	n := connected(t, "writer", slices.Compact([]string{home(), second})...)
	got, err := n.operate(t, n.inAccount(t, second), "whoAsks", nil, "")
	require.NoError(t, err)
	user := memql.BareShortId(n.user)
	require.Equal(t, []map[string]any{{
		"user": user, "role": works("writer"), "accountIsKnown": true, "account": second, "accountSetBy": auth.SessionAccountConnection,
		"isAssistant": true, "assistant": map[string]any{"UserID": user, "SessionID": "s1", "Label": "helper", "Account": second},
	}}, got.Rows)

	_, err = n.operate(t, n.inAccount(t, second), "personsOwn", nil, "")
	n.requireAnswer(t, err, auth.PersonSessionRequired, http.StatusForbidden, "in their own session")
	own := n.signIn(t, n.cluster, n.user).first
	require.Contains(t, n.ask(t, own, "builtin personsOwn()", "").Rows[0], "personsOwn", "the person themselves")
}

// A REFUSAL SAYS THAT THE CALL CHANGED NOTHING. So what goes wrong once a
// builtin is at work is none, whatever a call of its own was refused for: each
// of these has written a note by then.
func TestWhatGoesWrongInsideABuiltinIsNoRefusal(t *testing.T) {
	bothWays(t, whatGoesWrongInsideABuiltinIsNoRefusal)
}

func whatGoesWrongInsideABuiltinIsNoRefusal(t *testing.T) {
	n := connected(t, "writer", home())
	app, assistant, notes := n.plugin(t), n.token(t, nil), 0
	// fails has the handler write a note, make a call and return what came of
	// it. It is what the handler itself was told.
	fails := func(t *testing.T, call, says string, as func(context.Context) context.Context, returned func(error) error) (brought error) {
		t.Helper()
		notes++
		app.acts = func(ctx context.Context) error {
			if _, err := app.jotDown(ctx, map[string]any{"noteId": fmt.Sprintf("n-%d", notes), "title": t.Name()}, 0); err != nil {
				return err
			}
			_, brought = app.engine.Execute(as(ctx), call)
			return returned(brought)
		}
		_, err := n.operate(t, assistant, "acts", nil, "")
		require.Contains(t, n.titles(t), t.Name(), "the handler was not at work yet")
		n.requireAnswer(t, err, "Internal", http.StatusInternalServerError, says)
		return brought
	}
	itself := func(ctx context.Context) context.Context { return ctx }
	is := func(sentinel error) func(error) bool {
		return func(err error) bool { return errors.Is(err, sentinel) }
	}
	for what, c := range map[string]struct {
		call, says string
		is         func(error) bool
	}{
		"its call names no function":     {"query missing()", "missing", is(memql.ErrFunctionNotFound)},
		"its call lacks an argument":     {"builtin help()", "help()", is(memql.ErrInvalidArgument)},
		"its call is not the person's":   {"builtin ownersOnly()", "ownersOnly", is(memql.ErrCapabilityNotHeld)},
		"its call is the person's alone": {"builtin personsOwn()", "in their own session", auth.IsPersonSessionRequired},
		"its call is refused in a code":  {"builtin refuses()", noSuchNote.Sentence, is(noSuchNote)},
	} {
		for how, returned := range map[string]func(error) error{
			"passed on":      func(err error) error { return err },
			"in other words": func(err error) error { return fmt.Errorf("the rest of it: %w", err) },
			"beside another": func(err error) error { return errors.Join(errors.New("the list was left open"), err) },
		} {
			t.Run(what+", "+how, func(t *testing.T) {
				brought := fails(t, c.call, c.says, itself, returned)
				require.True(t, c.is(brought), "the handler is not told what its call was refused for: %v", brought)
			})
		}
	}
	t.Run("a page it asks for with a cursor that is none", func(t *testing.T) {
		brought := fails(t, "query notesAll()", "cursor is malformed", func(ctx context.Context) context.Context {
			return memql.ContextWithCursor(ctx, "nonsense")
		}, func(err error) error { return err })
		require.ErrorIs(t, brought, memql.ErrCursorMalformed)
	})
	// A call the handler makes as the instance itself is its own as much.
	t.Run("a call in another name", func(t *testing.T) {
		brought := fails(t, "builtin help()", "help()", func(ctx context.Context) context.Context {
			instance, err := memql.ContextAsInstance(ctx, "system:app:"+noteApp)
			require.NoError(t, err)
			return instance
		}, func(err error) error { return err })
		require.ErrorIs(t, brought, memql.ErrInvalidArgument)
	})
}

// A HANDLER THAT REFUSES SAYS SO ITSELF, with an error of the Engine's. The app
// is told which refusal it is, and nothing failed on the node.
func TestAHandlersOwnRefusalIsOne(t *testing.T) { bothWays(t, aHandlersOwnRefusalIsOne) }

func aHandlersOwnRefusalIsOne(t *testing.T) {
	n := connected(t, "writer", home())
	app, assistant := n.plugin(t), n.token(t, nil)
	says := func(err error) func(context.Context) error {
		return func(context.Context) error { return err }
	}
	for name, c := range map[string]struct {
		refuses func(context.Context) error
		code    string
		status  int
		logged  string
	}{
		"an argument":               {says(memql.ErrInvalidArgument), "INVALID_ARGUMENT", http.StatusBadRequest, "invalid argument"},
		"an argument, in its words": {says(fmt.Errorf("%w: a title has eighty letters at most", memql.ErrInvalidArgument)), "INVALID_ARGUMENT", http.StatusBadRequest, "eighty letters"},
		"an argument's kind":        {says(memql.NewStructuredError(memql.ErrorCodeInvalidFieldType, "a title is a text")), "INVALID_ARGUMENT", http.StatusBadRequest, "a title is a text"},
		"the person":                {says(memql.ErrCapabilityNotHeld), memql.CodeCapabilityNotHeld, http.StatusForbidden, "capability_not_held"},
		"the person, in its words":  {says(fmt.Errorf("%w: the account is closed", memql.ErrCapabilityNotHeld)), memql.CodeCapabilityNotHeld, http.StatusForbidden, "the account is closed"},
		"anybody but the person":    {func(ctx context.Context) error { _, err := auth.RequirePersonSession(ctx); return err }, auth.PersonSessionRequired, http.StatusForbidden, "in their own session"},
		"them, in its words": {func(ctx context.Context) error {
			_, err := auth.RequirePersonSession(ctx)
			return fmt.Errorf("closing an account: %w", err)
		}, auth.PersonSessionRequired, http.StatusForbidden, "closing an account"},
		"a code of its own":          {says(noSuchNote), "note_not_found", http.StatusNotFound, "there is no such note"},
		"its own code, in its words": {says(fmt.Errorf("closing a note: %w", noSuchNote)), "note_not_found", http.StatusNotFound, "closing a note"},
		"its own code, for the person": {says(&memql.BuiltinRefusal{Status: int32(codes.PermissionDenied), Code: "note_of_another", Sentence: "the note is not theirs"}),
			"note_of_another", http.StatusForbidden, "the note is not theirs"},
		"its own code, for how things stand": {says(&memql.BuiltinRefusal{Status: int32(codes.FailedPrecondition), Code: "note_closed", Sentence: "the note is closed"}),
			"note_closed", http.StatusBadRequest, "the note is closed"},
		// It takes the refusal for its own, so nobody can tell it from one.
		"the refusal of its own call": {func(ctx context.Context) error {
			_, err := app.engine.Execute(ctx, "builtin refuses()")
			var refusal *memql.BuiltinRefusal
			if !errors.As(err, &refusal) {
				return err
			}
			return refusal
		}, "note_not_found", http.StatusNotFound, "there is no such note"},
		"what its own call refused": {func(ctx context.Context) error {
			_, err := app.engine.Execute(ctx, "builtin ownersOnly()")
			return fmt.Errorf("%w: %v", memql.ErrInvalidArgument, err)
		}, "INVALID_ARGUMENT", http.StatusBadRequest, "ownersOnly"},
		"beside what its own call did": {func(ctx context.Context) error {
			_, err := app.engine.Execute(ctx, "builtin ownersOnly()")
			return errors.Join(memql.ErrInvalidArgument, err)
		}, "INVALID_ARGUMENT", http.StatusBadRequest, "ownersOnly"},
	} {
		t.Run(name, func(t *testing.T) {
			app.acts = c.refuses
			_, err := n.operate(t, assistant, "acts", nil, "")
			n.requireAnswer(t, err, c.code, c.status, c.logged)
		})
	}
}

// A DOOR RUNS THE OPERATIONS IT NAMED WHEN THE NODE STARTED, AND NO OTHER.
// These of the Engine's own go by the person's role and do not ask who is
// calling: an admin's assistant has them run once an app has named them, and
// not before.
func TestADoorRunsOnlyWhatItNamed(t *testing.T) { bothWays(t, aDoorRunsOnlyWhatItNamed) }

func aDoorRunsOnlyWhatItNamed(t *testing.T) {
	n := connected(t, "admin", home())
	other := memql.BareShortId(n.person(t, "viewer"))
	assistant, own, engines := n.token(t, nil), n.calls, n.engines
	for operation, c := range map[string]struct {
		args   map[string]any
		leaves string // the row it writes
	}{
		"roleCreate": {map[string]any{"slug": "helpers", "name": "Helpers", "rank": 60, "grants": []any{map[string]any{"verb": "read", "resource": "data"}}},
			`concept = 'v1:rbac:role' AND payload->>'slug' = 'helpers'`},
		"grantSet": {map[string]any{"subjectKind": "user", "subjectId": other, "verb": "read", "resourceType": "data", "effect": "deny"},
			`concept = 'v1:rbac:grant' AND payload->>'subjectId' = '` + other + `'`},
		"setUserDisplayName": {map[string]any{"userId": other, "displayName": "Renamed"},
			`concept = 'v1:identity:user' AND payload->>'displayName' = 'Renamed'`},
	} {
		if auth.PlacesDecide() && operation != "setUserDisplayName" {
			continue // no role is made there, and no grant given
		}
		written := func() (rows int) {
			t.Helper()
			require.NoError(t, n.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE `+c.leaves).Scan(n.ctx, &rows))
			return rows
		}
		n.calls = own
		_, err := n.operate(t, assistant, operation, c.args, "")
		requireAppsMistake(t, err, operation)
		require.Zero(t, written(), operation)

		n.calls = engines
		_, err = n.operate(t, assistant, operation, c.args, "")
		require.NoError(t, err, operation)
		require.NotZero(t, written(), operation)
	}
}

// requireAppsMistake is that Run took the call for a mistake of the app's,
// which is no refusal of it, and says what it is about.
func requireAppsMistake(t *testing.T, err error, about ...string) {
	t.Helper()
	require.Error(t, err)
	var refusal *QueryRefusal
	require.False(t, errors.As(err, &refusal), "the call was sent: %v", err)
	for _, what := range about {
		require.ErrorContains(t, err, fmt.Sprintf("%q", what))
	}
}

// WHAT A DOOR CANNOT RUN IS REFUSED WHILE THE NODE STARTS, by the name the app
// gave it: here every definition is loaded. So is a list with no operation in
// it, or with one twice. Everything of the Engine's own that a door can run is
// taken, by either of its names.
func TestCallerQueryTakesOnlyWhatADoorCanRun(t *testing.T) {
	type answer struct {
		calls *CallerQuery
		err   error
	}
	cases := map[string]struct {
		operations []string
		says       string
	}{
		"no operation":                {nil, "the builtins and queries"},
		"one with no name":            {[]string{"whoAsks", ""}, "name is required"},
		"one twice":                   {[]string{"whoAsks", "notesAll", "whoAsks"}, `"whoAsks" is named twice`},
		"one twice, the longer way":   {[]string{"whoAsks", noteApp + ".whoAsks"}, `"doornotes.whoAsks" is named twice`},
		"one there is not":            {[]string{"whoAsks", "nothingOfTheKind"}, `"nothingOfTheKind" not found`},
		"a blank before its name":     {[]string{" whoAsks"}, `" whoAsks" not found`},
		"a line break after its name": {[]string{"whoAsks\n"}, `"whoAsks\n" not found`},
		"its name in other letters":   {[]string{"whoasks"}, `"whoasks" not found`},
		"the word before its name":    {[]string{"builtin whoAsks"}, `"builtin whoAsks" not found`},
		"a call of it":                {[]string{"whoAsks()"}, `"whoAsks()" not found`},
		"what is no function":         {[]string{"noteFull"}, `"noteFull" not found`},
		"a mutation":                  {[]string{"writeNote"}, `"writeNote" is a mutation`},
		"a logic":                     {[]string{"keepNote"}, `"keepNote" is a logic`},
		"one with a mutation's name":  {[]string{"mutationsHeard"}, `a call of "mutationsHeard" does not reach it: it counts as a write`},
		"one that is server-only":     {[]string{"notesOfAll"}, `"notesOfAll" is server-only`},
		"one that is switched off":    {[]string{"retired"}, `"retired" is disabled`},
		"a query that is so":          {[]string{"notesRetired"}, `"notesRetired" is disabled`},
		"one no call can give what it needs": {[]string{"configured"}, `"configured" needs the argument "config", which no call can give it: ` +
			`the language keeps that name for itself: parse error at line 1, column 20: call configured(...): "config" is a reserved engine name`},
	}
	got, taken := map[string]answer{}, map[string]error{}
	n := startNotesNode(t, func(w *Wiring) {
		for name, c := range cases {
			calls, err := w.CallerQuery(c.operations...)
			got[name] = answer{calls, err}
		}
		w.app.engine.Functions().Range(func(name string, fn *memql.Function) bool {
			if (fn.IsBuiltin() || fn.FunctionKind == "query") && fn.Enabled && !fn.ServerOnly && !strings.HasPrefix(name, noteApp+".") {
				for _, spelled := range []string{name, fn.Name} {
					_, taken[spelled] = w.CallerQuery(spelled)
				}
			}
			return true
		})
		_, err := w.CallerQuery("doneElsewhere", "whoAsks")
		require.NoError(t, err)
	})
	require.Greater(t, len(taken), 250)
	for name, err := range taken {
		require.NoError(t, err, name)
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, got[name].err, c.says)
			require.Nil(t, got[name].calls)
			checked := CheckDoorOperations(n.app.engine, c.operations...)
			require.Error(t, checked)
			require.EqualError(t, got[name].err, "app doornotes: CallerQuery: "+checked.Error())
		})
	}

	// A plug-in may be left out of a program on purpose, or opt out, and the
	// node starts all the same. Its log says which operation does nothing.
	lines := n.log.linesWith("operation=doneElsewhere")
	require.Len(t, lines, 1)
	for _, says := range []string{"level=WARN ", "app=" + noteApp, "plugin=elsewhere"} {
		require.Contains(t, lines[0], says)
	}
	require.Empty(t, n.log.linesWith("operation=whoAsks"), "a warning about a builtin whose plug-in is at work")

	// What a call is read as is compared with what was meant, by its kind, its
	// name and its arguments. No name that the language has today makes another
	// call of one, so these stand in for it.
	for name, c := range map[string]struct {
		call string
		args map[string]any
	}{
		"another kind":    {"hears", nil},
		"another name":    {"builtin  hears", nil},
		"other arguments": {"builtin hears", map[string]any{"any: null, text": nil}},
	} {
		err := reaches(n.app.engine, doorOperation{call: c.call, builtin: true}, c.args)
		require.EqualError(t, err, "the language keeps that name for itself", name)
	}
}

// AN APP'S OWN TEST CAN MAKE THAT CHECK, with an engine that has the definitions
// and no node around it. None of the plug-ins that do the work of its builtins is
// there, and that is no error: a program may be without one on purpose.
func TestCheckDoorOperationsNeedsNoNode(t *testing.T) {
	engine, _ := testEngineAndDB(t)
	require.Nil(t, engine.IntegrationByName("identity"))
	require.NoError(t, CheckDoorOperations(engine, "currentUser", "revokeUserSession"))
	require.EqualError(t, CheckDoorOperations(engine, "currentUser", "createUser"), `"createUser" is a mutation, and a door runs builtins and queries`)

	// What an app's test changes of a definition counts at once.
	fn, err := engine.Functions().Get("currentUser")
	require.NoError(t, err)
	fn.Enabled = false
	require.NoError(t, engine.Functions().Upsert(fn))
	require.EqualError(t, CheckDoorOperations(engine, "revokeUserSession", "currentUser"), `"currentUser" is disabled`)
}

// THE NODE STARTS ONLY WITH OPERATIONS THAT THEIR CALLS REACH. The language has
// names of its own, and where an app has given one of them to a builtin or a
// query, a call of that name is the language's: it fails, or it is answered and
// the app's builtin was never asked. The longer name helps with most of them,
// and not with all. So each of these names is taken if its calls arrive, with an
// argument and without, and refused if one of them does not.
func TestTheNodeStartsOnlyWithOperationsTheirCallsReach(t *testing.T) {
	// The language's two others, case and default, are no name a definition can have.
	names := slices.Concat(langparser.CallableBuiltins, langparser.CallableAccessors, langparser.CallableDirectives,
		langparser.CallableRelationshipWrappers, langparser.CallableRetiredNames, strings.Fields(`
			shortId addDuration asOf parentOf
			single any all sum min max avg orderBy orderByDesc take skip distinct groupBy reduce empty
			args config trace latest null insert query builtin`))
	slices.Sort(names)
	names = slices.Compact(names)
	for kind, c := range map[string]struct {
		definition string
		// arrived is whether the operation of this name was asked, and answered.
		arrived func(n *notesNode, name string, rows []map[string]any) bool
	}{
		"builtin": {`
/// Hear what it is given.
@executor("integration.doornotes.hears")
@description("Hear what it is given.")
builtin NAME {
  text  string
}
`, func(n *notesNode, _ string, _ []map[string]any) bool {
			select {
			case <-n.plugin(t).heard:
				return true
			default:
				return false
			}
		}},
		"query": {`
/// The note that is called like this query.
query note NAME {
  args {
    text  string
  }
  filter  row => row.title == "NAME" && (args.text == nil || row.accountId != args.text)
  shape   noteFull
}
`, func(_ *notesNode, name string, rows []map[string]any) bool {
			return len(rows) == 1 && rows[0]["title"] == name
		}},
	} {
		t.Run(kind, func(t *testing.T) {
			var definitions strings.Builder
			for _, name := range names {
				definitions.WriteString(strings.ReplaceAll(c.definition, "NAME", name))
			}
			alsoDefine(t, definitions.String())
			started := map[string]error{}
			n := startNotesNode(t, func(w *Wiring) {
				for _, name := range names {
					for _, spelled := range []string{name, noteApp + "." + name} {
						_, started[spelled] = w.CallerQuery(spelled)
					}
				}
			})
			asTheApp, err := memql.ContextAsInstance(n.ctx, "system:app:"+noteApp)
			require.NoError(t, err)
			for _, name := range names {
				n.note(t, home(), name)
			}
			for spelled, refused := range started {
				arrives := true
				for _, args := range []map[string]any{nil, {"text": "x"}} {
					call, err := langparser.RenderCall(kind+" "+spelled, args)
					require.NoError(t, err)
					var rows []map[string]any
					if answer, err := n.app.engine.Execute(asTheApp, call); err == nil {
						rows = memql.MaterializeRows(answer)
					}
					arrives = c.arrived(n, spelled[strings.LastIndex(spelled, ".")+1:], rows) && arrives
				}
				require.Equal(t, arrives, refused == nil, "%s: its calls arrive: %v, and when the node started: %v", spelled, arrives, refused)
				if refused != nil {
					require.ErrorContains(t, refused, fmt.Sprintf("app doornotes: CallerQuery: a call of %q does not reach it: ", spelled))
				}
			}
			for spelled, taken := range map[string]bool{
				"concat": false, noteApp + ".concat": true, "event": false, noteApp + ".event": true, "args": true,
				"count": false, noteApp + ".count": false, "shape": false, noteApp + ".shape": false,
			} {
				require.Equal(t, taken, started[spelled] == nil, spelled)
			}
		})
	}
}

// WHAT AN APP GETS WRONG IS TOLD TO THE APP: which operation and which argument,
// and never a value, which may be a person's. Nothing is sent.
func TestRunSendsNothingForAMistakeOfTheApps(t *testing.T) {
	n := connected(t, "writer", home())
	assistant, asked := n.token(t, nil), n.sendsToNobody(t)
	const value = "what the person wrote"
	itself := map[string]any{}
	itself[value] = itself
	cursors := map[string]string{"a cursor for a builtin": value, "a cursor of blanks for one": "  "}
	for name, c := range map[string]struct {
		operation string
		args      map[string]any
		about     []string
	}{
		"an operation it did not name":         {"roleCreate", nil, []string{"roleCreate"}},
		"a blank before its name":              {" whoAsks", nil, []string{" whoAsks"}},
		"a line break after its name":          {"whoAsks\n", nil, []string{"whoAsks\n"}},
		"its name in other letters":            {"whoasks", nil, []string{"whoasks"}},
		"the word before its name":             {"builtin whoAsks", nil, []string{"builtin whoAsks"}},
		"a call of it":                         {"whoAsks()", nil, []string{"whoAsks()"}},
		"its name the longer way":              {noteApp + ".whoAsks", nil, []string{noteApp + ".whoAsks"}},
		"its name the shorter way":             {"notesHere", nil, []string{"notesHere"}},
		"no name":                              {"", nil, []string{""}},
		"an argument a builtin does not take":  {"jotDown", map[string]any{"noteId": "n-1", "title": value, "colour": value}, []string{"jotDown", "colour"}},
		"one a query does not take":            {"notesOf", map[string]any{"account": home(), "title": value}, []string{"notesOf", "title"}},
		"one for a builtin that takes none":    {"whoAsks", map[string]any{"title": value}, []string{"whoAsks", "title"}},
		"one for a query that takes none":      {"notesAll", map[string]any{"title": value}, []string{"notesAll", "title"}},
		"an argument's name in other letters":  {"jotDown", map[string]any{"noteId": "n-1", "Title": value}, []string{"jotDown", "Title"}},
		"a name that holds other arguments":    {"jotDown", map[string]any{`noteId: "n-1", title: "t", x`: value}, []string{"jotDown", `noteId: "n-1", title: "t", x`}},
		"an argument no call can give":         {"hears", map[string]any{"text": value, "trace": value}, []string{"hears", "trace"}},
		"one such with no value":               {"hears", map[string]any{"text": value, "trace": nil}, []string{"hears", "trace"}},
		"an argument a builtin needs left out": {"jotDown", map[string]any{"noteId": "n-1"}, []string{"jotDown", "title"}},
		"one a query needs left out":           {"notesOf", nil, []string{"notesOf", "account"}},
		"one it needs with no value":           {"jotDown", map[string]any{"noteId": "n-1", "title": nil}, []string{"jotDown", "title"}},
		"one it needs as a pointer to nothing": {"jotDown", map[string]any{"noteId": "n-1", "title": (*string)(nil)}, []string{"jotDown", "title"}},
		"a channel":                            {"hears", map[string]any{"text": value, "any": make(chan string)}, []string{"hears", "any"}},
		"a number JSON has not":                {"hears", map[string]any{"text": value, "any": math.NaN()}, []string{"hears", "any"}},
		"a number that is none":                {"hears", map[string]any{"text": value, "any": json.Number(value)}, []string{"hears", "any"}},
		"an object that holds itself":          {"hears", map[string]any{"text": value, "object": itself}, []string{"hears", "object"}},
		"a text that is not UTF-8":             {"hears", map[string]any{"text": value + "\xff"}, []string{"hears", "text"}},
		"one such in a list":                   {"hears", map[string]any{"text": value, "list": []string{value + "\xff"}}, []string{"hears", "list"}},
		"one such as an object's key":          {"hears", map[string]any{"text": value, "object": map[string]any{"in": []any{map[string]any{value + "\xff": 1}}}}, []string{"hears", "object"}},
		"one such in raw JSON":                 {"hears", map[string]any{"text": value, "any": json.RawMessage(`"` + value + "\xff\"")}, []string{"hears", "any"}},
		"a value that writes such a text":      {"hears", map[string]any{"text": value, "any": notUTF8{}}, []string{"hears", "any"}},
		"a cursor for a builtin":               {"whoAsks", nil, []string{"whoAsks"}},
		"a cursor of blanks for one":           {"whoAsks", nil, []string{"whoAsks"}},
	} {
		t.Run(name, func(t *testing.T) {
			asked.Store(0)
			_, err := n.operate(t, assistant, c.operation, c.args, cursors[name])
			requireAppsMistake(t, err, c.about...)
			require.NotContains(t, err.Error(), value)
			require.Zero(t, asked.Load(), "something was sent")
		})
	}
	// An argument it does declare is not said to be none of its own.
	_, err := n.operate(t, assistant, "hears", map[string]any{"text": value, "trace": value}, "")
	require.ErrorContains(t, err, `no call can give the operation "hears" its argument "trace", so it is not run: the language keeps that name for itself`)
	// With nothing wrong it is written as a person would write it, and sent for.
	for _, c := range []struct {
		operation string
		args      map[string]any
		call      string
	}{
		{"jotDown", map[string]any{"title": value, "noteId": "n-1"}, `builtin jotDown(noteId: "n-1", title: "what the person wrote")`},
		{"notesOf", map[string]any{"account": home()}, fmt.Sprintf("query notesOf(account: %q)", home())},
	} {
		call, err := n.calls.callOf(c.operation, c.args)
		require.NoError(t, err)
		require.Equal(t, c.call, call)
	}
	_, err = n.operate(t, assistant, "jotDown", map[string]any{"noteId": "n-1", "title": value}, "")
	var refusal *QueryRefusal
	require.ErrorAs(t, err, &refusal)
	require.NotZero(t, asked.Load())
}

// notUTF8 is a value that writes itself, and as a text that is not UTF-8.
type notUTF8 struct{}

func (notUTF8) MarshalJSON() ([]byte, error) { return []byte("\"\xff\""), nil }

// A VALUE ARRIVES IN THE HANDLER AS IT WAS GIVEN, whatever it holds. Nothing in
// it ends the call, begins another, or is worked out: not a quote, a bracket, a
// line break or a zero byte, and not what reads like a part of the language.
func TestAValueArrivesAsItWasGiven(t *testing.T) { bothWays(t, aValueArrivesAsItWasGiven) }

func aValueArrivesAsItWasGiven(t *testing.T) {
	n := connected(t, "writer", home())
	assistant, app := n.token(t, nil), n.plugin(t)
	arrives := func(args map[string]any) {
		t.Helper()
		_, err := n.operate(t, assistant, "hears", args, "")
		require.NoError(t, err, "%q", args)
		select {
		case heard := <-app.heard:
			require.Equal(t, args, heard)
		default:
			require.Fail(t, "the handler was not asked", "%q", args)
		}
	}
	everywhere := func(next func() string) map[string]any {
		var list []any
		for range 9 {
			list = append(list, next())
		}
		return map[string]any{
			"text": next(), "list": list, "object": map[string]any{next(): next()},
			"any": []any{map[string]any{next(): []any{next()}}, next()},
		}
	}
	parts := []string{
		`"`, `\`, `'`, "`", "(", ")", "[", "]", "{", "}", ",", ":", ";", "//", "/*", "*/", "&&", "||", "??", "$", "@", "%", "<", "&", " ", "\t", "\n", "\r", "\r\n",
		"\x00", "\x1f", "\x7f", "\u0085", "\u2028", "\ufeff", "\ufffd", "e\u0301", "\U0001f600", `\u0000`, `\n`, `\"`, `")`, `")) builtin whoAsks(`, `", text: "`,
		`"); mutation writeNote(noteId: "n-1", title: "x"); //`, `" && query notesAll() && "`, `shape(x) in (x) @latest x := x,`, "args.text", "$args.text", "$text", "actor.userId", "now", "null", "true", "7", "1e3",
		"v1:accounts:account:a1", "2026-12-22T10:00:00Z", "query notesAll()", `var("HOME")`, "${text}", "{{text}}", "text",
	}
	for _, part := range append([]string{""}, parts...) {
		arrives(everywhere(func() string { return part }))
	}
	// The same ones, and characters of every kind, put together at random.
	random := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		arrives(everywhere(func() string {
			var b strings.Builder
			for range random.IntN(12) {
				if random.IntN(3) == 0 {
					b.WriteRune(rune(random.IntN(unicode.MaxRune + 1)))
				} else {
					b.WriteString(parts[random.IntN(len(parts))])
				}
			}
			return b.String()
		}))
	}
	arrives(map[string]any{"text": "x", "any": []any{nil, true, false, int64(-7), 7.5, []any{}, map[string]any{"": map[string]any{}}}})

	require.Empty(t, n.titles(t), "a value wrote")
	require.Zero(t, app.asked.Load(), "a value had another call run")
}

// ONLY A REQUEST THE DOOR LET IN HAS A CALL RUN, with the credential the door
// took from it. For any other nothing is sent, and for one that carries a
// credential again neither, whosever it is.
func TestRunNeedsADoorRequest(t *testing.T) {
	n := connected(t, "writer", home())
	own, assistant := n.signIn(t, n.cluster, n.user).first, n.token(t, nil)
	n.connect(t, "s2", n.user)
	another := n.token(t, func(in *identity.AssistantIssueInput) { in.SessionId = "s2" })

	asked := n.sendsToNobody(t)
	runs := func(r *http.Request) error {
		_, err := n.calls.Run(r, "whoAsks", nil, "")
		return err
	}
	byHand := func(ctx context.Context, token string) *http.Request {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, exampleDoor, nil)
		require.NoError(t, err)
		if token != "" {
			carryInHeader(r, token)
		}
		return r
	}
	for _, c := range []struct {
		name        string
		path, token string // the request that comes in
		run         func(r *http.Request) error
	}{
		{"no request", "/mcp", assistant, func(*http.Request) error { return runs(nil) }},
		{"one that never came in", "/mcp", assistant, func(*http.Request) error { return runs(byHand(n.ctx, assistant)) }},
		{"a person's, at the app's other route", "/notes", own, runs},
		{"a person's, with an assistant's credential put in", "/notes", own, func(r *http.Request) error {
			carryInHeader(r, assistant)
			return runs(r)
		}},
		{"another assistant's credential put in", "/mcp", assistant, func(r *http.Request) error {
			carryInHeader(r, another)
			return runs(r)
		}},
		{"a person's credential put in", "/mcp", assistant, func(r *http.Request) error {
			carryInHeader(r, own)
			return runs(r)
		}},
		{"its own credential put in again", "/mcp", assistant, func(r *http.Request) error {
			carryInHeader(r, assistant)
			return runs(r)
		}},
		{"an empty one put in", "/mcp", assistant, func(r *http.Request) error {
			r.Header.Set("Authorization", "")
			return runs(r)
		}},
		{"another request in the first one's context", "/mcp", assistant, func(r *http.Request) error { return runs(byHand(r.Context(), another)) }},
		{"one the door did not check", "/mcp", assistant, func(*http.Request) (err error) {
			outside := byHand(n.ctx, assistant)
			keepCredential(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { err = runs(r) })).ServeHTTP(nil, outside)
			require.NotEmpty(t, outside.Header.Get("Authorization"), "the header was taken out of the request around the handler too")
			return err
		}},
		{"an assistant's at a route that is no door", "/mcp", assistant, func(r *http.Request) error {
			who, _ := verifier.VerifiedFromContext(r.Context())
			return runs(byHand(verifier.AttachToContext(n.ctx, who), assistant))
		}},
		{"the same with no credential", "/mcp", assistant, func(r *http.Request) error {
			who, _ := verifier.VerifiedFromContext(r.Context())
			return runs(byHand(verifier.AttachToContext(n.ctx, who), ""))
		}},
	} {
		err := errors.New("the request did not come to the app")
		reached := false
		n.handle = func(_ http.ResponseWriter, r *http.Request) { reached, err = true, c.run(r) }
		code, _, body := n.post(t, c.path, c.token, "")
		require.Equal(t, http.StatusOK, code, "%s: %s", c.name, body)
		require.True(t, reached, c.name)
		require.Error(t, err, c.name)
		var refusal *QueryRefusal
		require.False(t, errors.As(err, &refusal), "%s: %v", c.name, err)
		for _, token := range []string{own, assistant, another} {
			require.NotContains(t, err.Error(), token, c.name)
		}
	}
	require.Zero(t, asked.Load(), "something was sent")

	// The request itself is sent for, and so is a copy with less time.
	_, err := n.operate(t, assistant, "whoAsks", nil, "")
	var refusal *QueryRefusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, http.StatusServiceUnavailable, refusal.Status)
	require.NotZero(t, asked.Load())
	n.handle = func(_ http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		err = runs(r.Clone(ctx))
	}
	n.post(t, "/mcp", assistant, "")
	refusal = nil
	require.ErrorAs(t, err, &refusal)
}

// WHAT WENT WRONG IS IN THE NODE'S LOG, under the reference the app is given.
// The app is told which kind of failure it was, and nothing else.
func TestAFailureIsARefusalWithItsReference(t *testing.T) {
	bothWays(t, aFailureIsARefusalWithItsReference)
}

func aFailureIsARefusalWithItsReference(t *testing.T) {
	n := connected(t, "writer", home())
	n.plugin(t).acts = func(context.Context) error { return errors.New(readsLikeARefusal) }
	assistant := n.token(t, nil)
	for _, c := range []struct {
		name, call string
		code       string
		status     int
		logged     string // on the line under the reference
	}{
		// These cannot be read as a call there is, so nothing runs.
		{"a function there is not", "query nothingOfTheKind()", "UNKNOWN_FUNCTION", http.StatusBadRequest, "nothingOfTheKind"},
		{"a value of another kind", "query notesOf(account: 7)", "INVALID_ARGUMENT", http.StatusBadRequest, "expected string, got number"},
		{"an argument a query lacks", "query notesOf()", "INVALID_ARGUMENT", http.StatusBadRequest, "is missing"},
		{"half a call", "query notesAll(", "INVALID_ARGUMENT", http.StatusBadRequest, "parse error"},
		// A builtin judges what it is given itself.
		{"an argument a builtin lacks", "builtin help()", "INVALID_ARGUMENT", http.StatusBadRequest, "help"},
		{"what the role does not hold", "builtin ownersOnly()", memql.CodeCapabilityNotHeld, http.StatusForbidden, "ownersOnly"},
		{"a handler that fails", "builtin breaks()", "Internal", http.StatusInternalServerError, breaksWith},
		{"one that fails in the words of a refusal", "builtin acts()", "Internal", http.StatusInternalServerError, readsLikeARefusal},
		{"one there is not in this program", "builtin doneElsewhere()", "Internal", http.StatusInternalServerError, "integration.elsewhere.does"},
	} {
		t.Run(c.name, func(t *testing.T) { n.requireAnswer(t, n.refused(t, assistant, c.call), c.code, c.status, c.logged) })
	}
	// The app cannot write half a call. It can give a value of another kind, and
	// a cursor that an assistant made up or kept from another query.
	_, err := n.operate(t, assistant, "notesOf", map[string]any{"account": 7}, "")
	n.requireAnswer(t, err, "INVALID_ARGUMENT", http.StatusBadRequest, "expected string, got number")
	for _, title := range []string{"one", "three", "two"} {
		n.note(t, home(), title)
	}
	page, err := n.operate(t, assistant, "notesAll", nil, "")
	require.NoError(t, err)
	require.NotEmpty(t, page.Cursor)
	_, err = n.operate(t, assistant, "notesBackwards", nil, page.Cursor)
	n.requireAnswer(t, err, "INVALID_ARGUMENT", http.StatusBadRequest, "does not match the query sort order")
	_, err = n.operate(t, assistant, "notesAll", nil, "nonsense")
	n.requireAnswer(t, err, "INVALID_ARGUMENT", http.StatusBadRequest, "cursor is malformed")
}

// requireAnswer is that the app was told this code and status and nothing else,
// and that one line of the node's log has what went wrong under the reference:
// a failure of the node's where the status says so, and else a refusal.
func (n *notesNode) requireAnswer(t *testing.T, err error, code string, status int, logged string) {
	t.Helper()
	var refusal *QueryRefusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, code, refusal.Code)
	require.Equal(t, status, refusal.Status)
	require.Contains(t, refusal.Error(), refusal.Reference)
	require.NotContains(t, strings.ReplaceAll(refusal.Error(), code, ""), logged)
	lines := n.log.linesWith(refusal.Reference)
	require.Len(t, lines, 1, "the lines under the reference")
	require.Contains(t, lines[0], logged)
	level := "level=INFO "
	if status >= http.StatusInternalServerError {
		level = "level=ERROR "
	}
	require.Contains(t, lines[0], level)
}

// A CALL ENDS WITH THE REQUEST IT IS RUN FOR, and leaves no stream open,
// whatever came of it.
func TestACallEndsWithItsRequest(t *testing.T) { bothWays(t, aCallEndsWithItsRequest) }

func aCallEndsWithItsRequest(t *testing.T) {
	n := connected(t, "writer", home())
	for _, title := range []string{"one", "three", "two"} {
		n.note(t, home(), title)
	}
	assistant, app := n.token(t, nil), n.plugin(t)
	open := server.ActiveStreams()
	closed := func(after string) {
		t.Helper()
		require.Eventually(t, func() bool { return server.ActiveStreams() == open }, 10*time.Second, 5*time.Millisecond, "a stream is open after %s", after)
	}
	soon := func(c <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(20 * time.Second):
			t.Fatal(what)
		}
	}

	got, err := n.operate(t, assistant, "notesAll", nil, "")
	require.NoError(t, err)
	require.True(t, got.HasMore)
	closed("an answer with more pages")
	_, err = n.operate(t, assistant, "breaks", nil, "")
	var refusal *QueryRefusal
	require.ErrorAs(t, err, &refusal)
	closed("a refusal")

	// The client hangs up while the call runs.
	over := make(chan error, 1)
	n.handle = func(_ http.ResponseWriter, r *http.Request) {
		_, err := n.calls.Run(r, "waits", nil, "")
		over <- err
	}
	ctx, hangUp := context.WithCancel(n.ctx)
	defer hangUp()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+n.app.httpServer.Address()+"/mcp", nil)
	require.NoError(t, err)
	req.Host = "api.example.test"
	carryInHeader(req, assistant)
	go func() {
		if resp, err := n.client.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	soon(app.began, "the call did not start")
	hangUp()
	select {
	case err = <-over:
	case <-time.After(20 * time.Second):
		t.Fatal("the call went on after its client had gone")
	}
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, errors.As(err, &refusal), "%v", err)
	soon(app.ended, "the builtin went on after its client had gone")
	closed("a client that hung up")

	// The app gave the call less time than it took.
	n.handle = func(_ http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
		defer cancel()
		_, err = n.calls.Run(r.WithContext(ctx), "waits", nil, "")
	}
	code, _, body := n.post(t, "/mcp", assistant, "")
	require.Equal(t, http.StatusOK, code, body)
	soon(app.began, "the call did not start")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, errors.As(err, &refusal), "%v", err)
	soon(app.ended, "the builtin went on after its time")
	closed("a call that ran out of time")
}

// THE APP NEVER SEES THE ASSISTANT'S TOKEN: not on the request its door is
// given, nor on the context its builtins are, however either is printed, and
// not in an answer, in an error or on the node's log.
func TestTheAppNeverSeesTheAssistantsToken(t *testing.T) {
	bothWays(t, theAppNeverSeesTheAssistantsToken)
}

func theAppNeverSeesTheAssistantsToken(t *testing.T) {
	n := connected(t, "writer", home())
	app, assistant := n.plugin(t), n.token(t, nil)
	var seen []string
	sees := func(things ...any) {
		for _, thing := range things {
			seen = append(seen, fmt.Sprintf("%v %+v %#v", thing, thing, thing))
		}
	}
	app.acts = func(ctx context.Context) error {
		sent, there := metadata.FromIncomingContext(ctx)
		require.True(t, there, "a handler no longer sees what came with its stream")
		sees(ctx, sent, metadata.ValueFromIncomingContext(ctx, "authorization"))
		// gRPC puts its own stream there too, which has a context of its own.
		under := grpc.ServerTransportStreamFromContext(ctx)
		require.NotNil(t, under)
		if stream, ok := under.(interface{ Context() context.Context }); ok {
			sent, _ = metadata.FromIncomingContext(stream.Context())
		}
		sees(under, sent)
		return errors.New(breaksWith)
	}
	n.handle = func(w http.ResponseWriter, r *http.Request) {
		request, err := httputil.DumpRequest(r, true)
		require.NoError(t, err)
		require.Contains(t, string(request), "Accept-Encoding", "the request lost more than its credential")
		sees(r, r.Header, r.URL, r.Context(), w, w.Header(), string(request))
		for _, operation := range []string{"whoAsks", "acts", "nothingOfTheKind"} {
			answer, err := n.calls.Run(r, operation, nil, "")
			sees(answer, err)
		}
		carryInHeader(r, "another")
		_, err = n.calls.Run(r, "whoAsks", nil, "")
		require.Error(t, err)
		sees(err)
	}
	code, _, body := n.post(t, "/mcp", assistant, "")
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, seen, 7+3*2+1+5)

	secret := assistant[strings.LastIndex(assistant, ".")+1:]
	for _, text := range seen {
		require.NotContains(t, text, secret)
	}
	require.Empty(t, n.log.linesWith(secret))
}

// CALLS ARE RUN BEHIND A DOOR, so an app asks for them on the node that has
// one, while the node is being wired.
func TestCallerQueryIsForANodeWithADoor(t *testing.T) {
	for name, c := range map[string]struct {
		w    func() *Wiring
		says string
	}{
		"an app's own node": {func() *Wiring { _, w := wiringOn(t, "notices"); return w }, "the API node"},
		"no door":           {func() *Wiring { _, w := apiNodeWithDoor(t, ""); return w }, assistantDoorSetting + " is not set"},
		"no authentication": {func() *Wiring {
			a, w := wiringOn(t, node.NodeTypeBFF)
			a.authDisabled = true
			return w
		}, "authentication is switched off"},
		"a wiring that returned": {func() *Wiring {
			_, w := apiNodeWithDoor(t, exampleDoor)
			w.done = true
			return w
		}, "after its wiring returned"},
		"a node whose routes are fixed": {func() *Wiring {
			a, w := apiNodeWithDoor(t, exampleDoor)
			a.surfaceSealed = true
			return w
		}, "fixed when its HTTP server was built"},
	} {
		calls, err := c.w().CallerQuery("noticesOpen")
		require.ErrorContains(t, err, c.says, name)
		require.ErrorContains(t, err, "app notices:", name)
		require.Nil(t, calls, name)
	}
}

// A BUILTIN'S ROWS ARE WHAT IT ANSWERED, without the nodes they travel in and
// in the order it gave them.
func TestABuiltinsRowsAreItsPayloads(t *testing.T) {
	node := func(at string, payload any) map[string]any {
		return map[string]any{"id": "x", "concept": "integration:notices", "createdAt": "2026-12-22T10:00:00" + at + "Z", "payload": payload}
	}
	row := func(n float64) map[string]any { return map[string]any{"n": n} }
	for name, c := range map[string]struct{ data, rows []map[string]any }{
		"no answer": {nil, nil},
		"no rows":   {[]map[string]any{{}}, nil},
		// The first has the latest stamp, by as little as a nanosecond, whatever its id.
		"several": {
			[]map[string]any{{"a": node(".000000002", row(2)), "b": node(".000000001", row(3)), "c": node(".000000003", row(1))}},
			[]map[string]any{row(1), row(2), row(3)},
		},
		"several of one moment": {
			[]map[string]any{{"b": node("", row(2)), "c": node("", row(3)), "a": node("", row(1))}},
			[]map[string]any{row(1), row(2), row(3)},
		},
		"payloads that are no objects": {
			[]map[string]any{{"a": node("", 7.0), "b": node("", nil)}},
			[]map[string]any{{"value": 7.0}, {"value": nil}},
		},
	} {
		require.Equal(t, c.rows, payloads(c.data), name)
	}
}
