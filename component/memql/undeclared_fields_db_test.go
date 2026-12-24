package memql

// undeclared_fields_db_test.go -- a row outlives the declaration it was stored under.
// A write leaves alone what the row holds, its concept does not declare and the write
// does not name, in the row, in a block of it and in a block it merges into
// (undeclared_fields.go). It needs a database.

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/provenance"
)

// changesBook is a mutation of a book's one field, by the annotation how.
func changesBook(name, field, kind, how string) string {
	return "\n/// Change the " + field + " of a book.\n" + how + "\nmutation book " + name + " {\n  args {\n    bookId string!\n    " + field + " " + kind + "!\n  }\n" +
		"  update {\n    accept { " + field + " }\n    stamp { id: args.bookId }\n  }\n}\n"
}

// decoded is a payload as a stored one is read.
func decoded(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	return out
}

func TestAWriteLeavesAloneWhatItsConceptDoesNotDeclare(t *testing.T) {
	// The process keeps the schema that a row is checked by under the concept's id, so
	// this book has an id that no other test writes.
	const domain, book = "bindery", "v1:bindery:book"
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	program := libraryBundle()
	program["concepts.memql"] = `/// A book, which its keeper alone reads.
@rowAuthz(owner="keeperId")
@belongsTo(cluster)
concept book {
  keeperId string @serverSet
  title    string!
  notes    []string
  tags     []string
  place    { room string  row int }
  cover    { colour string  spine { width int } }
  slips    []object @open { seen { by string } }
}
`
	program["mutations.memql"] += changesBook("retitleBook", "title", "string", "") +
		changesBook("noteInBook", "notes", "[]string", `@appendFields("notes")`) +
		changesBook("tagBook", "tags", "[]string", `@addToSet("tags")`) +
		changesBook("untagBook", "tags", "[]string", `@removeFromSet("tags")`) +
		changesBook("moveBook", "place", "object", `@mergeFields("place")`) +
		changesBook("coverBook", "cover", "object", "") +
		changesBook("dyeBook", "cover", "object", `@mergeFields("cover")`) +
		changesBook("slipIntoBook", "slips", "[]object", `@appendFields("slips")`) +
		changesBook("pinToBook", "slips", "[]object", `@addToSet("slips")`) +
		changesBook("unpinFromBook", "slips", "[]object", `@removeFromSet("slips")`) +
		changesBook("slipBookAnew", "slips", "[]object", "")
	registerPack(t, domain, program)
	// A folder that knows a shelf and marks besides, and names them.
	mountFolders(t, map[string]map[string]string{"wing": {
		"namespace.pin": domain,
		"concepts.memql": `/// A book on a shelf.
@rowAuthz(owner="keeperId")
@belongsTo(cluster)
concept book {
  keeperId string
  title    string!
  shelf    string
  marks    []string
}
`,
		"mutations.memql": changesBook("shelveBook", "shelf", "string", "") +
			changesBook("markBook", "marks", "[]string", `@appendFields("marks")`) +
			changesBook("unmarkBook", "marks", "[]string", `@removeFromSet("marks")`),
	}})
	eng, db, _ := readMergeTestEngine(t)
	t.Cleanup(func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", book).Exec(context.Background())
		require.NoError(t, err)
	})
	seedPrincipal(t, eng, "ana", auth.RoleWriter)
	ana := provenance.ContextWithProvenance(ownSessionContext(t, context.Background(), "ana", auth.RoleWriter), provenance.Direct("test"))

	// The declaration that stands has no shelf, no loans, no stand and no marks. A cover has
	// no foil and no clasp, its spine is not torn, and a slip does not say when it was seen.
	stored := decoded(t, `{"keeperId":"`+userRef("ana")+`","title":"first","notes":["a"],"tags":["x","y"],"place":{"room":"r","row":1},
		"cover":{"colour":"red","foil":true,"clasp":{"metal":"brass"},"spine":{"width":3,"torn":true}},
		"slips":[{"seen":{"by":"ben"}},{"seen":{"by":"ben"}},{"seen":{"by":"ana","at":"noon"}}],
		"shelf":"top","loans":2.5,"stand":{"row":3,"at":["a",null]},"marks":["m"]}`)
	run := func(statement string) func(id string) error {
		return func(string) error {
			_, err := eng.Execute(ana, statement)
			return err
		}
	}
	raw := func(verb, payload string) func(id string) error {
		return func(id string) error { return attemptServerRecordWrite(eng, ana, verb, book, id, payload) }
	}
	for _, tc := range []struct {
		name    string
		write   func(id string) error
		changes string // what the row holds besides, or "" where the write is refused
		names   string // the field the refusal names
	}{
		{name: "update", write: run(`mutation bindery.retitleBook(bookId: "update", title: "second")`), changes: `{"title":"second"}`},
		{name: "append", write: run(`mutation bindery.noteInBook(bookId: "append", notes: ["b"])`), changes: `{"notes":["a","b"]}`},
		{name: "add", write: run(`mutation bindery.tagBook(bookId: "add", tags: ["z"])`), changes: `{"tags":["x","y","z"]}`},
		{name: "remove", write: run(`mutation bindery.untagBook(bookId: "remove", tags: ["x"])`), changes: `{"tags":["y"]}`},
		{name: "merge", write: run(`mutation bindery.moveBook(bookId: "merge", place: {row: 2})`), changes: `{"place":{"room":"r","row":2}}`},
		{name: "insert", write: run(`mutation bindery.keepBook(bookId: "insert", title: "second")`), changes: `{"title":"second"}`},
		{name: "raw-insert", write: raw("insert", `{"title":"second"}`), changes: `{"title":"second"}`},
		{name: "raw-update", write: raw("update", `{"title":"second"}`), changes: `{"title":"second"}`},
		{name: "block-anew", write: run(`mutation bindery.coverBook(bookId: "block-anew", cover: {colour: "blue"})`), changes: `{"cover":{"colour":"blue"}}`},
		{name: "into-a-block", write: run(`mutation bindery.dyeBook(bookId: "into-a-block", cover: {colour: "blue"})`),
			changes: `{"cover":{"colour":"blue","foil":true,"clasp":{"metal":"brass"},"spine":{"width":3,"torn":true}}}`},
		{name: "two-blocks-deep", write: run(`mutation bindery.dyeBook(bookId: "two-blocks-deep", cover: {spine: {width: 4}})`),
			changes: `{"cover":{"colour":"red","foil":true,"clasp":{"metal":"brass"},"spine":{"width":4,"torn":true}}}`},
		{name: "append-a-block", write: run(`mutation bindery.slipIntoBook(bookId: "append-a-block", slips: [{seen: {by: "cleo"}}])`),
			changes: `{"slips":[{"seen":{"by":"ben"}},{"seen":{"by":"ben"}},{"seen":{"by":"ana","at":"noon"}},{"seen":{"by":"cleo"}}]}`},
		{name: "add-a-block", write: run(`mutation bindery.pinToBook(bookId: "add-a-block", slips: [{seen: {by: "cleo"}}])`),
			changes: `{"slips":[{"seen":{"by":"ben"}},{"seen":{"by":"ana","at":"noon"}},{"seen":{"by":"cleo"}}]}`},
		{name: "remove-a-block", write: run(`mutation bindery.unpinFromBook(bookId: "remove-a-block", slips: [{seen: {by: "ben"}}])`),
			changes: `{"slips":[{"seen":{"by":"ana","at":"noon"}}]}`},

		{name: "named", write: run(`mutation wing.shelveBook(bookId: "named", shelf: "low")`), names: "shelf"},
		{name: "named-as-it-is", write: run(`mutation wing.shelveBook(bookId: "named-as-it-is", shelf: "top")`), names: "shelf"},
		{name: "appended", write: run(`mutation wing.markBook(bookId: "appended", marks: ["n"])`), names: "marks"},
		{name: "appended-nothing", write: run(`mutation wing.markBook(bookId: "appended-nothing", marks: [])`), names: "marks"},
		{name: "taken-out", write: run(`mutation wing.unmarkBook(bookId: "taken-out", marks: ["m"])`), names: "marks"},
		{name: "raw-insert-named", write: raw("insert", `{"title":"second","loans":2.5}`), names: "loans"},
		{name: "raw-update-named", write: raw("update", `{"title":"second","stand":{"row":3}}`), names: "stand"},
		{name: "one-more", write: raw("update", `{"title":"second","colour":"red"}`), names: "colour"},
		{name: "in-a-block", write: run(`mutation bindery.coverBook(bookId: "in-a-block", cover: {colour: "red", foil: true})`), names: "foil"},
		{name: "merged", write: run(`mutation bindery.dyeBook(bookId: "merged", cover: {colour: "blue", foil: false})`), names: "foil"},
		{name: "merged-as-it-is", write: run(`mutation bindery.dyeBook(bookId: "merged-as-it-is", cover: {foil: true})`), names: "foil"},
		{name: "merged-into", write: run(`mutation bindery.dyeBook(bookId: "merged-into", cover: {clasp: {metal: "brass"}})`), names: "clasp"},
		{name: "merged-into-with-nothing", write: run(`mutation bindery.dyeBook(bookId: "merged-into-with-nothing", cover: {clasp: {}})`), names: "clasp"},
		{name: "merged-two-blocks-deep", write: run(`mutation bindery.dyeBook(bookId: "merged-two-blocks-deep", cover: {spine: {torn: true}})`), names: "torn"},
		{name: "merged-new", write: run(`mutation bindery.dyeBook(bookId: "merged-new", cover: {ribbon: "red"})`), names: "ribbon"},
		{name: "in-a-list", write: run(`mutation bindery.slipBookAnew(bookId: "in-a-list", slips: [{seen: {by: "ana", at: "noon"}}])`), names: "at"},
		{name: "appended-to-a-list", write: run(`mutation bindery.slipIntoBook(bookId: "appended-to-a-list", slips: [{seen: {by: "ana", at: "noon"}}])`), names: "at"},
		{name: "added-to-a-list", write: run(`mutation bindery.pinToBook(bookId: "added-to-a-list", slips: [{seen: {by: "cleo", at: "noon"}}])`), names: "at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seedAuthorityFixture(t, eng, book, tc.name, stored)
			err := tc.write(tc.name)
			want := maps.Clone(stored)
			if tc.changes == "" {
				require.ErrorContains(t, err, "additionalProperties '"+tc.names+"' not allowed")
			} else {
				require.NoError(t, err)
				maps.Copy(want, decoded(t, tc.changes))
			}
			require.Equal(t, want, latestPayload(t, context.Background(), db, book, book+":"+tc.name))
		})
	}

	// A new row takes none of them.
	require.ErrorContains(t, raw("insert", `{"title":"new","shelf":"top"}`)("new"), "additionalProperties 'shelf' not allowed")

	// Nor does a step of the node's own bring one in, or change one, also where the write
	// merges into the block or adds to the list that the step is at. And a block that a write
	// puts in the place of the one before does not get back what that one held.
	const (
		retitle = `retitleBook(title: "second", `
		dye     = `dyeBook(cover: {colour: "blue"}, `
		slip    = `slipIntoBook(slips: [{seen: {by: "cleo"}}], `
		anew    = `coverBook(cover: {colour: "blue"}, `
	)
	block := func(in any, field string) map[string]any { return in.(map[string]any)[field].(map[string]any) }
	for _, tc := range []struct {
		field  string
		writes []string
		step   func(payload map[string]any)
	}{
		{"colour", []string{retitle, dye}, func(payload map[string]any) { payload["colour"] = "red" }},
		{"shelf", []string{retitle, dye}, func(payload map[string]any) { payload["shelf"] = "low" }},
		{"stand", []string{retitle, dye}, func(payload map[string]any) { block(payload, "stand")["row"] = 4 }},
		{"foil", []string{retitle, dye}, func(payload map[string]any) { block(payload, "cover")["foil"] = false }},
		{"clasp", []string{retitle, dye}, func(payload map[string]any) { block(block(payload, "cover"), "clasp")["metal"] = "tin" }},
		{"at", []string{retitle, slip}, func(payload map[string]any) { block(payload["slips"].([]any)[2], "seen")["at"] = "dusk" }},
		{"foil", []string{anew}, func(payload map[string]any) { block(payload, "cover")["foil"] = true }},
	} {
		for _, write := range tc.writes {
			mutation, _, _ := strings.Cut(write, "(")
			t.Run("a step at the "+tc.field+" of "+mutation, func(t *testing.T) {
				eng.SetBeforeWriteHooks(map[string][]BeforeWriteHook{book: {{Name: tc.field, On: "update", Apply: func(_ context.Context, payload map[string]any) error {
					tc.step(payload)
					return nil
				}}}})
				t.Cleanup(func() { eng.SetBeforeWriteHooks(nil) })
				id := tc.field + "-" + mutation
				seedAuthorityFixture(t, eng, book, id, stored)
				_, err := eng.Execute(ana, `mutation bindery.`+write+`bookId: `+langparser.QuoteString(id)+`)`)
				require.ErrorContains(t, err, "additionalProperties '"+tc.field+"' not allowed")
				require.Equal(t, stored, latestPayload(t, context.Background(), db, book, book+":"+id))
			})
		}
	}
}

// A credential is used, claimed and spent by a write that merges into the block of its
// kind. What else that block holds stays: a field no kind of credential has, and one that
// only another kind has.
func TestACredentialIsStampedWhateverElseItHolds(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	const at = "2026-01-02T03:04:05Z"
	for mutation, tc := range map[string]struct {
		kind, holds string
		more        map[string]any // of another kind of credential, or of none
		args        map[string]any
		stamps      string // what the block holds afterwards that it did not
		active      bool
	}{
		"stampNodeTokenBootstrap": {
			kind: "node_token", holds: `{"nodeId":"n1","nodeType":"edge","keyHash":"old","mintedBy":"ana"}`,
			more:   map[string]any{"region": map[string]any{"zone": "north"}, "accountId": "a1"},
			args:   map[string]any{"keyHash": "new", "bootstrappedAt": at, "bootstrappedFrom": "10.0.0.1"},
			stamps: `{"keyHash":"new","bootstrappedAt":"` + at + `","bootstrappedFrom":"10.0.0.1"}`, active: true,
		},
		"recordPasskeyAssertion": {
			kind: "passkey", holds: `{"credentialId":"c1","publicKey":"p1","signCount":1,"registeredBy":"ana"}`,
			more:   map[string]any{"nickname": "blue key", "keyHash": "h1"},
			args:   map[string]any{"credentialId": "c1", "publicKey": "p1", "signCount": 2, "registeredBy": "ana", "lastUsedAt": at},
			stamps: `{"signCount":2,"lastUsedAt":"` + at + `"}`, active: true,
		},
		"claimRecoveryKey": {
			kind: "recovery_key", holds: `{"keyHash":"h1","boundOwnerUserId":"v1:identity:user:ana","mintedBy":"system"}`,
			more:   map[string]any{"printed": []any{"once", nil}, "nodeId": "n1"},
			args:   map[string]any{"claimedAt": at, "claimedFromIP": "10.0.0.1"},
			stamps: `{"claimedAt":"` + at + `","claimedFromIP":"10.0.0.1"}`, active: true,
		},
		"redeemRecoveryKey": {
			kind: "recovery_key", holds: `{"keyHash":"h2","boundOwnerUserId":"v1:identity:user:ana","mintedBy":"system","claimedAt":"` + at + `"}`,
			more:   map[string]any{"printed": true, "nodeId": "n1"},
			args:   map[string]any{"redeemedAt": at, "redeemedFromIP": "10.0.0.2"},
			stamps: `{"redeemedAt":"` + at + `","redeemedFromIP":"10.0.0.2"}`, active: false,
		},
	} {
		t.Run(mutation, func(t *testing.T) {
			id := "identity-" + uniqueSuffix("stamped")
			credentials := decoded(t, tc.holds)
			maps.Copy(credentials, tc.more)
			seedAuthorityFixture(t, eng, conceptIdentityIdentity, id, map[string]any{
				"active": true, "userId": "v1:identity:user:ana", "identityType": tc.kind, "credentials": credentials,
			})
			tc.args["identityId"] = id
			stored := runServerMutation(t, ctx, eng, mutation, tc.args)

			row := latestPayload(t, ctx, db, conceptIdentityIdentity, stored)
			maps.Copy(credentials, decoded(t, tc.stamps))
			require.Equal(t, credentials, row["credentials"])
			require.Equal(t, tc.active, row["active"])
		})
	}
}

// noNicknameStays takes the versions of rows that hold a nickname out again after the
// test, because the rows are ones that other tests have too.
func noNicknameStays(t *testing.T, eng *MemQLEngine) {
	t.Helper()
	t.Cleanup(func() {
		_, err := eng.database().ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE payload->>'nickname' IS NOT NULL`)
		require.NoError(t, err)
	})
}

// Who is in an account, and in which group, is written by a writer of its own.
func TestAChangeOfAccountAccessLeavesAloneWhatIsNotDeclared(t *testing.T) {
	eng, account, _ := hierarchyFixture(t)
	noNicknameStays(t, eng)
	ask := func(change map[string]any) map[string]any {
		state, err := hierarchyCall(t, eng, "client-owner", auth.Role("viewer"), account, change)
		require.NoError(t, err)
		return state
	}
	change := func(args map[string]any) {
		args["revision"] = ask(nil)["revision"]
		ask(args)
	}
	stored := func(kind, id string) map[string]any {
		row, there, err := authorityRow(context.Background(), eng.database(), kind, id)
		require.NoError(t, err)
		require.True(t, there)
		return accountRowPayload(row)
	}
	change(map[string]any{"operation": "createGroup", "name": "Readers"})
	var group string
	require.NoError(t, eng.database().NewRaw(`SELECT id FROM "MemoryNodes" WHERE concept = ? AND payload->>'name' = 'Readers'`, conceptIdentityGroup).Scan(context.Background(), &group))

	more := map[string]any{"since": 3.0, "by": []any{"ana", nil}}
	rows := map[string]string{conceptIdentityGroupMembership: "acct-client-member", conceptIdentityGroup: BareShortId(group), conceptAccount: account}
	for kind, id := range rows {
		payload := stored(kind, id)
		payload["nickname"] = more
		seedAuthorityFixture(t, eng, kind, id, payload)
	}
	change(map[string]any{"operation": "members", "userIds": []string{"member"}, "role": "developer"})
	change(map[string]any{"operation": "updateGroup", "groupId": BareShortId(group), "name": "Writers"})

	require.Equal(t, "developer", stored(conceptIdentityGroupMembership, rows[conceptIdentityGroupMembership])["organizationRole"])
	require.Equal(t, "Writers", stored(conceptIdentityGroup, rows[conceptIdentityGroup])["name"])
	for kind, id := range rows {
		require.Equal(t, more, stored(kind, id)["nickname"], kind)
	}
}

// The same writer gives a person their role on the cluster, where they have it by the
// primary account.
func TestARoleInThePrimaryAccountLeavesAloneWhatIsNotDeclared(t *testing.T) {
	eng := hierarchyTestEngine(t)
	noNicknameStays(t, eng)
	seedPrincipal(t, eng, "primary-owner", auth.RoleOwner)
	seedPrincipal(t, eng, "member", auth.Role("viewer"))
	seedAccountOwnedBy(t, eng, "primary-owner", auth.RoleOwner, "self", "Primary")
	seedGroup(t, eng, "acct-self", "Primary", "account", "self")
	seedMembership(t, eng, "acct-self", "member", "active")
	person := func() map[string]any {
		row, there, err := authorityRow(context.Background(), eng.database(), conceptIdentityUser, "member")
		require.NoError(t, err)
		require.True(t, there)
		return accountRowPayload(row)
	}
	row, preferences := person(), map[string]any{"language": "en-US", "theme": map[string]any{"night": "dark"}}
	row["nickname"], row["preferences"] = "Ace", preferences
	seedAuthorityFixture(t, eng, conceptIdentityUser, "member", row)

	state, err := hierarchyCall(t, eng, "primary-owner", auth.RoleOwner, "self", nil)
	require.NoError(t, err)
	_, err = hierarchyCall(t, eng, "primary-owner", auth.RoleOwner, "self", map[string]any{
		"operation": "members", "userIds": []string{"member"}, "role": "developer", "revision": state["revision"],
	})
	require.NoError(t, err)

	row = person()
	require.Equal(t, "developer", row["role"])
	require.Equal(t, "Ace", row["nickname"])
	require.Equal(t, preferences, row["preferences"])
}

// A seed's row is written again at a start where it is not what the seed says.
func TestASeedLeavesAloneWhatIsNotDeclared(t *testing.T) {
	eng, db, ctx := readMergeTestEngine(t)
	noNicknameStays(t, eng)
	sweep := func() {
		require.NoError(t, eng.seedMaterializer.Start(context.Background()))
		_ = eng.seedMaterializer.Stop(context.Background())
	}
	const kind, id = "v1:rbac:capability", "cap-owner-read-principal"
	sweep()
	payload := latestPayload(t, ctx, db, kind, kind+":"+id)
	require.Equal(t, "read", payload["verb"])
	payload["verb"], payload["nickname"] = "update", "reader"
	seedAuthorityFixture(t, eng, kind, id, payload)
	sweep()
	payload = latestPayload(t, ctx, db, kind, kind+":"+id)
	require.Equal(t, "read", payload["verb"])
	require.Equal(t, "reader", payload["nickname"])
}

// An erasure clears what is personal. A field that is not declared has no mark that says
// whether it is, so the version it writes holds none, in the row and in a block of it.
func TestAnErasureTakesOutWhatIsNotDeclared(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	userId := "user-" + uniqueSuffix("undeclared")
	id := runServerMutation(t, ctx, eng, "createUserOnFirstLogin", map[string]any{
		"userId": userId, "displayName": "Person A", "primaryEmail": "person-a@example.com", "internal": false,
	})
	row := latestPayload(t, ctx, db, conceptIdentityUser, id)
	row["nickname"], row["likes"] = "Ace", map[string]any{"game": "chess"}
	row["preferences"] = map[string]any{"language": "en-US", "theme": "dark"}
	accepted := []any{map[string]any{"document": "terms", "version": "3"}}
	row["legalAcceptance"] = accepted
	seedAuthorityFixture(t, eng, conceptIdentityUser, userId, row)

	runServerMutation(t, ctx, eng, "deleteUserHard", map[string]any{"userId": userId})

	erased := latestPayload(t, ctx, db, conceptIdentityUser, id)
	require.Equal(t, false, erased["active"])
	require.Empty(t, erased["displayName"])
	require.NotContains(t, erased, "nickname")
	require.NotContains(t, erased, "likes")
	require.Equal(t, row["role"], erased["role"], "what is declared and not about the person stays")
	require.Equal(t, map[string]any{"language": "en-US"}, erased["preferences"], "and so it is in a block")
	require.Equal(t, accepted, erased["legalAcceptance"], "a field that takes anything declares what it holds")
}
