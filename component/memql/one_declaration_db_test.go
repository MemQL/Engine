package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/provenance"
)

// A folder that says more people read the program's book opens it to nobody.
func TestAFoldersRuleForAnIdThatStandsShowsNoRow(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	const wider = `/// A book, which whoever writes data reads.
@rowAuthz(owner="keeperId", rankFloor="writer")
@belongsTo(cluster)
concept book {
  keeperId string @serverSet
  title    string!
}
`
	for _, folder := range []string{"annex", "wing"} { // read before the library, and after it
		t.Run(folder, func(t *testing.T) {
			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			registerPack(t, libraryDomain, libraryBundle())
			mountFolders(t, map[string]map[string]string{folder: {"namespace.pin": libraryDomain, "concepts.memql": wider}})
			eng, _, _ := readMergeTestEngine(t)
			for _, person := range []string{"ana", "wes"} {
				seedPrincipal(t, eng, person, auth.RoleWriter)
			}
			seedAuthorityFixture(t, eng, libraryBook, "kept", map[string]any{"keeperId": userRef("ana"), "title": "first"})
			for person, want := range map[string][]string{"ana": {"kept"}, "wes": nil} {
				got, err := gatedRoots(eng, ownSessionContext(t, context.Background(), person, auth.RoleWriter), rawRead(libraryBook))
				require.NoError(t, err)
				require.ElementsMatch(t, want, got, person)
			}
		})
	}
}

// On a node beside whose program a folder is mounted that declares the program's
// book once more, a book is read and written by the program's rule in every way:
// also with the folder's own queries and mutations, which are there and find what
// has been stored under the folder's fields.
func TestARowOfAnIdAFolderRepeatsGoesByTheRuleThatStands(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	for _, folder := range []string{"annex", "wing"} { // read before the library, and after it
		t.Run(folder, func(t *testing.T) {
			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			registerPack(t, libraryDomain, libraryBundle())
			mountFolders(t, map[string]map[string]string{folder: repeatingFolder()})
			eng, db, _ := readMergeTestEngine(t)
			t.Cleanup(func() {
				_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", libraryBook).Exec(context.Background())
				require.NoError(t, err)
			})
			for person, role := range map[string]auth.Role{"ana": auth.RoleWriter, "wes": auth.RoleWriter, "chief": auth.RoleOwner} {
				seedPrincipal(t, eng, person, role)
			}
			ana := ownSessionContext(t, context.Background(), "ana", auth.RoleWriter)
			wes := ownSessionContext(t, context.Background(), "wes", auth.RoleWriter)
			chief := ownSessionContext(t, context.Background(), "chief", auth.RoleOwner)

			_, err := eng.Execute(ana, `mutation library.keepBook(bookId: "kept", title: "first")`)
			require.NoError(t, err)
			seedAuthorityFixture(t, eng, libraryBook, "shelved", map[string]any{"keeperId": userRef("ana"), "title": "second", "shelf": "top"})

			for _, tc := range []struct {
				who   context.Context
				query string
				want  []string
			}{
				{ana, rawRead(libraryBook), []string{"kept", "shelved"}},
				{ana, `query booksTitled(title: "first")`, []string{"kept"}},
				{ana, `query booksOnShelf(shelf: "top")`, []string{"shelved"}},
				{ana, `query topBooks()`, []string{"shelved"}},
				{wes, rawRead(libraryBook), nil},
				{wes, `query booksTitled(title: "first")`, nil},
				{wes, `query booksOnShelf(shelf: "top")`, nil},
				{wes, `query topBooks()`, nil},
				{chief, rawRead(libraryBook), nil},
				{chief, `query topBooks()`, nil},
			} {
				got, err := gatedRoots(eng, tc.who, tc.query)
				require.NoError(t, err, tc.query)
				require.ElementsMatch(t, tc.want, got, tc.query)
			}

			// The folder's rule leaves writing to the server. The library's does not:
			// whoever writes a book is its keeper, and nobody writes another's.
			require.NoError(t, attemptServerRecordWrite(eng, wes, "insert", libraryBook, "wes-1", `{"title":"third"}`))
			require.Equal(t, userRef("wes"), latestPayload(t, context.Background(), db, libraryBook, libraryBook+":wes-1")["keeperId"])
			_, err = eng.Execute(wes, `mutation shelveBook(bookId: "shelved", shelf: "low")`)
			require.ErrorContains(t, err, "row-authz")
			require.Equal(t, "top", latestPayload(t, context.Background(), db, libraryBook, libraryBook+":shelved")["shelf"])

			// A field the standing declaration does not have is not stored.
			_, err = eng.Execute(ana, `mutation shelveBook(bookId: "kept", shelf: "low")`)
			require.ErrorContains(t, err, "additionalProperties 'shelf' not allowed")
			require.NotContains(t, latestPayload(t, context.Background(), db, libraryBook, libraryBook+":kept"), "shelf")
		})
	}
}

// The line about a declaration that is left out says what follows for the rows that
// were stored by it, and for whoever asks for them (one_declaration_told.go). The same
// folder answers here where its declaration stands, and where the program's does.
func TestWhatIsToldOfALeftOutDeclarationFollows(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	const rule = "@rowAuthz(public, requiresIdentity, reason=\"The catalogue is for everybody who signs in.\")\n@serverWritten(clusterOwner)\n@belongsTo(cluster)\n"
	const stand = "/// Where books stand.\n" + rule + "concept stand {\n  name string!\n}\n"
	ask := func(kind, name, filter, shape string) string {
		return "\n/// Asks by one thing.\nquery " + kind + " " + name + " {\n  args { by string! }\n  filter row => " + filter + shape + "\n}\n"
	}
	folder := map[string]string{
		"namespace.pin": "library",
		"concepts.memql": "/// A book, and where it stands.\n" + rule + `concept book {
  title   string!
  shelf   string
  standId string
  place   { room string  floor int }
  kind    enum("paper", "tape")
  medium  object @variant(discriminator="kind") {
    paper { sheets int }
    tape  { metres int }
  }
  finish  string
  cover   object @variant(discriminator="finish") {
    cloth { colour string }
    board { thick int }
    horn  { colour string  worn bool }
  }

  @relationship(type="references", as="standsOn", field="standId", target="v1:library:stand", direction="outgoing")
}
`,
		"shapes.memql": "/// A whole book.\n@row\nshape book wholeBook {\n}\n",
		"queries.memql": ask("stand", "standByLabel", `references("standsOn", p => p.concept == "v1:library:book" && p.title == args.by)`, "") +
			ask("stand", "standByNoLabel", `references(p => p.concept == "v1:library:book" && p.title == args.by)`, "") +
			ask("book", "booksByStand", `row.standId == args.by`, "") +
			ask("book", "booksByShelf", `row.shelf == args.by`, "\n  shape wholeBook"),
		"mutations.memql": strings.ReplaceAll(changesBook("moveBook", "place", "object", `@mergeFields("place")`)+changesBook("eraseBook", "title", "string", "@scrubPii"),
			"mutation book", "@serverOnly\nmutation book"),
	}
	for name, tc := range map[string]struct {
		domain, program string
		alone           bool // the folder's declaration of a book is the only one
	}{
		// Each has ids of its own: the process keeps the schema that a row is checked by
		// under the concept's id.
		"where the folder's stands": {"reading", stand, true},
		"where the program's stands": {"lending", stand + "\n/// A book.\n" + rule + `concept book {
  title  string!
  place  { room string }
  kind   enum("paper")
  medium object @variant(discriminator="kind") { paper { sheets int } }
  finish string
  cover  object @variant(discriminator="finish") {
    cloth { colour string }
    board { thick int }
  }
}
`, false},
	} {
		t.Run(name, func(t *testing.T) {
			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			own := map[string]string{}
			for file, body := range folder {
				own[file] = strings.ReplaceAll(body, "library", tc.domain)
			}
			registerPack(t, tc.domain, map[string]string{"concepts.memql": tc.program})
			mountFolders(t, map[string]map[string]string{"wing": own})
			eng, db, _ := readMergeTestEngine(t)
			seedPrincipal(t, eng, "ana", auth.RoleOwner)
			ana := provenance.ContextWithProvenance(ownSessionContext(t, context.Background(), "ana", auth.RoleOwner), provenance.Direct("test"))
			book, stand, place := "v1:"+tc.domain+":book", "v1:"+tc.domain+":stand", map[string]any{"room": "north", "floor": 2.0}
			t.Cleanup(func() {
				_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", book).Exec(context.Background())
				require.NoError(t, err)
			})
			seedAuthorityFixture(t, eng, stand, "s1", map[string]any{"name": "oak"})
			seedAuthorityFixture(t, eng, book, "one", map[string]any{"title": "first", "shelf": "top", "standId": stand + ":s1", "place": place})

			found := func(query, by string) []string {
				got, err := gatedRoots(eng, ana, `query `+query+`(by: "`+by+`")`)
				require.NoError(t, err, query)
				return got
			}
			// A stored row is found by the field, and by the full id in it.
			require.Equal(t, []string{"one"}, found("booksByShelf", "top"))
			require.Equal(t, []string{"one"}, found("booksByStand", stand+":s1"))

			shown := map[string]any{"title": "first", "place": place, "kind": nil, "medium": nil, "finish": nil, "cover": nil}
			if tc.alone {
				shown["shelf"], shown["standId"] = "top", stand+":s1"
				require.Equal(t, []string{"s1"}, found("standByLabel", "first"))
				require.Equal(t, []string{"s1"}, found("standByNoLabel", "first"))
				require.Equal(t, []string{"one"}, found("booksByStand", "s1"))
			} else {
				require.Empty(t, found("standByLabel", "first"))
				_, err := gatedRoots(eng, ana, `query standByNoLabel(by: "first")`)
				require.ErrorContains(t, err, "has no references relationship definitions")
				require.Empty(t, found("booksByStand", "s1"))
			}
			res, err := eng.Execute(ana, `query booksByShelf(by: "top")`)
			require.NoError(t, err)
			rows := MaterializeRows(res)
			require.Len(t, rows, 1)
			require.Equal(t, shown, rows[0])

			update := func(payload string) error {
				return attemptServerRecordWrite(eng, ana, "update", book, "one", payload)
			}
			stored := func() map[string]any { return latestPayload(t, context.Background(), db, book, book+":one") }
			require.NoError(t, update(`{"title":"second"}`))
			require.Equal(t, "top", stored()["shelf"])
			require.Equal(t, place, stored()["place"])

			// One that merges into a block leaves the rest of it alone, and one that writes the
			// block anew writes all of it.
			merge := func(place string) error {
				_, err := eng.Execute(auth.ContextWithInternalOrigin(ana), `mutation wing.moveBook(bookId: "one", place: `+place+`)`)
				return err
			}
			require.NoError(t, merge(`{room: "west"}`))
			require.Equal(t, map[string]any{"room": "west", "floor": 2.0}, stored()["place"])
			for _, named := range []error{merge(`{floor: 2}`), update(`{"place":{"room":"south","floor":2}}`)} {
				if tc.alone {
					require.NoError(t, named)
				} else {
					require.ErrorContains(t, named, "additionalProperties 'floor' not allowed")
				}
			}
			require.NoError(t, update(`{"place":{"room":"south"}}`))
			require.Equal(t, map[string]any{"room": "south"}, stored()["place"])

			// A row of a branch that only the folder has is neither changed nor erased, except by a
			// write after which it fits exactly one of the program's. One may fit as it is.
			for _, row := range []struct {
				id, had string
				refused string // for this field, where the program's declaration stands
				given   string
			}{
				{"horn", `"finish":"horn","cover":{"colour":"red","worn":true}`, "", `"finish":"board","cover":{"thick":3}`},
				{"bare", `"finish":"horn","cover":{"worn":true}`, "/cover", `"finish":"board","cover":{"thick":3}`},
				{"tape", `"kind":"tape","medium":{"metres":3}`, "/kind", `"kind":"paper","medium":{"sheets":1}`},
			} {
				seedAuthorityFixture(t, eng, book, row.id, decoded(t, `{"title":"first",`+row.had+`}`))
				update := func(payload string) error {
					return attemptServerRecordWrite(eng, ana, "update", book, row.id, `{`+payload+`}`)
				}
				changed := func() error { return update(`"title":"second"`) }
				erased := func() error {
					_, err := eng.Execute(auth.ContextWithInternalOrigin(ana), `mutation wing.eraseBook(bookId: "`+row.id+`", title: "")`)
					return err
				}
				for _, act := range []func() error{changed, erased} {
					if err := act(); tc.alone || row.refused == "" {
						require.NoError(t, err, row.id)
					} else {
						require.ErrorContains(t, err, "'"+row.refused+"' does not validate", row.id)
					}
				}
				require.NoError(t, update(row.given), row.id)
				require.NoError(t, changed(), row.id)
				require.NoError(t, erased(), row.id)
			}
		})
	}
}
