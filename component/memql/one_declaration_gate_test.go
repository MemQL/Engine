package memql

// one_declaration_gate_test.go -- an id is declared once (one_declaration.go).
// It needs no database: it reads declarations, and starts an engine over none.

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// A program brings the library, and folders are mounted beside it: annex is read
// before it, and wing after it.
const (
	libraryDomain = "library"
	libraryBook   = "v1:library:book"
)

// libraryBundle is a kind whose rows are their keeper's, and how one is kept.
func libraryBundle() map[string]string {
	return map[string]string{
		"concepts.memql": `/// A book, which its keeper alone reads.
@rowAuthz(owner="keeperId")
@belongsTo(cluster)
concept book {
  keeperId string @serverSet
  title    string!
  loan     string
}
`,
		"mutations.memql": `/// Keep a book.
@actor
mutation book keepBook {
  args {
    bookId string!
    title  string!
  }
  insert {
    accept { title }
    stamp {
      id: args.bookId
      keeperId: actor.userId
    }
  }
}
`,
	}
}

// repeatedBook declares the library's book once more, with another rule, with two
// fields the library's does not have, and with one of another type.
const repeatedBook = `/// A book on a shelf.
@serverWritten
@rowAuthz(public, requiresIdentity, reason="Whoever comes in looks along the shelves.")
@belongsTo(account)
concept book {
  keeperId  string
  title     string!
  loan      bool
  shelf     string
  accountId string
}
`

// repeatingFolder is a folder whose pin puts its concepts where the library's
// are. Everything in it but the book is its own, and most of it names the shelf.
func repeatingFolder() map[string]string {
	return map[string]string{
		"namespace.pin": libraryDomain,
		"concepts.memql": repeatedBook + `
/// A label for the books of a shelf.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept label {
  text string!

  @relationship(type="references", as="marks", field="shelf", target=book, direction="incoming")
}

/// A slip somebody left in a book.
@rowAuthz(clusterOwner)
@belongsTo(account, via="bookId")
concept slip {
  bookId    string!
  accountId string

  @relationship(type="references", as="liesIn", field="bookId", target=book, direction="outgoing")
}
`,
		"shapes.memql": `/// A book and where it stands.
@row
shape book shelvedBook {
  row.id
  title
  shelf
}
`,
		"specs.memql": `/// Whether a book stands on the top shelf.
spec book onTheTopShelf = row => row.shelf == "top"
`,
		"queries.memql": `/// The books with a title.
query book booksTitled {
  args { title string! }
  filter row => row.title == args.title
}

/// The books of a shelf.
query book booksOnShelf {
  args { shelf string! }
  filter row => row.shelf == args.shelf
  shape shelvedBook
}

/// The books somebody has at home.
query book loanedBooks {
  filter row => row.loan
}

/// The books of the top shelf.
query book topBooks {
  filter row => onTheTopShelf(row)
}
`,
		"mutations.memql": `/// Put a book on a shelf.
mutation book shelveBook {
  args {
    bookId string!
    shelf  string!
  }
  update {
    accept { shelf }
    stamp { id: args.bookId }
  }
}

/// Give a book to another keeper.
@requiresRank("admin")
mutation book handBookOver {
  args {
    bookId   string!
    keeperId string!
  }
  update {
    accept { keeperId }
    stamp { id: args.bookId }
  }
}
`,
	}
}

// mountFolders puts folders into one MEMQL_DSL_PATH, the way a node finds them.
func mountFolders(t *testing.T, folders map[string]map[string]string) {
	t.Helper()
	root := t.TempDir()
	var want []string
	for domain, files := range folders {
		want = append(want, domain)
		dir := filepath.Join(root, domain)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memql.toml"), []byte(currentLanguageLine()), 0o644))
		for name, body := range files {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
		}
	}
	slices.Sort(want)
	t.Setenv("MEMQL_DSL_PATH", root)
	mounted := memqldsl.MountRuntimeDomainsFromEnv(nil)
	t.Cleanup(func() {
		for _, domain := range mounted {
			memqldsl.UnregisterTree(domain)
		}
	})
	require.ElementsMatch(t, want, mounted)
}

// startOverTree loads the concepts of the tree and starts an engine over them,
// as a node does. It returns the engine, why it refused, and each warning.
func startOverTree(t *testing.T) (*MemQLEngine, error, []string) {
	t.Helper()
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	concept.ReplaceAll(nil)
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	_, skips, err := LoadUnifiedConceptsWithSkips(logger)
	require.NoError(t, err)
	require.Empty(t, skips)
	engine := newQuietEngine(t)
	engine.Logger = logger
	err = engine.Init(concept.DefaultRegistry())
	if log.Len() == 0 {
		return engine, err, nil
	}
	return engine, err, strings.Split(strings.TrimSpace(log.String()), "\n")
}

// warned is the one warning that says a thing.
func warned(t *testing.T, lines []string, says string) string {
	t.Helper()
	var found []string
	for _, line := range lines {
		if strings.Contains(line, says) {
			found = append(found, line)
		}
	}
	require.Len(t, found, 1, "warnings that say %q among:\n%s", says, strings.Join(lines, "\n"))
	return found[0]
}

// A program that declares an id twice does not start. Whoever reads the refusal
// is told both places and what to do, whichever of them is read first.
func TestAProgramDeclaresAnIdOnce(t *testing.T) {
	const once = "/// A chair.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept chair {\n  seats int\n}\n"
	pinned := func(to, kind string) map[string]string {
		return map[string]string{"namespace.pin": to, "concepts.memql": strings.ReplaceAll(once, "chair", kind)}
	}
	for _, tc := range []struct {
		name    string
		packs   map[string]map[string]string
		id      string
		stands  string // the file whose declaration is loaded
		refused string // the file whose declaration is not
		says    []string
	}{
		{
			name:    "the engine's, in a domain read before it",
			packs:   map[string]map[string]string{"annex": pinned("common", "attachment")},
			id:      "v1:common:attachment",
			stands:  "common/concepts.memql",
			refused: "annex/concepts.memql",
			says:    []string{"use common.concepts.{ attachment }", `annex/namespace.pin files the concepts of annex under "common"`},
		},
		{
			name:    "the engine's, in a domain read after it",
			packs:   map[string]map[string]string{"wing": pinned("common", "attachment")},
			id:      "v1:common:attachment",
			stands:  "common/concepts.memql",
			refused: "wing/concepts.memql",
		},
		{
			name:    "another domain's",
			packs:   map[string]map[string]string{libraryDomain: libraryBundle(), "wing": pinned(libraryDomain, "book")},
			id:      libraryBook,
			stands:  "library/concepts.memql",
			refused: "wing/concepts.memql",
			says:    []string{"use library.concepts.{ book }"},
		},
		{
			name:    "its own, in another file",
			packs:   map[string]map[string]string{"wing": {"concepts.memql": once, "furniture.memql": once}},
			id:      "v1:wing:chair",
			stands:  "wing/concepts.memql",
			refused: "wing/furniture.memql",
			says:    []string{"Take one of the two out"},
		},
		{
			name:    "its own, in one file",
			packs:   map[string]map[string]string{"wing": {"concepts.memql": once + "\n" + once}},
			id:      "v1:wing:chair",
			stands:  "wing/concepts.memql",
			refused: "wing/concepts.memql",
			says:    []string{"twice in wing/concepts.memql", "Take one of the two out"},
		},
		{
			name:  "a name of its own",
			packs: map[string]map[string]string{libraryDomain: libraryBundle(), "wing": pinned(libraryDomain, "chair")},
		},
		{
			name:  "the same name in a namespace of its own",
			packs: map[string]map[string]string{libraryDomain: libraryBundle(), "wing": {"concepts.memql": strings.ReplaceAll(once, "chair", "book")}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			concept.ReplaceAll(nil)
			for domain, files := range tc.packs {
				registerPack(t, domain, files)
			}

			_, skips, err := LoadUnifiedConceptsWithSkips(nil)
			require.NoError(t, err)
			if tc.refused == "" {
				require.Empty(t, skips)
				return
			}
			require.Len(t, skips, 1)
			require.Equal(t, tc.id, skips[0].Concept)
			require.Equal(t, tc.refused, skips[0].File)
			var coded interface{ RuleCode() string }
			require.True(t, errors.As(skips[0].Err, &coded))
			require.Equal(t, RuleDeclaredTwice, coded.RuleCode())
			told := append([]string{tc.id, tc.stands, tc.refused, RuleDeclaredTwice}, tc.says...)
			for _, says := range told {
				require.Contains(t, skips[0].String(), says)
			}
			// The other one is there, so nothing bound to it is lost.
			require.NotContains(t, skips[0].String(), "DROPPED")
			require.Equal(t, "1 concept(s) that declare an id a second time", ConceptSkipsHeading(skips))
			stands, err := concept.Get(tc.id)
			require.NoError(t, err)
			require.Equal(t, tc.stands, stands.DeclaredIn)

			// Whoever asks for no list gets it as the error.
			_, err = LoadUnifiedConcepts(nil)
			for _, says := range told {
				require.ErrorContains(t, err, says)
			}
		})
	}
}

// A tree somebody checks is held to what a program is held to.
func TestATreeThatIsCheckedDeclaresAnIdOnce(t *testing.T) {
	book := &fstest.MapFile{Data: []byte(repeatedBook)}
	loaded, skips, err := BuildUnifiedConcepts(nil, withLanguageLines(fstest.MapFS{
		"library/concepts.memql": book, "wing/concepts.memql": book, "wing/namespace.pin": {Data: []byte(libraryDomain)},
	}))
	require.NoError(t, err)
	require.Len(t, skips, 1)
	require.Contains(t, skips[0].String(), RuleDeclaredTwice)
	require.Equal(t, "wing/concepts.memql", skips[0].File)
	require.Equal(t, "library/concepts.memql", loaded[libraryBook].DeclaredIn)
}

// A folder that is mounted beside a program does not decide who reads and who
// writes what the program brings, wherever its name puts it in the order files are
// read in. The node starts, says once which declaration it left out and where the
// other one stands, and has everything else the folder brings.
func TestAMountedFolderLeavesAnIdThatIsDeclaredToTheProgram(t *testing.T) {
	registerPack(t, libraryDomain, libraryBundle())
	_, err, lines := startOverTree(t)
	require.NoError(t, err)
	require.Empty(t, lines)
	alone, err := concept.Get(libraryBook)
	require.NoError(t, err)

	for _, folder := range []string{"annex", "wing"} {
		t.Run(folder, func(t *testing.T) {
			mountFolders(t, map[string]map[string]string{folder: repeatingFolder()})
			engine, err, lines := startOverTree(t)
			require.NoError(t, err)

			stands, err := concept.Get(libraryBook)
			require.NoError(t, err)
			require.Equal(t, "library/concepts.memql", stands.DeclaredIn)
			require.Equal(t, alone.RowAuthz, stands.RowAuthz)
			require.Equal(t, alone.ServerWritten, stands.ServerWritten)
			require.Equal(t, alone.BelongsTo, stands.BelongsTo)
			require.Equal(t, alone.Schemas, stands.Schemas)

			line := warned(t, lines, "declare an id that is declared already")
			for _, says := range []string{libraryBook, folder + "/concepts.memql", "library/concepts.memql", "count=1", "MEMQL_DSL_PATH"} {
				require.Contains(t, line, says)
			}

			// What the folder has of its own is there, and what it has over the
			// book is over the one that stands.
			for _, id := range []string{"v1:library:label", "v1:library:slip"} {
				own, err := concept.Get(id)
				require.NoError(t, err)
				require.Equal(t, folder+"/concepts.memql", own.DeclaredIn)
			}
			require.Contains(t, engine.relationships.ByConcept["v1:library:label"], RelationshipDefinition{
				Type: "references", As: "marks", Field: "shelf", FieldSource: "payload", TargetConcept: libraryBook, Direction: "incoming",
			})
			for _, name := range []string{"booksTitled", "booksOnShelf", "loanedBooks", "topBooks", "shelveBook"} {
				fn, err := engine.functions.Get(folder + "." + name)
				require.NoError(t, err, name)
				require.Equal(t, libraryBook, fn.BoundConcept, name)
			}
			top, err := engine.specs.Get(folder + ".onTheTopShelf")
			require.NoError(t, err)
			require.NotNil(t, top.Expr)
			_, there := engine.shapes.Get(folder + ".shelvedBook")
			require.True(t, there)

			// The library's keeper is the server's to set, so what takes one from
			// its caller is left out with the declaration that allowed it.
			_, err = engine.functions.Get(folder + ".handBookOver")
			require.Error(t, err)
			require.Contains(t, warned(t, lines, "only the server sets"), folder+".handBookOver in "+folder+"/mutations.memql")
			// The library's books are in no account, so a slip cannot take one
			// from its book.
			require.Contains(t, warned(t, lines, "take their account from"), "v1:library:slip in "+folder+"/concepts.memql")
			require.Len(t, lines, 3, strings.Join(lines, "\n"))
		})
	}
}

// What does not hold against either declaration is refused as it always was:
// leaving a declaration out excuses nothing but what follows from it.
func TestAFolderThatRepeatsAnIdIsStillHeldToItsOwnDeclaration(t *testing.T) {
	registerPack(t, libraryDomain, libraryBundle())
	for name, wrong := range map[string]map[string]string{
		"a query":        {"queries.memql": "\n/// Of a colour.\nquery book redBooks {\n  filter row => row.colour == \"red\"\n}\n"},
		"a shape":        {"shapes.memql": "\n/// Its colour.\n@row\nshape book paintedBook {\n  row.id\n  colour\n}\n"},
		"a spec":         {"specs.memql": "\n/// Whether it is red.\nspec book isRed = row => row.colour == \"red\"\n"},
		"a relationship": {"concepts.memql": strings.Replace(repeatingFolder()["concepts.memql"], `field="shelf"`, `field="colour"`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			files := repeatingFolder()
			for file, body := range wrong {
				if file == "concepts.memql" {
					files[file] = body
					continue
				}
				files[file] += body
			}
			mountFolders(t, map[string]map[string]string{"annex": files})
			_, err, _ := startOverTree(t)
			require.ErrorContains(t, err, "colour")
		})
	}
}

// asksForAShelf is each construct that names a field of a concept, in a folder that does
// not declare the concept: a file that asks the library's books for a shelf.
var asksForAShelf = map[string]struct {
	file, body string
	there      func(t *testing.T, engine *MemQLEngine, folder string)
}{
	"a query": {
		file: "queries.memql",
		body: "use library.concepts.{ book }\n\n/// The books of a shelf.\nquery book booksOnShelf {\n  args { shelf string! }\n  filter row => row.shelf == args.shelf\n}\n",
		there: func(t *testing.T, engine *MemQLEngine, folder string) {
			_, err := engine.functions.Get(folder + ".booksOnShelf")
			require.NoError(t, err)
		},
	},
	"a query the server asks": {
		file: "queries.memql",
		body: "use library.concepts.{ book }\n\n/// The books of a shelf, for the server.\n@serverOnly\nquery book booksOnShelf {\n  args { shelf string! }\n  filter row => row.shelf == args.shelf\n}\n",
		there: func(t *testing.T, engine *MemQLEngine, folder string) {
			fn, err := engine.functions.Get(folder + ".booksOnShelf")
			require.NoError(t, err)
			require.True(t, fn.ServerOnly)
		},
	},
	"a shape": {
		file: "shapes.memql",
		body: "use library.concepts.{ book }\n\n/// A book and where it stands.\n@row\nshape book shelvedBook {\n  row.id\n  shelf\n}\n",
		there: func(t *testing.T, engine *MemQLEngine, folder string) {
			_, there := engine.shapes.Get(folder + ".shelvedBook")
			require.True(t, there)
		},
	},
	"a spec": {
		file: "specs.memql",
		body: "use library.concepts.{ book }\n\n/// Whether a book stands on the top shelf.\nspec book onTheTopShelf = row => row.shelf == \"top\"\n",
		there: func(t *testing.T, engine *MemQLEngine, folder string) {
			top, err := engine.specs.Get(folder + ".onTheTopShelf")
			require.NoError(t, err)
			require.NotNil(t, top.Expr)
		},
	},
	"a relationship": {
		file: "concepts.memql",
		body: `use library.concepts.{ book }

/// A label for the books of a shelf.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept label {
  text string!

  @relationship(type="references", as="marks", field="shelf", target="v1:library:book", direction="incoming")
}
`,
		there: func(t *testing.T, engine *MemQLEngine, folder string) {
			require.Len(t, engine.relationships.ByConcept["v1:"+folder+":label"], 1)
		},
	},
}

// Folders that are mounted beside each other were written for one another. What one of
// them declares under an id of which another declaration stands, the constructs of the
// others may name too, whichever is read first. A field that nobody declares is refused.
func TestAFolderKnowsWhatTheFoldersBesideItDeclare(t *testing.T) {
	registerPack(t, libraryDomain, libraryBundle())
	for name, asks := range asksForAShelf {
		for _, folder := range []string{"annex", "zeta"} {
			for field, known := range map[string]bool{"shelf": true, "colour": false} {
				t.Run(name+" of "+folder+" by "+field, func(t *testing.T) {
					mountFolders(t, map[string]map[string]string{
						"wing": {"namespace.pin": libraryDomain, "concepts.memql": repeatedBook},
						folder: {asks.file: strings.ReplaceAll(asks.body, "shelf", field)},
					})
					engine, err, lines := startOverTree(t)
					if !known {
						require.ErrorContains(t, err, field)
						return
					}
					require.NoError(t, err)
					asks.there(t, engine, folder)
					warned(t, lines, "declare an id that is declared already")
					require.Len(t, lines, 1, strings.Join(lines, "\n"))
				})
			}
		}
	}
}

// It is the same where no program declares the id: the first folder by name stands, and
// a third knows what the second declares.
func TestAFolderKnowsWhatTheFoldersBesideItDeclareWithoutAProgram(t *testing.T) {
	for name, asks := range asksForAShelf {
		t.Run(name, func(t *testing.T) {
			mountFolders(t, map[string]map[string]string{
				"annex": {"namespace.pin": "shelves", "concepts.memql": strings.Replace(repeatedBook, "  shelf     string\n", "", 1)},
				"wing":  {"namespace.pin": "shelves", "concepts.memql": repeatedBook},
				"zeta":  {asks.file: strings.ReplaceAll(asks.body, libraryDomain, "shelves")},
			})
			engine, err, lines := startOverTree(t)
			require.NoError(t, err)
			stands, err := concept.Get("v1:shelves:book")
			require.NoError(t, err)
			require.Equal(t, "annex/concepts.memql", stands.DeclaredIn)
			require.NotContains(t, stands.DeclaredFields(), "shelf")
			asks.there(t, engine, "zeta")
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
		})
	}
}

// Where more than one folder repeats an id, a construct may be written for each of them.
// It has to hold against one of them, so a query that takes a field from two is refused.
func TestAFolderIsJudgedByOneDeclarationAtATime(t *testing.T) {
	registerPack(t, libraryDomain, libraryBundle())
	// By the library's, loan is who has the book. By annex's it is how often the book
	// was lent, and by cellar's whether it is lent now. Each knows a field besides:
	// its colour, its shelf, and wing its pages.
	without := func(field string, more ...string) string {
		return strings.NewReplacer(append([]string{"  " + field + "\n", ""}, more...)...).Replace(repeatedBook)
	}
	ask := func(filters ...string) map[string]string {
		body := "use library.concepts.{ book }\n"
		for i, filter := range filters {
			body += "\n/// Some books.\nquery book books" + string(rune('A'+i)) + " {\n  filter row => " + filter + "\n}\n"
		}
		return map[string]string{"queries.memql": body}
	}
	for _, tc := range []struct {
		name    string
		asks    map[string]string
		refused string
	}{
		{name: "each by itself", asks: ask(`row.loan == "ada"`, `row.colour == "red"`, `row.loan`, `row.shelf == "top"`, `row.pages > 100`)},
		{name: "two at once", asks: ask(`row.colour == "red" && row.shelf == "top"`), refused: "is not a declared field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mountFolders(t, map[string]map[string]string{
				"annex":  {"namespace.pin": libraryDomain, "concepts.memql": without("shelf     string", "  loan      bool", "  colour string\n  loan   int")},
				"cellar": {"namespace.pin": libraryDomain, "concepts.memql": repeatedBook},
				"wing":   {"namespace.pin": libraryDomain, "concepts.memql": without("shelf     string", "  loan      bool", "  pages int")},
				"zeta":   tc.asks,
			})
			_, err, lines := startOverTree(t)
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				return
			}
			require.NoError(t, err)
			require.Contains(t, warned(t, lines, "declare an id that is declared already"), "count=3")
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
		})
	}
}

// Its own folder's declaration is asked before the others', and those by the names of
// their folders. The last to be asked is the one that is read last.
func TestAFoldersOwnDeclarationIsAskedBeforeTheOthers(t *testing.T) {
	registerPack(t, libraryDomain, libraryBundle())
	repeats := map[string]string{"namespace.pin": libraryDomain, "concepts.memql": repeatedBook}
	mountFolders(t, map[string]map[string]string{"annex": repeats, "cellar": repeats, "wing": repeats})
	_, err, _ := startOverTree(t)
	require.NoError(t, err)
	var asked []string
	for _, reading := range readingsIn(concept.DefaultRegistry(), "cellar/queries.memql") {
		book, err := reading.Get(libraryBook)
		require.NoError(t, err)
		asked = append(asked, book.DeclaredIn)
	}
	require.Equal(t, []string{"cellar/concepts.memql", "annex/concepts.memql", "wing/concepts.memql", "wing/concepts.memql"}, asked)
}

// What any declaration of a concept calls a secret, a function of a mounted folder does
// not quote back when it refuses the value: the declaration that stands, that of its own
// folder and that of one beside it, whether or not the function needs that one to load.
func TestAFoldersFunctionQuotesNoValueThatADeclarationCallsSecret(t *testing.T) {
	const plain, secret, none = "  code      string\n", "  code      string @secret\n", ""
	for name, tc := range map[string]struct {
		stands, own, beside string
		quoted              bool
	}{
		"the one that stands": {stands: secret, own: plain, beside: plain},
		"its own folder's":    {stands: none, own: secret, beside: plain},
		"its own folder's, where the one that stands does not hide": {stands: plain, own: secret, beside: none},
		"a folder's beside it": {stands: none, own: plain, beside: secret},
		"a folder's beside it, where the one that stands is as good": {stands: plain, own: none, beside: secret},
		"none of them": {stands: plain, own: plain, beside: plain, quoted: true},
	} {
		t.Run(name, func(t *testing.T) {
			program := libraryBundle()
			program["concepts.memql"] = strings.Replace(program["concepts.memql"], "  loan     string\n", "  loan     string\n"+tc.stands, 1)
			registerPack(t, libraryDomain, program)
			repeats := func(code string) string { return strings.Replace(repeatedBook, "  shelf     string\n", code, 1) }
			mountFolders(t, map[string]map[string]string{
				"annex": {"namespace.pin": libraryDomain, "concepts.memql": repeats(tc.beside)},
				"wing": {"namespace.pin": libraryDomain, "concepts.memql": repeats(tc.own),
					"queries.memql": "/// The book a code opens.\nquery book bookByCode {\n  args { code string! @pattern(\"^[a-z]+$\") }\n  filter row => row.code == args.code\n}\n"},
			})
			engine, err, _ := startOverTree(t)
			require.NoError(t, err)
			fn, err := engine.functions.Get("wing.bookByCode")
			require.NoError(t, err)
			err = (&functionValidator{}).validateFunctionArgs(fn, map[string]any{"code": "open-sesame-4711"})
			require.ErrorContains(t, err, "does not match pattern")
			if tc.quoted {
				require.ErrorContains(t, err, "open-sesame-4711")
				return
			}
			require.NotContains(t, err.Error(), "open-sesame-4711")
			require.ErrorContains(t, err, redactedArgValue)
		})
	}
}

// A row may be in the account of the row it names, whose concept other folders declare
// too. A concept that follows one with an account by any of these declarations, or by
// the last of each id, loads, and the node says that it may follow one without now. One
// that does by none of them is refused.
func TestAFoldersRowsMayFollowWhatTheFoldersBesideItDeclare(t *testing.T) {
	slipIn := func(what string) string {
		return `
/// A slip somebody left behind.
@rowAuthz(clusterOwner)
@belongsTo(account, via="leftIn")
concept slip {
  leftIn    string!
  accountId string

  @relationship(type="references", as="liesIn", field="leftIn", target="v1:library:` + what + `", direction="outgoing")
}
`
	}
	standIn := func(belongs string) string {
		return "\n/// Where books stand.\n@rowAuthz(clusterOwner)\n@belongsTo(" + belongs + ")\nconcept stand {\n  room      string\n  accountId string\n}\n"
	}
	bookIn := func(belongs string) string {
		return strings.Replace(repeatedBook, "@belongsTo(account)", "@belongsTo("+belongs+")", 1)
	}
	program := libraryBundle()
	program["concepts.memql"] += standIn("cluster")
	repeats := func(declarations ...string) map[string]string {
		return map[string]string{"namespace.pin": libraryDomain, "concepts.memql": strings.Join(declarations, "")}
	}
	for _, tc := range []struct {
		name    string
		program map[string]string
		folders map[string]map[string]string
		refused bool
	}{
		{
			name:    "one other folder's",
			program: program,
			folders: map[string]map[string]string{"wing": repeats(bookIn("account")), "zeta": {"concepts.memql": slipIn("book")}},
		},
		{
			name:    "one that is in no account either",
			program: program,
			folders: map[string]map[string]string{"wing": repeats(bookIn("cluster")), "zeta": {"concepts.memql": slipIn("book")}},
			refused: true,
		},
		{
			name:    "the second of two folders', without a program",
			folders: map[string]map[string]string{"annex": repeats(bookIn("cluster")), "wing": repeats(bookIn("account")), "zeta": {"concepts.memql": slipIn("book")}},
		},
		{
			name:    "one concept of each of two folders",
			program: program,
			folders: map[string]map[string]string{"annex": repeats(slipIn("book")), "wing": repeats(slipIn("stand")), "zeta": repeats(standIn("account"))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.program != nil {
				registerPack(t, libraryDomain, tc.program)
			}
			mountFolders(t, tc.folders)
			_, err, lines := startOverTree(t)
			if tc.refused {
				require.ErrorContains(t, err, "cluster-wide row is inside no account")
				return
			}
			require.NoError(t, err)
			require.Contains(t, warned(t, lines, "take their account from"), ":slip")
			require.Len(t, lines, 2, strings.Join(lines, "\n"))
		})
	}
}

// What a program brings is held to the program's own declaration, whatever a folder
// beside it declares. A folder may be named like a version, which a namespace leaves
// out, so its files can sit in the program's namespace with no pin.
func TestAProgramIsNotJudgedByWhatAFolderDeclares(t *testing.T) {
	files := libraryBundle()
	files["queries.memql"] = "/// The books of a shelf.\nquery book booksOfAShelf {\n  args { shelf string! }\n  filter row => row.shelf == args.shelf\n}\n"
	registerPack(t, libraryDomain, files)
	for folder, repeats := range map[string]map[string]string{
		"annex": {"namespace.pin": libraryDomain, "concepts.memql": repeatedBook},
		"v1":    {"library/concepts.memql": repeatedBook},
	} {
		t.Run(folder, func(t *testing.T) {
			mountFolders(t, map[string]map[string]string{folder: repeats})
			_, err, lines := startOverTree(t)
			require.ErrorContains(t, err, "booksOfAShelf")
			require.ErrorContains(t, err, "shelf")
			require.Contains(t, warned(t, lines, "declare an id that is declared already"), libraryBook+" in "+folder+"/")
		})
	}
}

// Between folders the first by name stands, and within one the first it declares.
func TestBetweenMountedFoldersTheFirstByNameStands(t *testing.T) {
	book := func(says string) string {
		return strings.Replace(repeatedBook, "Whoever comes in looks along the shelves.", says, 1)
	}
	shelves := func(files map[string]string) map[string]string {
		files["namespace.pin"] = "shelves"
		return files
	}
	for _, tc := range []struct {
		name    string
		folders map[string]map[string]string
		stands  string
		left    []string
	}{
		{
			name: "two folders",
			folders: map[string]map[string]string{
				"annex_old": shelves(map[string]string{"a.memql": book("The second.")}),
				"annex":     shelves(map[string]string{"z.memql": book("The first.")}),
			},
			stands: "annex/z.memql",
			left:   []string{"annex_old/a.memql"},
		},
		{
			name: "three folders",
			folders: map[string]map[string]string{
				"wing":    shelves(map[string]string{"concepts.memql": book("The third.")}),
				"annex":   shelves(map[string]string{"concepts.memql": book("The first.")}),
				"cellars": shelves(map[string]string{"concepts.memql": book("The second.")}),
			},
			stands: "annex/concepts.memql",
			left:   []string{"cellars/concepts.memql", "wing/concepts.memql"},
		},
		{
			name:    "one folder",
			folders: map[string]map[string]string{"annex": shelves(map[string]string{"concepts.memql": book("The first.") + "\n" + book("The second.")})},
			stands:  "annex/concepts.memql",
			left:    []string{"annex/concepts.memql"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mountFolders(t, tc.folders)
			_, err, lines := startOverTree(t)
			require.NoError(t, err)
			stands, err := concept.Get("v1:shelves:book")
			require.NoError(t, err)
			require.Equal(t, tc.stands, stands.DeclaredIn)
			require.Equal(t, "The first.", stands.RowAuthz.Reason)
			line := warned(t, lines, "declare an id that is declared already")
			for _, file := range tc.left {
				require.Contains(t, line, "v1:shelves:book in "+file+" ("+tc.stands+" stands)")
			}
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
		})
	}
}

// An id a program declares is the program's when its declaration is not loaded,
// too: no folder's rule takes its place.
func TestAFolderDoesNotStandInForADeclarationThatIsNotLoaded(t *testing.T) {
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	concept.ReplaceAll(nil)
	for name, declaration := range map[string]string{
		"it does not say its rules": "/// A book.\n@belongsTo(cluster)\nconcept book {\n  title string!\n}\n",
		"it cannot be built":        "/// A book.\n@rowAuthz(owner=\"nobody\")\n@belongsTo(cluster)\nconcept book {\n  title string!\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			registerPack(t, libraryDomain, map[string]string{"concepts.memql": declaration})
			mountFolders(t, map[string]map[string]string{"annex": {"namespace.pin": libraryDomain, "concepts.memql": repeatedBook}})
			var log bytes.Buffer
			_, skips, err := LoadUnifiedConceptsWithSkips(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
			require.NoError(t, err)
			require.Len(t, skips, 1)
			require.Equal(t, "library/concepts.memql", skips[0].File)
			_, err = concept.Get(libraryBook)
			require.Error(t, err)
			warned(t, strings.Split(log.String(), "\n"), libraryBook+" in annex/concepts.memql")
		})
	}
}
