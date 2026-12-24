package automations

// left_out_declaration_gate_test.go -- an automation of a folder mounted from
// MEMQL_DSL_PATH, where a folder's declaration of a concept is left out because the id
// has one already (component/memql/one_declaration.go). It needs no database.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// loadLibrary loads the automations of a program that declares book in its library, and
// of the folders mounted beside it, each with its files.
func loadLibrary(t *testing.T, book string, folders map[string]map[string]string) (map[string]*Automation, error) {
	t.Helper()
	line := dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render()
	memqldsl.RegisterTree("library", fstest.MapFS{"memql.toml": {Data: []byte(line)}, "concepts.memql": {Data: []byte(book)}})
	t.Cleanup(func() { memqldsl.UnregisterTree("library") })
	root := t.TempDir()
	for folder, files := range folders {
		require.NoError(t, os.MkdirAll(filepath.Join(root, folder), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, folder, "memql.toml"), []byte(line), 0o644))
		for name, body := range files {
			require.NoError(t, os.WriteFile(filepath.Join(root, folder, name), []byte(body), 0o644))
		}
	}
	t.Setenv("MEMQL_DSL_PATH", root)
	mounted := memqldsl.MountRuntimeDomainsFromEnv(nil)
	t.Cleanup(func() {
		for _, folder := range mounted {
			memqldsl.UnregisterTree(folder)
		}
	})
	require.ElementsMatch(t, slices.Collect(maps.Keys(folders)), mounted)

	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	concept.ReplaceAll(nil)
	_, err := memql.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memql.New(nil)
	require.NoError(t, err)
	engine.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	require.NoError(t, engine.Init(concept.DefaultRegistry()))
	loader := NewLoader(LoaderOptions{Logger: engine.Logger, Registry: concept.DefaultRegistry(), Functions: engine.Functions()})
	all, err := loader.LoadAll()
	byName := map[string]*Automation{}
	for _, a := range all {
		byName[a.Name] = a
	}
	return byName, err
}

// A folder says a book is on loan or not, and the program says who has it. An automation
// written for the folder's word loads beside the program's, in that folder and in one
// beside it, so the node starts. One that is wrong by both does not.
func TestAnAutomationLoadsByWhatAFolderDeclares(t *testing.T) {
	book := func(loan string) string {
		return "/// A book.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept book {\n  title string!\n  loan  " + loan + "\n}\n"
	}
	for filter, refused := range map[string]string{
		"row.loan":  "",
		"row.title": "lower_not_boolean",
	} {
		for _, asks := range []string{"wing", "annex", "zeta"} {
			t.Run(asks+" by "+filter, func(t *testing.T) {
				folders := map[string]map[string]string{"wing": {"namespace.pin": "library", "concepts.memql": book("bool")}}
				if asks != "wing" {
					folders[asks] = map[string]string{}
				}
				folders[asks]["automations.memql"] = `/// Tells the desk of a book on loan.
@trigger(event="node.created", concept="v1:library:book", filter = row => ` + filter + `)
automation tellTheDesk {
  args { event any }
  told := mutation noteTheLoan(bookId: "b1")
}
`
				loaded, err := loadLibrary(t, book("string"), folders)
				if refused != "" {
					require.ErrorContains(t, err, refused)
					return
				}
				require.NoError(t, err)
				require.Contains(t, loaded, "tellTheDesk")
			})
		}
	}
}

// A row may hold what a folder's declaration calls a secret and the one that stands does
// not know, or does not hide. An automation of a mounted folder that does not take the
// value says so in the node's log without it, in that folder and in one beside it. What
// no declaration calls a secret it quotes.
func TestAFoldersAutomationLogsNoValueThatADeclarationCallsSecret(t *testing.T) {
	const value = "open-sesame-4711"
	book := func(more string) string {
		return "/// A book.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept book {\n  title string!\n" + more + "}\n"
	}
	for field, quoted := range map[string]bool{"word": false, "code": false, "title": true} {
		for _, asks := range []string{"wing", "annex", "zeta"} {
			t.Run(asks+" takes the "+field, func(t *testing.T) {
				folders := map[string]map[string]string{"wing": {"namespace.pin": "library",
					"concepts.memql": book("  word string @secret\n  code string @secret\n")}}
				if asks != "wing" {
					folders[asks] = map[string]string{}
				}
				folders[asks]["automations.memql"] = `/// Tells the desk of a book that was changed.
@trigger(event="node.updated", concept="v1:library:book")
automation tellTheDesk {
  args { ` + field + ` string @pattern("^[a-z]+$") }
  told := mutation noteTheLoan(bookId: "b1")
}
`
				loaded, err := loadLibrary(t, book("  code string\n"), folders)
				require.NoError(t, err)
				require.Contains(t, loaded, "tellTheDesk")

				var log bytes.Buffer
				changed := events.NewEvent("graph.node.updated.v1:library:book", events.KindNodeUpdated,
					map[string]any{"id": "v1:library:book:b1", field: value})
				ran, err := NewExecutor(ExecutorOptions{Logger: capturingLogger(&log)}).
					ExecuteWithEvent(context.Background(), loaded["tellTheDesk"], "test", &changed)
				require.NoError(t, err)
				require.Equal(t, "skipped", ran.Status)
				require.Contains(t, log.String(), "does not match pattern")
				if quoted {
					require.Contains(t, log.String(), value)
					return
				}
				require.NotContains(t, log.String(), value)
				require.Contains(t, log.String(), redactedArgValue)
			})
		}
	}
}
