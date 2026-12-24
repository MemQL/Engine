package memql

// record_rules_page_gate_test.go -- RECORD_RULES.md is for whoever declares a kind of
// record. What it shows is loaded here, and what it names is looked for. It needs no
// database: it reads the page and the sources, and starts an engine over what is shown.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/annotations"
	"github.com/MemQL/Engine/component/memql/dslgate"
)

// textOf is the text of these files, by a pattern of their paths from here.
func textOf(t *testing.T, patterns ...string) string {
	t.Helper()
	var text strings.Builder
	for _, pattern := range patterns {
		files, err := filepath.Glob(pattern)
		require.NoError(t, err)
		require.NotEmpty(t, files, "there is no %s", pattern)
		for _, file := range files {
			raw, err := os.ReadFile(file)
			require.NoError(t, err)
			text.Write(raw)
		}
	}
	return text.String()
}

// theTestsItNamesAreThere looks for each test that a text sends its reader to.
func theTestsItNamesAreThere(t *testing.T, text string) {
	t.Helper()
	tests := textOf(t, "*_test.go", "../../app/*_test.go", "../../tests/repo/*_test.go")
	names := aTest.FindAllString(text, -1)
	require.NotEmpty(t, names)
	for _, name := range names {
		require.True(t, strings.Contains(tests, "\nfunc "+name+"("), "there is no %s", name)
	}
}

// aTable is the rows of the page's table whose first column has this name.
func aTable(t *testing.T, page, column string) [][]string {
	t.Helper()
	_, rest, found := strings.Cut(page, "\n| "+column+" |")
	require.True(t, found, "the page has no table that begins with %q", column)
	var rows [][]string
	for _, line := range strings.Split(rest, "\n")[2:] {
		if !strings.HasPrefix(line, "|") {
			break
		}
		rows = append(rows, strings.Split(strings.Trim(line, "| "), " | "))
	}
	return rows
}

var (
	inCode       = regexp.MustCompile("`([^`\n]+)`")
	anAnnotation = regexp.MustCompile(`@(\w+)`)
	aKey         = regexp.MustCompile(`^([a-z]\w*)=`)
	aTest        = regexp.MustCompile(`\bTest\w+`)
	aCode        = regexp.MustCompile(`\bRule\w+\s+= "(\w+)"`)
	aConstruct   = regexp.MustCompile(`(?m)^(?:concept|mutation|query) (\w+)(?: (\w+))? \{`)
)

// Whoever is refused looks for the code that they were shown.
func TestThePageOnRecordRulesHasALineForEachCode(t *testing.T) {
	codes := []string{string(dslgate.GateUserScopeSelection), string(dslgate.GateAdminGateComposition)}
	for _, code := range aCode.FindAllStringSubmatch(textOf(t, "*.go"), -1) {
		codes = append(codes, code[1])
	}
	var has []string
	for _, row := range aTable(t, textOf(t, "RECORD_RULES.md"), "Code") {
		has = append(has, strings.Trim(row[0], "`"))
	}
	require.ElementsMatch(t, codes, has, "RECORD_RULES.md has a line for each code that the loader refuses a rule with, and for no other")
}

// startsOverNotes starts an engine, as a node does, over a program with this domain.
func startsOverNotes(t *testing.T, files map[string]string) *MemQLEngine {
	t.Helper()
	registerPack(t, "notes", files)
	engine, err, warnings := startOverTree(t)
	require.NoError(t, err)
	require.Empty(t, warnings)
	return engine
}

func TestWhatThePageOnRecordRulesShowsLoads(t *testing.T) {
	page := textOf(t, "RECORD_RULES.md")
	for _, row := range aTable(t, page, "Above the concept") {
		declaration := strings.Trim(row[0], "`")
		t.Run(declaration, func(t *testing.T) {
			startsOverNotes(t, map[string]string{"concepts.memql": memoConcepts(declaration)})
		})
	}

	_, example, _ := strings.Cut(page, "\n```memql\n")
	example, _, _ = strings.Cut(example, "\n```\n")
	files := map[string]string{}
	for _, part := range strings.Split(example, "// notes/")[1:] {
		title, body, _ := strings.Cut(part, "\n")
		name, _, _ := strings.Cut(title, ":")
		files[name] = body
	}
	engine := startsOverNotes(t, files)
	declared := aConstruct.FindAllStringSubmatch(example, -1)
	require.NotEmpty(t, declared, "the page has no example")
	for _, construct := range declared {
		_, err := concept.Get("v1:notes:" + construct[1])
		require.NoError(t, err)
		if construct[2] != "" {
			_, err := engine.Functions().Get("notes." + construct[2])
			require.NoError(t, err)
		}
	}
}

func TestWhatThePageOnRecordRulesNamesIsThere(t *testing.T) {
	page, makefile := textOf(t, "RECORD_RULES.md"), textOf(t, "../../Makefile")
	require.True(t, strings.Contains(textOf(t, "../../AGENTS.md"), "`component/memql/RECORD_RULES.md`"), "AGENTS.md does not name the page")
	theTestsItNamesAreThere(t, page)
	require.True(t, strings.Contains(page, "`asOf`"), "the page does not say who reads what a row held at an earlier time")

	keys := map[string]bool{}
	for _, annotation := range []string{"rowAuthz", "serverWritten"} {
		for _, key := range annotations.KeywordArgsFor(annotation) {
			keys[key.Name] = true
		}
	}
	for _, span := range inCode.FindAllStringSubmatch(page, -1) {
		says := span[1]
		for _, name := range anAnnotation.FindAllStringSubmatch(says, -1) {
			require.NotEmpty(t, annotations.Docs[name[1]], "there is no @%s", name[1])
		}
		target, isTarget := strings.CutPrefix(says, "make ")
		switch key := aKey.FindStringSubmatch(says); {
		case key != nil:
			require.True(t, keys[key[1]], "neither @rowAuthz nor @serverWritten has %s", says)
		case isTarget:
			require.True(t, strings.Contains(makefile, "\n"+target+":"), "there is no make %s", target)
		case strings.HasPrefix(says, "asOf"):
			require.Contains(t, annotations.Docs["rowAuthz"], says, "@rowAuthz says it otherwise")
		case strings.Contains(says, "/"):
			_, err := os.Stat("../../" + says)
			require.NoError(t, err)
		}
	}
	var test string // of a row, or of the one before it
	var goesBy map[string]bool
	for _, row := range aTable(t, page, "You add") {
		if row[2] != "the same" {
			test = aTest.FindString(row[2])
			goesBy = namesBehind(t, test)
		}
		var lists []string
		for _, name := range inCode.FindAllStringSubmatch(row[1], -1) {
			if !strings.Contains(name[1], "/") {
				lists = append(lists, name[1])
				continue
			}
			text := textOf(t, "../../"+name[1])
			require.NotEmpty(t, lists, "the page names %s and no list in it", name[1])
			for _, list := range lists {
				is := regexp.MustCompile(`(?m)^(?:var ` + list + ` = |func \(\w+ \*\w+\) ` + list + `\()`)
				require.True(t, is.MatchString(text), "%s has no list %s", name[1], list)
				require.True(t, goesBy[list], "%s does not go by %s", test, list)
			}
			lists = nil
		}
		require.Empty(t, lists, "the page does not say where they are")
	}
}

// namesBehind is each name in the text of a test, and in the text of whatever is named
// there and declared in the tests beside it.
func namesBehind(t *testing.T, test string) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	for _, folder := range []string{".", "../../app", "../../tests/repo"} {
		names := namesInTests(t, folder)
		if names[test] == nil {
			continue
		}
		for next := []string{test}; len(next) > 0; next = next[1:] {
			if !seen[next[0]] {
				seen[next[0]] = true
				next = append(next, names[next[0]]...)
			}
		}
		break
	}
	return seen
}

// namesInTests is each name that the tests of a folder declare, with those in its text.
func namesInTests(t *testing.T, folder string) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(folder + "/*_test.go")
	require.NoError(t, err)
	names := map[string][]string{}
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		add := func(name string, from ast.Node) {
			ast.Inspect(from, func(n ast.Node) bool {
				if id, isName := n.(*ast.Ident); isName {
					names[name] = append(names[name], id.Name)
				}
				return true
			})
		}
		for _, declared := range parsed.Decls {
			switch d := declared.(type) {
			case *ast.FuncDecl:
				add(d.Name.Name, d)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if v, isValue := spec.(*ast.ValueSpec); isValue {
						add(v.Names[0].Name, v)
					}
				}
			}
		}
	}
	return names
}
