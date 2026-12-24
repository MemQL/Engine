package repo

// rule_tests_skip_test.go -- a test of who may read and write a record does not
// skip itself.
//
// A test that looks through the tree for a concept that says nothing, and skips
// when there is none, falls silent on the day every concept says something, and a
// silent test looks like one that passed. So a test of these rules brings the
// concept it asks about, and fails when what it needs is not there.
//
// Whether such a test found its database is not asked here. The test run fails
// without one.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ruleTests are the files that hold those tests, by the name of the file.
var ruleTests = regexp.MustCompile(`^(rowauthz|server_written|record_rules|data_origins)_[a-z0-9_]*test\.go$|_gate_test\.go$`)

// ruleWords are what such a test names: the annotations, or what the node's code calls
// them. A test file that holds one is asked as well, whatever it is called.
var ruleWords = regexp.MustCompile(`(?i)row_?authz|server_?written`)

// otherSkips are the functions that skip in a file that names the rules, for a reason
// that is none of them. A skip anywhere else in the same file is asked about.
var otherSkips = map[string]string{
	"component/memql/latest_scan_point_db_test.go newPointPlanFixture":                   "asks how TimescaleDB reads a table it has cut by time, and a plain PostgreSQL cuts none",
	"component/memql/shape_validation_test.go TestAmbiguousShapeBindingResolvesByDomain": "asks which of two concepts with one name a shape means, and there is nothing to ask once no two share it",
}

func TestATestOfWhoReadsAndWritesDoesNotSkipItself(t *testing.T) {
	sources, families := map[string]string{}, map[string]int{}
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".." || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		src, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if ruleTests.MatchString(d.Name()) {
			families[strings.SplitN(d.Name(), "_", 2)[0]]++
		}
		name, err := filepath.Rel(root, file)
		sources[filepath.ToSlash(name)] = string(src)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"rowauthz", "server", "record", "data"} {
		if families[family] == 0 {
			t.Errorf("no file of the tests whose name begins with %q was read, so ruleTests has to name them anew: %v", family, families)
		}
	}
	problems, err := checkSkips(sources, otherSkips)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
}

// checkSkips reads the test files, given by their path in the repository, and says
// where a test of who reads and writes skips, and which name of the list skips no more.
func checkSkips(sources, other map[string]string) ([]string, error) {
	var problems []string
	skips := map[string]bool{}
	for _, file := range slices.Sorted(maps.Keys(sources)) {
		if !ruleTests.MatchString(path.Base(file)) && !ruleWords.MatchString(sources[file]) {
			continue
		}
		found, err := skipsIn(file, sources[file])
		if err != nil {
			return nil, err
		}
		for _, skip := range found {
			name := file + " " + skip.function
			skips[name] = true
			if other[name] == "" {
				problems = append(problems, fmt.Sprintf("%s:%d skips a test of who reads and writes. Bring what it needs, or fail without it. "+
					"One that skips for something else is named in otherSkips, with the reason", file, skip.line))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(other)) {
		if !skips[name] {
			problems = append(problems, fmt.Sprintf("otherSkips names %q, which skips no more or is gone: take it off the list", name))
		}
	}
	return problems, nil
}

// skip is one place where a source skips a test, and the function it is in.
type skip struct {
	function string
	line     int
}

func skipsIn(name, src string) ([]skip, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, src, 0)
	if err != nil {
		return nil, err
	}
	var skips []skip
	for _, decl := range file.Decls {
		in := ""
		if function, ok := decl.(*ast.FuncDecl); ok {
			in = function.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if method, ok := call.Fun.(*ast.SelectorExpr); ok && slices.Contains([]string{"Skip", "Skipf", "SkipNow"}, method.Sel.Name) {
				skips = append(skips, skip{in, files.Position(call.Pos()).Line})
			}
			return true
		})
	}
	return skips, nil
}

func TestTheRuleOnSkippingCatchesWhatItIsFor(t *testing.T) {
	const asks = "component/memql/rowauthz_a_test.go"
	test := func(body string) string {
		return "package a\nfunc TestA(t *testing.T) {\n" + body + "\n}\n"
	}
	for _, tc := range []struct {
		name, file, src string
		want            int
	}{
		{"a test that asks", asks, test(`if gone { t.Fatal("it is gone") }`), 0},
		{"a comment that tells of one", asks, test("// t.Skip() would leave the rule untold."), 0},
		{"one that skips", asks, test(`if gone { t.Skip("it is gone") }`), 1},
		{"one that says why", asks, test(`t.Skipf("https://example.test/%s is gone", name)`), 1},
		{"one in a part of a test", asks, test(`t.Run("a part", func(part *testing.T) { part.SkipNow() })`), 1},
		{"one that names an annotation, in a file of another name", "component/memql/shapes_test.go", test("// It asks what @rowAuthz(public) says.\nt.Skip()"), 1},
		{"one that names what the code calls it", "app/a_test.go", test("if c.ServerWritten { t.Skip() }"), 1},
		{"one that names no rule", "component/memql/shapes_test.go", test("t.Skip()"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := checkSkips(map[string]string{tc.file: tc.src}, nil)
			if err != nil || len(got) != tc.want {
				t.Errorf("found %q and %v, want %d", got, err, tc.want)
			}
		})
	}
	t.Run("the list itself", func(t *testing.T) {
		got, err := checkSkips(map[string]string{asks: test("t.Skip()") + "func TestB(t *testing.T) { t.Skip() }\nfunc TestC(t *testing.T) {}\n"},
			map[string]string{asks + " TestA": "needs a kind of disk", asks + " TestC": "did once", "app/gone_test.go TestA": "was there once"})
		if err != nil || len(got) != 3 || !strings.Contains(got[0], asks+":5 skips") || !strings.Contains(got[1], "app/gone_test.go TestA") || !strings.Contains(got[2], "TestC") {
			t.Errorf("found %q and %v, want TestB asked about and two names taken off", got, err)
		}
	})
	for name, asked := range map[string]bool{
		"rowauthz_enforce_test.go": true, "server_written_db_test.go": true, "record_rules_reads_db_test.go": true,
		"data_origins_enforcement_test.go": true, "adminops_gate_test.go": true, "rowauthz_enforce.go": false, "shape_validation_test.go": false,
	} {
		if ruleTests.MatchString(name) != asked {
			t.Errorf("%s is asked by its name: %v, want %v", name, !asked, asked)
		}
	}
}
