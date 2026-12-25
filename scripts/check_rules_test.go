package scripts

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sampleRepository is a small repository with this one's Makefile and scripts:
// a program at its root and a module of its own beside it, as the parts of the
// engine are. files are the tests it has, by path.
func sampleRepository(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	all := map[string]string{
		"go.work":      "go 1.26\n\nuse (\n\t.\n\t./part\n)\n",
		"go.mod":       "module example.test/sample\n\ngo 1.26\n",
		"main.go":      "package main\n\nfunc main() {}\n",
		"part/go.mod":  "module example.test/sample/part\n\ngo 1.26\n",
		"part/part.go": "package part\n",
	}
	for to, from := range map[string]string{
		"Makefile":                  "../Makefile",
		"scripts/check-rules.sh":    "check-rules.sh",
		"scripts/go-flags.sh":       "go-flags.sh",
		"scripts/local-instance.sh": "local-instance.sh",
	} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Errorf("the sample repository lacks %s: %v", to, err)
			continue
		}
		all[to] = string(data)
	}
	for name, body := range files {
		all[name] = body
	}
	for name, body := range all {
		writeFile(t, filepath.Join(repo, name), body)
	}
	return repo
}

func writeFile(t *testing.T, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// sampleTest is the source of one test. Whatever else it does, it writes down
// that it ran.
func sampleTest(pkg, name, body string) string {
	return fmt.Sprintf(`package %s

import (
	"os"
	"strings"
	"testing"
)

var _ = strings.TrimSpace

func %s(t *testing.T) {
	if name := os.Getenv("RAN"); name != "" {
		file, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		file.WriteString(t.Name() + "\n")
		file.Close()
	}
	%s
}
`, pkg, name, body)
}

// inSample runs a command at the root of a sample repository, as a person
// would: nothing of the go or make this test runs under reaches it.
func inSample(t *testing.T, repo string, env []string, command ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GO=go", "GOWORK=", "GOFLAGS=", "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// brokenRule is the body of a check whose rule is not kept.
const brokenRule = `t.Error("a kind has no writer")`

// withRule is a sample repository with one check of a rule.
func withRule(t *testing.T, check string) string {
	t.Helper()
	return sampleRepository(t, map[string]string{"part/who_writes_gate_test.go": sampleTest("part", "TestWhoWrites", check)})
}

// nodesIn returns the programs make nodes has left in a repository.
func nodesIn(repo string) (built []string) {
	for _, program := range []string{"memql-identity", "memql-bff"} {
		if _, err := os.Stat(filepath.Join(repo, "bin", program)); err == nil {
			built = append(built, program)
		}
	}
	return built
}

// localUp runs a command that starts a development instance of a repository, with
// tools that cannot create its cluster, and reports whether it got that far.
func localUp(t *testing.T, repo, pins string, command ...string) (created bool, out string) {
	t.Helper()
	bin, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
	steps := filepath.Join(bin, "steps")
	writeFile(t, filepath.Join(bin, "docker"), "#!/bin/sh\ncase \"$1\" in ps) echo NAMES install; exit 0;; esac\necho \"docker $*\" >> \"$STEPS\"\nexit 85\n")
	writeFile(t, filepath.Join(bin, "k3d"), "#!/bin/sh\necho \"k3d $*\" >> \"$STEPS\"\nexit 86\n")
	out, err := inSample(t, repo, []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "STEPS=" + steps, "LOCAL_INSTANCE=sample", "LOCAL_STATE=" + state,
		"LOCAL_DATABASE_MODE=dedicated", "LOCAL_DOMAIN=example.test", "LOCAL_IDENTITY_ORIGIN=https://identity.test",
		"LOCAL_NAMESPACE=sample", "LOCAL_REGISTRY_CONFIG=", "LOCAL_REGISTRY_NETWORK=", "LOCAL_IMAGE_PINS=" + pins,
	}, command...)
	if err == nil {
		t.Fatalf("make local-up went past the cluster that cannot be created:\n%s", out)
	}
	ran, _ := os.ReadFile(steps)
	created = strings.HasPrefix(string(ran), "k3d cluster create ")
	kept, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	if (len(kept) > 0) != created {
		t.Errorf("cluster created %v, state kept %v\n%s", created, kept, out)
	}
	return created, out
}

// shellSettings are settings a person can have for every shell. They decide how
// bash reads a script, what it runs before one and in place of a tool, where a
// cd looks first, and what grep adds to a line it has found.
var shellSettings = []string{"BASH_ENV", "CDPATH", "GREP_OPTIONS", "POSIXLY_CORRECT", "SHELLOPTS", "a function", losingFailures}

// losingFailures is the setting of a shell with functions that run a script and
// report success whatever it said.
const losingFailures = "functions that lose a failure"

// shellFunctions define and export the functions of these settings.
var shellFunctions = map[string]string{
	"a function":   `grep() { command grep --color=always "$@"; }; export -f grep`,
	losingFailures: `bash() { env bash "$@" || return 0; }; command() { "$@" || return 0; }; export -f bash command`,
}

// withSetting is a command run with one of them, set to what would lead a
// script into another checkout, or out of it with nothing done.
func withSetting(t *testing.T, name, checkout string, command ...string) []string {
	t.Helper()
	if functions := shellFunctions[name]; functions != "" {
		return append([]string{"bash", "-c", functions + `; exec "$@"`, "bash"}, command...)
	}
	leave := filepath.Join(t.TempDir(), "leave")
	writeFile(t, leave, "exit 0\n")
	return append([]string{"env", name + "=" + map[string]string{
		"BASH_ENV": leave, "CDPATH": checkout, "GREP_OPTIONS": "--color=always", "POSIXLY_CORRECT": "1", "SHELLOPTS": "xtrace",
	}[name]}, command...)
}

// A check is found by where it stands or how it is named, in every module, and
// nothing else runs with the checks: no test that needs a database, no test of
// a part and nothing a test keeps as its data.
func TestRuleChecksAreFoundByTheirPlaceAndTheirName(t *testing.T) {
	t.Parallel()
	const elsewhere = `t.Error("this is not a check of the rules")`
	repo := sampleRepository(t, map[string]string{
		"tests/repo/layout_test.go":           sampleTest("repo", "TestLayout", ""),
		"part/who_writes_gate_test.go":        sampleTest("part", "TestWhoWrites", ""),
		"part/contract_gates_test.go":         sampleTest("part", "TestContract", ""),
		"part/deeper/gate_test.go":            sampleTest("deeper", "TestDeeper", ""),
		"part/part_test.go":                   sampleTest("part", "TestPart", elsewhere),
		"part/who_writes_gate_db_test.go":     sampleTest("part", "TestWithDatabase", elsewhere),
		"part/aggregate_test.go":              sampleTest("part", "TestAggregate", elsewhere),
		"part/testdata/a/broken_gate_test.go": "package broken, as a fixture may be\n\nfunc TestFixture(t *testing.T) {}\n",
		".cache/older/older_gate_test.go":     "package broken, as a download may be\n\nfunc TestOlder(t *testing.T) {}\n",
	})
	ran := filepath.Join(t.TempDir(), "ran")
	out, err := inSample(t, repo, []string{"RAN=" + ran}, "make", "check-rules")
	if err != nil {
		t.Fatalf("make check-rules: %v\n%s", err, out)
	}
	data, _ := os.ReadFile(ran)
	got := strings.Fields(string(data))
	slices.Sort(got)
	if want := []string{"TestContract", "TestDeeper", "TestLayout", "TestWhoWrites"}; !slices.Equal(got, want) {
		t.Errorf("ran %q, want %q\n%s", got, want, out)
	}
}

// A check that did not pass stops everything that waits for the checks, also
// one that go test calls a success because it, or a part of it, never ran. The
// run names it and shows what it said, and not what the others said.
func TestARuleCheckThatHasNotPassedFailsTheRun(t *testing.T) {
	t.Parallel()
	const named = "not passed: example.test/sample/part TestWhoWrites\n"
	for _, tc := range []struct {
		name, file string
		want       []string
	}{
		{"fails", sampleTest("part", "TestWhoWrites", `t.Fatal("a kind has no writer")`),
			[]string{named, "a kind has no writer"}},
		{"is skipped", sampleTest("part", "TestWhoWrites", `t.Skip("no database here")`),
			[]string{named, "no database here"}},
		{"is skipped in part", sampleTest("part", "TestWhoWrites", `t.Run("kinds", func(t *testing.T) { t.Skip("no database here") })`),
			[]string{named, "no database here"}},
		{"is left out by a build tag", "//go:build never\n\n" + sampleTest("part", "TestWhoWrites", ""),
			[]string{"not run: example.test/sample/part TestWhoWrites\n"}},
		{"ends the program", sampleTest("part", "TestWhoWrites", `panic("a kind is nil")`),
			[]string{named, "a kind is nil"}},
		{"leaves the program", sampleTest("part", "TestWhoWrites", `os.Exit(1)`),
			[]string{named}},
		{"passes in a program that fails", sampleTest("part", "TestWhoWrites", "") + "\nfunc TestMain(m *testing.M) { m.Run(); println(\"a file is left open\"); os.Exit(1) }\n",
			[]string{"a file is left open", "FAIL\texample.test/sample/part"}},
		{"does not compile", sampleTest("part", "TestWhoWrites", `t.Fatal(missing)`),
			[]string{"not run: example.test/sample/part\n", "undefined: missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := sampleRepository(t, map[string]string{
				"tests/repo/layout_test.go":    sampleTest("repo", "TestLayout", ""),
				"part/part_test.go":            sampleTest("part", "TestPart", ""),
				"part/who_reads_gate_test.go":  sampleTest("part", "TestWhoReads", `t.Log("every kind has a reader")`),
				"part/who_writes_gate_test.go": tc.file,
			})
			out, err := inSample(t, repo, nil, "make", "check-rules")
			if err == nil {
				t.Errorf("make check-rules succeeded:\n%s", out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("the output does not hold %q:\n%s", want, out)
				}
			}
			for _, passed := range []string{"TestLayout", "TestWhoReads", "every kind has a reader"} {
				if strings.Contains(out, passed) {
					t.Errorf("the output holds %q, of a check that did not fail:\n%s", passed, out)
				}
			}
		})
	}
	t.Run("there is none", func(t *testing.T) {
		t.Parallel()
		repo := sampleRepository(t, map[string]string{"part/part_test.go": sampleTest("part", "TestPart", "")})
		if out, err := inSample(t, repo, nil, "make", "check-rules"); err == nil || !strings.Contains(out, "found no check") {
			t.Errorf("want a run without a check to fail and say so, got %v\n%s", err, out)
		}
	})
	// The checks in it cannot be found, so they cannot be missed either.
	for what, name := range map[string]string{"a folder": "tests/repo", "a file": "tests/repo/layout_test.go"} {
		t.Run("stands in "+what+" that cannot be read", func(t *testing.T) {
			t.Parallel()
			repo := sampleRepository(t, map[string]string{
				"part/who_reads_gate_test.go": sampleTest("part", "TestWhoReads", ""),
				"tests/repo/layout_test.go":   sampleTest("repo", "TestLayout", brokenRule),
			})
			closed := filepath.Join(repo, name)
			if err := os.Chmod(closed, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(closed, 0o700) })
			out, err := inSample(t, repo, nil, "make", "check-rules")
			// Whoever may read everything is told of the broken rule in it.
			told := strings.Contains(out, name) || strings.Contains(out, "a kind has no writer")
			if err == nil || !told {
				t.Errorf("want a failure that names %s, got %v\n%s", name, err, out)
			}
		})
	}
}

// A check that reads a file of another module says what is true now, not what
// was true when it last ran.
func TestARuleCheckIsNotAnsweredFromAnEarlierRun(t *testing.T) {
	t.Parallel()
	repo := sampleRepository(t, map[string]string{
		"part/source_gate_test.go": sampleTest("part", "TestSource", `if source, err := os.ReadFile("../main.go"); err != nil || strings.Contains(string(source), "forbidden") {
		t.Fatal("the source of the program does what it must not", err)
	}`),
	})
	if out, err := inSample(t, repo, nil, "make", "check-rules"); err != nil {
		t.Fatalf("make check-rules: %v\n%s", err, out)
	}
	writeFile(t, filepath.Join(repo, "main.go"), "package main\n\nfunc main() {} // forbidden\n")
	if out, err := inSample(t, repo, nil, "make", "check-rules"); err == nil {
		t.Errorf("make check-rules still passes over the changed source:\n%s", out)
	}
}

// These settings of the shell a program is built from do not reach a check:
// those for a node or its database, for the platform or the workspace of a
// build, for every go command, for the language and for every script. How much
// runs at once is the person's to say.
func TestTheseSettingsDoNotReachTheRuleChecks(t *testing.T) {
	t.Parallel()
	another := filepath.Join(t.TempDir(), "go.work")
	writeFile(t, another, "go 1.26\n")
	for name, env := range map[string][]string{
		"for a node":            {"MEMQL_DATABASE_DSN=postgres://nobody@127.0.0.1:1/none", "MEMQL_REQUIRE_DB=1", "MEMQL_DSL_ALLOW_SKIPS=1"},
		"another platform":      {"GOOS=plan9", "GOARCH=386"},
		"no workspace":          {"GOWORK=off"},
		"another workspace":     {"GOWORK=" + another},
		"for every go command":  {"GOFLAGS=-trimpath -json -p=3 -run=none", "WANT=-count=1 -p=3"},
		"two flags in one word": {"GOFLAGS=-p=3\r-json --p=4", "WANT=-count=1 --p=4"},
		"a language of its own": {"LC_ALL=en_US.US-ASCII"},
		"for every shell":       {"BASH_ENV=/dev/null", "CDPATH=/", "GREP_OPTIONS=--color=always", "POSIXLY_CORRECT=1", "SHELLOPTS=xtrace"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := sampleRepository(t, map[string]string{
				"part/settings_gate_test.go": sampleTest("part", "TestSettings", `t.Log("\xff is no letter in some languages")
	for _, set := range os.Environ() {
		// Only the name: what it is set to can be a key.
		name, _, _ := strings.Cut(set, "=")
		if strings.HasPrefix(name, "MEMQL_") || strings.Contains(" BASH_ENV CDPATH GREP_OPTIONS POSIXLY_CORRECT SHELLOPTS ", " "+name+" ") {
			t.Errorf("%s reached the check", name)
		}
	}
	if want := os.Getenv("WANT"); want != "" && os.Getenv("GOFLAGS") != want {
		t.Errorf("GOFLAGS is %q, want %q", os.Getenv("GOFLAGS"), want)
	}`),
			})
			if out, err := inSample(t, repo, env, "make", "check-rules"); err != nil {
				t.Errorf("make check-rules: %v\n%s", err, out)
			}
		})
	}
}

// A check is a test, with a name of its own in its folder. Of two that share a
// name, a build tag can leave one out without a word, and an example or a fuzz
// test is none that is looked for. The run fails over these and names them.
func TestOnlyATestWithANameOfItsOwnIsARuleCheck(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"two of one name": {map[string]string{
			"part/who_writes_gate_test.go":         "//go:build !identity\n\n" + sampleTest("part", "TestWhoWrites", ""),
			"part/who_writes_sign_in_gate_test.go": "//go:build identity\n\n" + sampleTest("part", "TestWhoWrites", brokenRule),
		}, "./part TestWhoWrites"},
		"an example": {map[string]string{
			"part/names_gate_test.go": "package part\n\nfunc Example_names() {\n\tprintln(\"a kind has no name\")\n\t// Output: every kind has a name\n}\n",
		}, "./part Example_names"},
		"a fuzz test": {map[string]string{
			"part/names_gate_test.go": "package part\n\nimport \"testing\"\n\nfunc FuzzNames(f *testing.F) { f.Error(\"a kind has no name\") }\n",
		}, "./part FuzzNames"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.files["part/who_reads_gate_test.go"] = sampleTest("part", "TestWhoReads", "")
			repo := sampleRepository(t, tc.files)
			if out, err := inSample(t, repo, nil, "make", "check-rules"); err == nil || !strings.Contains(out, tc.want) {
				t.Errorf("want a failure that names %q, got %v\n%s", tc.want, err, out)
			}
		})
	}
}

// make nodes checks the rules before it builds, and builds neither program when
// one is broken, whatever make is told to do about a failure.
func TestNodesAreBuiltOnceTheRuleChecksHavePassed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, check    string
		command        []string
		built, ignores bool
	}{
		{name: "kept", check: `if _, err := os.Stat("../bin"); err == nil {
		t.Error("a program was there before its rules were checked")
	}`, command: []string{"make", "nodes"}, built: true},
		{name: "broken", check: brokenRule, command: []string{"make", "nodes"}},
		{name: "broken, and make keeps going", check: brokenRule, command: []string{"make", "-k", "-j4", "nodes"}},
		// Told to ignore errors, make reports none.
		{name: "broken, and make ignores errors", check: brokenRule, command: []string{"make", "-i", "nodes"}, ignores: true},
		{name: "broken, and the checks count as made", check: brokenRule, command: []string{"make", "-o", "check-rules", "nodes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := withRule(t, tc.check)
			out, err := inSample(t, repo, nil, tc.command...)
			if (err == nil) != (tc.built || tc.ignores) {
				t.Errorf("%v: %v\n%s", tc.command, err, out)
			}
			want := map[bool]int{true: 2}[tc.built]
			if built := nodesIn(repo); len(built) != want {
				t.Errorf("built %q, want %d programs\n%s", built, want, out)
			}
		})
	}
}

// A development instance is built from the working tree, so the rules are
// checked before its cluster is created and before anything is kept for it. An
// instance of published images builds nothing.
func TestLocalUpChecksTheRulesOfWhatItBuilds(t *testing.T) {
	t.Parallel()
	pin := func(role string) string {
		return fmt.Sprintf(`"%s":"registry.example.test/releases/%s@sha256:%s"`, role, role, strings.Repeat("a", 64))
	}
	pins := filepath.Join(t.TempDir(), "pins.json")
	writeFile(t, pins, "{"+pin("identity")+","+pin("api")+","+pin("database")+"}")
	for _, tc := range []struct {
		name, check, pins string
		creates           bool
	}{
		{"kept", "", "", true},
		{"broken", brokenRule, "", false},
		{"published images", brokenRule, pins, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			created, out := localUp(t, withRule(t, tc.check), tc.pins, "make", "local-up")
			if created != tc.creates {
				t.Errorf("cluster created %v, want %v\n%s", created, tc.creates, out)
			}
			if broken := strings.Contains(out, "a kind has no writer"); broken != (tc.name == "broken") {
				t.Errorf("the output names the broken rule: %v\n%s", broken, out)
			}
		})
	}
}

// A repository of one module has no workspace, and its rules are checked without
// one: a workspace in a folder above it is not its own.
func TestARepositoryWithoutAWorkspaceIsCheckedWithoutOne(t *testing.T) {
	t.Parallel()
	repo := sampleRepository(t, map[string]string{"tests/repo/layout_test.go": sampleTest("repo", "TestLayout", "")})
	if err := os.Rename(filepath.Join(repo, "go.work"), filepath.Join(filepath.Dir(repo), "go.work")); err != nil {
		t.Fatal(err)
	}
	if out, err := inSample(t, repo, nil, "make", "check-rules"); err != nil {
		t.Errorf("make check-rules: %v\n%s", err, out)
	}
}

// Another repository reads this one's script into one of its own, out of the folder
// that go keeps a module in. The rules checked are its own then, and the flags the
// ones that go-flags.sh names, which stands beside the script that is read in. It is
// started at the root of that repository, as make does, or from the folder above.
func TestAnotherRepositoryIsCheckedByTheScriptOfThisOne(t *testing.T) {
	t.Parallel()
	engine := filepath.Join(t.TempDir(), "the engine@v1.2.3")
	for _, name := range []string{"check-rules.sh", "go-flags.sh"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(engine, "scripts", name), string(data))
	}
	const flags = `if set := os.Getenv("GOFLAGS"); set != "-count=1 -p=3" {
		t.Errorf("the check runs with GOFLAGS %q", set)
	}
	`
	for rule, kept := range map[string]bool{"": true, brokenRule: false} {
		for _, above := range []bool{false, true} {
			t.Run(fmt.Sprintf("kept %v, from above %v", kept, above), func(t *testing.T) {
				t.Parallel()
				repo, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
				writeFile(t, filepath.Join(repo, "go.mod"), "module example.test/another\n\ngo 1.26\n")
				writeFile(t, filepath.Join(repo, "tests/repo/layout_test.go"), sampleTest("repo", "TestLayout", flags+rule))
				// The go it checks with may be a function of its own.
				writeFile(t, filepath.Join(repo, "scripts/check-rules.sh"), `set -euo pipefail
own_go() { go "$@"; }
GO=own_go passed=no
source "$ENGINE/scripts/check-rules.sh"
[[ $passed == yes ]]
`)
				at, script, read := repo, "scripts/check-rules.sh", engine
				if above {
					at, script = filepath.Dir(repo), filepath.Join(filepath.Base(repo), script)
					var err error
					if read, err = filepath.Rel(at, engine); err != nil {
						t.Fatal(err)
					}
				}
				out, err := inSample(t, at, []string{"ENGINE=" + read, "RAN=" + ran, "GOFLAGS=-trimpath -p=3"}, "bash", "-p", script)
				if (err == nil) != kept {
					t.Errorf("the checks of the other repository: %v\n%s", err, out)
				}
				if names, _ := os.ReadFile(ran); string(names) != "TestLayout\n" {
					t.Errorf("the checks that ran are %q\n%s", names, out)
				}
				if broken := strings.Contains(out, "a kind has no writer"); broken == kept {
					t.Errorf("the output names the broken rule: %v\n%s", broken, out)
				}
			})
		}
	}
}

// localNode runs the whole start of a development instance of a repository, with
// tools that say yes to everything, and gives the node program that went into
// its image, nil when there was none.
func localNode(t *testing.T, repo string, env []string, forMake ...string) (node []byte, out string, err error) {
	t.Helper()
	bin := t.TempDir()
	built := filepath.Join(bin, "built")
	for name, body := range map[string]string{
		"docker": `case "$1" in
ps) echo NAMES install ;;
port) echo 127.0.0.1:1234 ;;
exec) cat >/dev/null ;;
build) for context in "$@"; do :; done; cp "$context/node" "$BUILT" ;;
esac`,
		"k3d": "exit 0",
		"kubectl": `case " $* " in
*' get nodes '*) printf arm64 ;;
*' get secret '*) echo '{"items": []}' ;;
*' apply -k '*) ;;
*' apply '*) cat >/dev/null ;;
esac`,
	} {
		writeFile(t, filepath.Join(bin, name), "#!/bin/sh\n"+body+"\n")
	}
	out, err = inSample(t, repo, append([]string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "BUILT=" + built, "LOCAL_INSTANCE=sample", "LOCAL_STATE=" + filepath.Join(bin, "state"),
		"LOCAL_DATABASE_MODE=dedicated", "LOCAL_DOMAIN=example.test", "LOCAL_IDENTITY_ORIGIN=https://identity.test", "LOCAL_NAMESPACE=sample",
		"LOCAL_REGISTRY_CONFIG=", "LOCAL_REGISTRY_NETWORK=", "LOCAL_IMAGE_PINS=", "DB_IMAGE=",
	}, env...), append([]string{"make", "local-up"}, forMake...)...)
	node, _ = os.ReadFile(built)
	return node, out, err
}

// What is built is what was checked: the source as it stands, in the workspace
// of its own repository. Another workspace, or a flag of go, can put something
// else in the place of a part, and a person can have set one for every command.
// It decides about neither the checks nor the build. How much go does at once is
// theirs to say.
func TestWhatIsBuiltIsWhatWasChecked(t *testing.T) {
	t.Parallel()
	const broken, alone = "a kind has no writer", "go build has -count=1\n"
	for _, setting := range []struct {
		name, forAll, forMake, flags string
	}{
		{"a workspace", "GOWORK=ELSEWHERE/go.work", "", alone},
		{"a workspace make is told of", "", "GOWORK=ELSEWHERE/go.work", alone},
		{"a workspace go has stored", "GOENV=ELSEWHERE/workspace.env", "", alone},
		{"a flag of go", "GOFLAGS=-p=2 -overlay=ELSEWHERE/overlay.json", "", "go build has -count=1 -p=2\n"},
		{"a flag of go make is told of", "", "GOFLAGS=-overlay=ELSEWHERE/overlay.json", alone},
		{"two flags in one word", "GOFLAGS=-p=2\r-overlay=ELSEWHERE/overlay.json", "", alone},
		{"two flags in one word make is told of", "", "GOFLAGS=-p=2\r-overlay=ELSEWHERE/overlay.json", alone},
		{"a flag go has stored", "GOENV=ELSEWHERE/flags.env", "", alone},
	} {
		// One check reads the source, as a check of the whole repository does, and
		// one goes by the part it is built with.
		for _, rule := range []struct{ name, here, elsewhere, check string }{
			{"kept", "", broken, `if source, err := os.ReadFile("../../part/part.go"); err != nil || !strings.Contains(string(source), "Problem = \"\"") {
		t.Error("the part does not keep the rule", err)
	}`},
			{"broken", broken, "", `if Problem != "" {
		t.Error(Problem)
	}`},
		} {
			for _, target := range []string{"nodes", "local-up"} {
				t.Run(rule.name+", "+setting.name+", "+target, func(t *testing.T) {
					t.Parallel()
					part := func(problem string) string { return fmt.Sprintf("package part\n\nconst Problem = %q\n", problem) }
					// Go finds a file by the folder's own name, which a link can hide.
					repo, err := filepath.EvalSymlinks(sampleRepository(t, map[string]string{
						"main.go":                             "package main\n\nimport \"example.test/sample/part\"\n\nfunc main() { println(part.Problem) }\n",
						"part/part.go":                        part(rule.here),
						"tests/repo/part.go":                  "package repo\n\nimport \"example.test/sample/part\"\n\nconst Problem = part.Problem\n",
						"tests/repo/who_writes_test.go":       sampleTest("repo", "TestWhoWrites", rule.check),
						"deploy/instance/dedicated/base.yaml": "",
					}))
					if err != nil {
						t.Fatal(err)
					}
					elsewhere, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					for name, body := range map[string]string{
						"go.work":       fmt.Sprintf("go 1.26\n\nuse (\n\t%q\n\t./part\n)\n", repo),
						"part/go.mod":   "module example.test/sample/part\n\ngo 1.26\n",
						"part/part.go":  part(rule.elsewhere),
						"overlay.json":  fmt.Sprintf(`{"Replace": {%q: %q}}`, repo+"/part/part.go", elsewhere+"/part/part.go"),
						"flags.env":     "GOFLAGS=-overlay=" + elsewhere + "/overlay.json\n",
						"workspace.env": "GOWORK=" + elsewhere + "/go.work\n",
						"go":            "#!/bin/sh\nif [ \"$1\" = build ]; then echo \"go build has\" $GOFLAGS; fi\nexec go \"$@\"\n",
					} {
						writeFile(t, filepath.Join(elsewhere, name), body)
					}
					named := func(set string) []string {
						if set == "" {
							return nil
						}
						return []string{strings.ReplaceAll(set, "ELSEWHERE", elsewhere)}
					}
					env := append([]string{"GO=" + elsewhere + "/go"}, named(setting.forAll)...)

					programs, out, want := map[string][]byte{}, "", 1
					if target == "nodes" {
						want = 2
						out, err = inSample(t, repo, env, append([]string{"make", "nodes"}, named(setting.forMake)...)...)
						for _, name := range nodesIn(repo) {
							programs[name], _ = os.ReadFile(filepath.Join(repo, "bin", name))
						}
					} else {
						var node []byte
						if node, out, err = localNode(t, repo, env, named(setting.forMake)...); node != nil {
							programs["node"] = node
						}
					}

					if kept := rule.here == ""; !kept {
						if err == nil || len(programs) > 0 || !strings.Contains(out, broken) {
							t.Errorf("%v, and %d programs built, want none and the rule by its name\n%s", err, len(programs), out)
						}
						return
					}
					if err != nil || len(programs) != want || strings.Count(out, setting.flags) != want {
						t.Errorf("%v, and %d programs built, want %d, each with %q\n%s", err, len(programs), want, setting.flags, out)
					}
					for name, program := range programs {
						if strings.Contains(string(program), broken) {
							t.Errorf("%s was built with a part that nobody checked", name)
						}
					}
				})
			}
		}
	}
}

// Of the caller's flags of go, one that says how much runs at once is taken and
// nothing else, whatever a word has in it that go reads as the end of one.
func TestOnlyHowMuchRunsAtOnceIsTakenOfTheFlagsOfGo(t *testing.T) {
	t.Parallel()
	script, err := filepath.Abs("go-flags.sh")
	if err != nil {
		t.Fatal(err)
	}
	for set, want := range map[string]string{
		"":                              "",
		"-p=8":                          " -p=8",
		"  -trimpath --p=12\t-p=3 -v":   " --p=12 -p=3",
		"-p= -p -p=x -p=2x -p=-1 -pp=2": "",
		"-p=2,-v -p='2' ---p=2 p=2":     "",
		"-p=2\r-v -p=2\v-v -p=2\f-v":    "",
		"-p=2\u00a0-v -p=2\u0085-v":     "",
		"-p=* -p=? *":                   "",
	} {
		// A file that the words would match, if they were read as patterns.
		at := t.TempDir()
		writeFile(t, filepath.Join(at, "-p=5"), "")
		if out, err := inSample(t, at, []string{"GOFLAGS=" + set}, "bash", "-p", script); err != nil || out != "-count=1"+want+"\n" {
			t.Errorf("GOFLAGS %q: %v, %q, want %q", set, err, out, "-count=1"+want)
		}
	}
}

// None of shellSettings lets a program past a broken rule or holds one up whose
// rules are kept: the source that is built is the source that is checked, to the
// end.
func TestShellSettingsDoNotDecideAboutARule(t *testing.T) {
	t.Parallel()
	for _, name := range shellSettings {
		for _, kept := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, kept %v", name, kept), func(t *testing.T) {
				t.Parallel()
				repo, checkout := withRule(t, brokenRule), withRule(t, "")
				if kept {
					repo, checkout = checkout, repo
				}
				said := ""
				for _, target := range []string{"check-rules", "nodes"} {
					out, err := inSample(t, repo, nil, withSetting(t, name, checkout, "make", target)...)
					if (err == nil) != kept {
						t.Errorf("make %s: %v\n%s", target, err, out)
					}
					said += out
				}
				if built := nodesIn(repo); len(built) != map[bool]int{true: 2}[kept] {
					t.Errorf("make nodes built %q\n%s", built, said)
				}
				// A shell that leaves every script at once leaves local-up as well.
				if name != "BASH_ENV" {
					created, out := localUp(t, repo, "", withSetting(t, name, checkout, "make", "local-up")...)
					if created != kept {
						t.Errorf("make local-up: cluster created %v\n%s", created, out)
					}
					said += out
				}
				if !kept && !strings.Contains(said, "a kind has no writer") {
					t.Errorf("the output does not name the broken rule:\n%s", said)
				}
			})
		}
	}
}

// A shell can end early and still report success. The rules are kept when the
// script has said so in its last line, and not before.
func TestRuleChecksThatEndEarlyHaveNotPassed(t *testing.T) {
	t.Parallel()
	repo := withRule(t, "")
	script := filepath.Join(repo, "scripts/check-rules.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	writeFile(t, script, strings.Join(lines[:len(lines)-1], "\n")+"\n")
	out, err := inSample(t, repo, nil, "make", "nodes")
	if built := nodesIn(repo); err == nil || len(built) > 0 {
		t.Errorf("without its last line: %v, built %q\n%s", err, built, out)
	}
}
