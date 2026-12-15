package repo

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestAgentsMdTestCommandReachesEveryModule fails when AGENTS.md tells how to run
// the tests with a command that misses a package of any module.
//
// This repository is a workspace of modules. A relative pattern such as ./...
// stops at the module it starts in, so `go test ./...` reports ok while whole
// modules were never compiled. The Makefile's ALL_PKGS is the module path
// pattern, which reaches every module go.work lists, and `make test` runs it.
// The packages it must reach are listed module by module from every go.mod in
// the tree, so a module missing from go.work fails here too.
func TestAgentsMdTestCommandReachesEveryModule(t *testing.T) {
	md, err := os.ReadFile(filepath.Join(root, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}
	cmds := documentedTestCommands(string(md))
	if len(cmds) == 0 {
		t.Fatal("AGENTS.md names no test command: it must say how to run every test")
	}

	want := packagesOfEveryModule(t)
	checked := 0
	for _, cmd := range cmds {
		patterns, ok := resolvePatterns(t, cmd.text)
		if !ok || !claimsWholeTree(patterns) {
			continue
		}
		checked++
		got := goList(t, root, patterns)
		var missing []string
		for pkg := range want {
			if !got[pkg] {
				missing = append(missing, pkg)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			t.Errorf("AGENTS.md:%d documents `%s`, which misses %d package(s): %s\n"+
				"Document `make test`, whose module path pattern reaches every module, "+
				"and list every module in go.work.",
				cmd.line, cmd.text, len(missing), strings.Join(missing, ", "))
		}
	}
	if checked == 0 {
		t.Fatalf("none of the test commands AGENTS.md names runs every test: %s", summarise(cmds))
	}
}

// packagesOfEveryModule lists the packages of each module in the tree, one
// module at a time: inside a module, ./... stops at the modules nested in it.
func packagesOfEveryModule(t *testing.T) map[string]bool {
	t.Helper()
	all := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root {
			if name := d.Name(); name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			for pkg := range goList(t, filepath.Dir(path), []string{"./..."}) {
				all[pkg] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree for go.mod files: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("found no package in any module, so this check examined nothing")
	}
	return all
}

func claimsWholeTree(patterns []string) bool {
	moduleWide, _ := makefileAllPkgs()
	for _, p := range patterns {
		if p == "./..." || p == "all" || (moduleWide != "" && p == moduleWide) {
			return true
		}
	}
	return false
}

type documentedCommand struct {
	text string
	line int
}

func summarise(cmds []documentedCommand) string {
	var parts []string
	for _, c := range cmds {
		parts = append(parts, fmt.Sprintf("AGENTS.md:%d `%s`", c.line, c.text))
	}
	return strings.Join(parts, "; ")
}

var goTestLine = regexp.MustCompile(`(?:^|` + "`" + `)((?:[A-Z][A-Z0-9_]*=\S+\s+)*(?:go test|make test)\b[^` + "`" + `\n]*)`)

// documentedTestCommands finds the test commands a document names, leaving out
// the lines that tell the reader not to use a form.
func documentedTestCommands(md string) []documentedCommand {
	var out []documentedCommand
	for i, raw := range strings.Split(md, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || isCounterExample(line) {
			continue
		}
		for _, m := range goTestLine.FindAllStringSubmatch(raw, -1) {
			cmd := strings.TrimSpace(m[1])
			if idx := strings.Index(cmd, " #"); idx >= 0 {
				cmd = strings.TrimSpace(cmd[:idx])
			}
			out = append(out, documentedCommand{text: cmd, line: i + 1})
		}
	}
	return out
}

func isCounterExample(line string) bool {
	lower := strings.ToLower(line)
	for _, marker := range []string{
		"do not", "don't", "not `go test", "rather than", "instead of",
		"misses", "does not run", "does not cover", "not the way",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// resolvePatterns returns the package patterns a documented command runs:
// `make test` runs the Makefile's ALL_PKGS.
func resolvePatterns(t *testing.T, cmd string) ([]string, bool) {
	t.Helper()
	fields := strings.Fields(cmd)
	for len(fields) > 0 && strings.Contains(fields[0], "=") && !strings.HasPrefix(fields[0], "-") {
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return nil, false
	}
	if fields[0] == "make" {
		pat, err := makefileAllPkgs()
		if err != nil {
			t.Errorf("AGENTS.md documents `%s`, but the Makefile's package selector could not be read: %v", cmd, err)
			return nil, false
		}
		return []string{pat}, true
	}
	var patterns []string
	for _, f := range fields[2:] {
		if strings.HasPrefix(f, "-") {
			continue
		}
		if strings.ContainsAny(f, "$()") {
			return nil, false
		}
		patterns = append(patterns, f)
	}
	return patterns, len(patterns) > 0
}

func makefileAllPkgs() (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		return "", err
	}
	vars := map[string]string{}
	assign := regexp.MustCompile(`^([A-Z_][A-Z0-9_]*)\s*:?=\s*(.+?)\s*$`)
	for _, line := range strings.Split(string(b), "\n") {
		if m := assign.FindStringSubmatch(line); m != nil {
			if _, seen := vars[m[1]]; !seen {
				vars[m[1]] = m[2]
			}
		}
	}
	all, ok := vars["ALL_PKGS"]
	if !ok {
		return "", fmt.Errorf("the Makefile has no ALL_PKGS assignment")
	}
	expanded := regexp.MustCompile(`\$\(([A-Z_][A-Z0-9_]*)\)`).ReplaceAllStringFunc(all, func(ref string) string {
		return vars[strings.TrimSuffix(strings.TrimPrefix(ref, "$("), ")")]
	})
	if strings.Contains(expanded, "$") {
		return "", fmt.Errorf("ALL_PKGS still holds an unexpanded variable: %s", expanded)
	}
	return expanded, nil
}

// goList runs `go list` in dir and returns the packages it prints.
func goList(t *testing.T, dir string, patterns []string) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, patterns...)...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		var stderr string
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = strings.TrimSpace(string(ee.Stderr))
		}
		t.Fatalf("go list %s, in %s: %v\n%s\n(A module that go.work does not list fails here.)",
			strings.Join(patterns, " "), dir, err, stderr)
	}
	pkgs := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			pkgs[line] = true
		}
	}
	return pkgs
}
