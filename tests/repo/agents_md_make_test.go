package repo

// agents_md_make_test.go -- every command goes through make.
//
// A repository of the project is worked through its Makefile: `make test`,
// `make build` and the rest. So every command AGENTS.md teaches -- a row of its
// Commands table, or a line of one of its code blocks -- is `make <target>`,
// and the Makefile has every target it names. A new command is a new target,
// added in the same change. The same check is in every repository; this file
// needs nothing else from the repository it is in.

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestAgentsMdTeachesOnlyMakeTargets holds this repository to the rule.
func TestAgentsMdTeachesOnlyMakeTargets(t *testing.T) {
	md, err := os.ReadFile("../../AGENTS.md")
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}
	taught, problems := checkMakeRule(string(md), string(mk))
	if len(taught) == 0 {
		t.Fatal("AGENTS.md teaches no command: its Commands table must name the make targets a developer runs")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestTheMakeRuleCatchesWhatItIsFor runs the check on documents that keep the
// rule and on documents that break it.
func TestTheMakeRuleCatchesWhatItIsFor(t *testing.T) {
	makefile := strings.Join([]string{
		"GO ?= go",
		"PKGS := ./...",
		".PHONY: build test",
		"",
		"## Build.",
		"build:",
		"\t$(GO) build $(PKGS)",
		"",
		"test: build",
		"\t$(GO) test $(PKGS)",
	}, "\n")
	table := func(cmds ...string) string {
		md := "# AGENTS.md\n\n## Commands\n\n| Command | What it does |\n|---|---|\n"
		for _, c := range cmds {
			md += "| `" + c + "` | something |\n"
		}
		return md + "\n## Rules\n\nA bare `go test ./...` misses modules.\n"
	}
	for _, tc := range []struct {
		name string
		md   string
		want string // a phrase the one problem must hold; "" means no problem
	}{
		{"a target the Makefile has", table("make test"), ""},
		{"two targets, a variable and a flag", table("make -k build test GO=go1.27"), ""},
		{"an environment variable before make", table("MEMQL_DATABASE_DSN=postgres://h/db make test"), ""},
		{"a go command", table("go test ./..."), "is not `make <target>`"},
		{"a script", table("bash scripts/test.sh"), "is not `make <target>`"},
		{"a target the Makefile lacks", table("make lint"), "has no target `lint`"},
		{"a variable is not a target", table("make PKGS"), "has no target `PKGS`"},
		{"a special target is not one either", table("make .PHONY"), "has no target `.PHONY`"},
		{"make on its own", table("make"), "names no target"},
		{"a code block", table("make test") + "\n```bash\n$ docker build deploy/db-image\n```\n", "is not `make <target>`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			taught, problems := checkMakeRule(tc.md, makefile)
			if len(taught) == 0 {
				t.Fatal("found no command to check")
			}
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("want no problem, got %q", problems)
				}
				return
			}
			if len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
				t.Fatalf("want one problem holding %q, got %q", tc.want, problems)
			}
		})
	}
}

// taughtCommand is one command AGENTS.md teaches, and its line.
type taughtCommand struct {
	text string
	line int
}

// checkMakeRule returns the commands md teaches and what is wrong with them
// against the Makefile mk.
func checkMakeRule(md, mk string) ([]taughtCommand, []string) {
	targets := makefileTargets(mk)
	taught := taughtCommands(md)
	var problems []string
	for _, c := range taught {
		fields := strings.Fields(c.text)
		for len(fields) > 0 && strings.Contains(fields[0], "=") {
			fields = fields[1:] // VAR=value before the command
		}
		if len(fields) == 0 || fields[0] != "make" {
			problems = append(problems, fmt.Sprintf("AGENTS.md:%d teaches `%s`, which is not `make <target>`: "+
				"every command goes through the Makefile, so make it a target and teach that", c.line, c.text))
			continue
		}
		named := 0
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "-") || strings.Contains(f, "=") {
				continue // a flag, or a variable
			}
			named++
			if !targets[f] {
				problems = append(problems, fmt.Sprintf("AGENTS.md:%d teaches `%s`, but the Makefile has no target `%s`",
					c.line, c.text, f))
			}
		}
		if named == 0 {
			problems = append(problems, fmt.Sprintf("AGENTS.md:%d teaches `%s`, which names no target: name the one it runs",
				c.line, c.text))
		}
	}
	return taught, problems
}

// taughtCommands returns the commands md teaches: the first cell of each row of
// its "## Commands" table, and each line of its code blocks.
func taughtCommands(md string) []taughtCommand {
	var out []taughtCommand
	inCommands, inBlock := false, false
	code := regexp.MustCompile("`([^`]+)`")
	for i, raw := range strings.Split(md, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "```") {
			inBlock = !inBlock
			continue
		}
		if inBlock {
			line = strings.TrimSpace(strings.TrimPrefix(line, "$ "))
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, taughtCommand{text: line, line: i + 1})
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			inCommands = regexp.MustCompile(`^##\s+Commands\s*$`).MatchString(line)
			continue
		}
		if !inCommands || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for _, m := range code.FindAllStringSubmatch(cells[0], -1) {
			out = append(out, taughtCommand{text: strings.TrimSpace(m[1]), line: i + 1})
		}
	}
	return out
}

// makefileTargets returns the targets the Makefile's rules name. An assignment
// (VAR := value) is not a rule, and a special target (.PHONY) or a pattern
// (%.o) is not a target a developer runs.
func makefileTargets(mk string) map[string]bool {
	rule := regexp.MustCompile(`^([^\s#:=][^:=]*?)\s*::?(\s|$)`)
	targets := map[string]bool{}
	for _, line := range strings.Split(mk, "\n") {
		m := rule.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, name := range strings.Fields(m[1]) {
			if !strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "%$") {
				targets[name] = true
			}
		}
	}
	return targets
}
