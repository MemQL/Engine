package app

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNewAppLogsTheBuildIdentity is the memql#4486 regression.
//
// The value was already in the binary (core/buildinfo, memql#3998) and nothing
// printed it, so "what version is running?" was answered by mapping a live
// image digest back to a registry tag. This asserts the line exists and names a
// version.
func TestNewAppLogsTheBuildIdentity(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	t.Setenv("MEMQL_NODE_TYPE", "bff")
	t.Setenv("MEMQL_NODE_ID", "bff-test-0")

	_ = newApp(log, "ignored", Overrides{})

	var line map[string]any
	var found bool
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if raw == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			continue
		}
		if msg, _ := m["msg"].(string); strings.Contains(msg, "build identity") {
			line, found = m, true
			break
		}
	}
	if !found {
		t.Fatalf("newApp logged no build-identity line. Without it a running cluster cannot state what it is running, "+
			"which is memql#4486 exactly. Got:\n%s", buf.String())
	}

	if v, _ := line["version"].(string); v == "" {
		t.Errorf("build-identity line names no version: %v", line)
	}
	if nt, _ := line["nodeType"].(string); nt != "bff" {
		t.Errorf("build-identity nodeType = %q, want %q", nt, "bff")
	}
	if id, _ := line["nodeId"].(string); id != "bff-test-0" {
		t.Errorf("build-identity nodeId = %q, want %q", id, "bff-test-0")
	}
}

// TestNewAppSurvivesANilLogger pins the guard. newApp is called from both node
// builders and from tests; a nil logger must not panic the process on the line
// whose whole job is to be present.
func TestNewAppSurvivesANilLogger(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("newApp(nil logger) panicked: %v", r)
		}
	}()
	_ = newApp(nil, "v", Overrides{})
}

// TestEveryNodeTypeBuildRoutesThroughNewApp is the gate that matters more than
// the one above, and it is a SOURCE scan on purpose.
//
// Each app/build_<node>.go sits behind its own build tag, so a test binary
// compiled for one node type cannot even see the other's Build. The builders
// they hand off to are untagged (build.go), and reading both as TEXT is what
// makes the claim cover every node type at once: every builder calls newApp,
// and every Build hands off to a builder. A new node type that constructs an
// App by hand, or a refactor that inlines newApp into one builder, loses its
// boot line silently -- the node starts, serves traffic, and says nothing
// about itself, which is discovered during an incident.
func TestEveryNodeTypeBuildRoutesThroughNewApp(t *testing.T) {
	calls := func(fn *ast.FuncDecl) map[string]bool {
		called := map[string]bool{}
		ast.Inspect(fn, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if ident, ok := call.Fun.(*ast.Ident); ok {
					called[ident.Name] = true
				}
			}
			return true
		})
		return called
	}
	parse := func(path string) *ast.File {
		t.Helper()
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		return file
	}

	builders := map[string]bool{}
	for _, decl := range parse("build.go").Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "build") || !strings.HasSuffix(fn.Name.Name, "Node") {
			continue
		}
		builders[fn.Name.Name] = true
		if !calls(fn)["newApp"] {
			t.Errorf("build.go: %s does not call newApp.\n"+
				"newApp is where the build-identity boot line is written (memql#4486), and it is there "+
				"BECAUSE it is the one constructor every node type shares. A builder that assembles an App "+
				"another way starts a node that never states its version or commit -- silently, and green in "+
				"every test.", fn.Name.Name)
		}
	}
	// A count assertion, because the loop above passes vacuously if the names
	// stop matching -- an empty scan reads exactly like a clean one.
	if len(builders) != 3 {
		t.Errorf("found %d node builders in build.go, want the sign-in, API and app node builders", len(builders))
	}

	matches, err := filepath.Glob("build_*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	var checked int
	for _, path := range matches {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		for _, decl := range parse(path).Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "Build" {
				continue
			}
			checked++
			handsOff := false
			for name := range calls(fn) {
				if builders[name] {
					handsOff = true
				}
			}
			if !handsOff {
				t.Errorf("%s: Build() hands off to no node builder in build.go, so nothing proves it routes "+
					"through newApp", path)
			}
		}
	}
	if checked != 2 {
		t.Errorf("scanned %d Build() constructors across app/build_*.go, want the sign-in and API nodes'. "+
			"A gate that examines nothing reports success about nothing.", checked)
	}
}
