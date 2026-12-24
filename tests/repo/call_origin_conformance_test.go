package repo

// call_origin_conformance_test.go -- who may speak for the server.
//
// A record the server alone writes and a construct marked @serverOnly open for a
// call whose context carries the server's own origin
// (component/auth/call_origin.go). The mark is therefore worth what the list of
// those who may set it is worth, and this file is that list: a package that is
// not on it does not set the mark, and the packages every client's request
// comes in through never do, whatever the list says.
//
// The check reads the source and needs no database. It follows the mark where a
// function returns it or a package variable holds it: such a function sets the
// mark too, under whatever name and in whatever package it stands.
//
// It does not see a marked context that leaves a package on the list another
// way: passed to a function that the package was given, or inside a struct that
// it returns. Do neither. The marked context goes to the one call that needs it.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// modulePath is what every import path of this repository begins with.
const modulePath = "github.com/MemQL/Engine/"

// serverOrigin is where the mark is declared, and the names that set it there.
const serverOrigin = "component/auth"

var serverOriginNames = []string{"ContextWithInternalOrigin", "OriginInternal"}

// speaksForTheServer is every package that may set the mark, and for what. Each but
// the automations asks who its caller is before it does so, or is called by code that
// has. A new entry is a decision and comes with a test that shows as much, the way
// component/identity/adminops/gate_test.go asks every operation as every role.
var speaksForTheServer = map[string]string{
	"app":                             "reads the instance's settings and places somebody who signs in for the first time",
	"component/auth":                  "declares the mark, and reads the person a verified token names",
	"component/automations":           "runs the automations of the folders a node starts with, built in or mounted, whoever set them off, and a run of one that somebody writes on the instance carries a client's origin",
	"component/identity":              "writes what a sign-in leaves behind once its proof is checked: sessions, codes, credentials and entries",
	"component/identity/accounttoken": "writes the tokens of an account and ends them",
	"component/identity/adminops":     "does what an administrator may do to somebody else",
	"component/identity/badge":        "writes badges, notes their use and ends them",
	"component/identity/devicecode":   "writes the code a device waits on and what became of it",
	"component/identity/enrolment":    "writes the tickets a first passkey is enrolled with",
	"component/identity/pat":          "writes a person's tokens, notes their use and ends them",
	"component/identity/recoverykey":  "writes a person's recovery keys and uses them up",
	"component/identity/webauthn":     "writes passkeys, notes their use, renames and ends them",
	"component/memql":                 "materializes the seeds, and reads and writes the engine's own records of accounts",
	"integrations/accounts":           "moves an account",
	"integrations/groups":             "writes groups, memberships and their entries",
	"integrations/identity":           "gives rows a new owner, for the cluster owner alone",
	"integrations/rbac":               "writes roles, grants and their entries",
}

// neverForTheServer are the packages every client's request comes in through:
// each context there descends from one.
var neverForTheServer = []string{"component/grpc", "component/node"}

func TestOnlyTheseSpeakForTheServer(t *testing.T) {
	sources := map[string]string{}
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".." || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, file)
		sources[filepath.ToSlash(name)] = string(src)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) < 100 {
		t.Fatalf("read %d source files: the walk misses the tree", len(sources))
	}
	for _, problem := range checkServerOrigin(sources, speaksForTheServer) {
		t.Error(problem)
	}
}

// TestTheServerOriginRuleCatchesWhatItIsFor runs the check on sources that keep
// the rule and on sources that break it.
func TestTheServerOriginRuleCatchesWhatItIsFor(t *testing.T) {
	const store = `package store
import ("context"; "github.com/MemQL/Engine/component/auth")
func Write(ctx context.Context, run func(context.Context)) { run(auth.ContextWithInternalOrigin(ctx)) }
`
	for _, tc := range []struct {
		name, file, src string
		says            string // what the one problem must hold; "" means no problem
	}{
		{"a package that asks nobody for the server", "component/grpc/a.go", `package grpc
// auth.ContextWithInternalOrigin is not for this package.
func Handle() {}`, ""},
		{"a package on the list", "integrations/store/b.go", `package store
import "github.com/MemQL/Engine/component/auth"
var _ = auth.ContextWithInternalOrigin`, ""},
		{"a package that is not", "integrations/other/a.go", `package other
import ("context"; "github.com/MemQL/Engine/component/auth")
func do(ctx context.Context, run func(context.Context)) { run(auth.ContextWithInternalOrigin(ctx)) }`, "integrations/other/a.go:3"},
		{"a handler", "component/grpc/a.go", `package grpc
import ("context"; "github.com/MemQL/Engine/component/auth")
func do(ctx context.Context, run func(context.Context)) { run(auth.ContextWithInternalOrigin(ctx)) }`, "component/grpc/a.go:3"},
		{"a package below a handler's", "component/node/deep/a.go", `package deep
import other "github.com/MemQL/Engine/component/auth"
var mark = other.ContextWithInternalOrigin`, "component/node/deep/a.go:3"},
		{"the names brought in without their package", "component/node/a.go", `package node
import . "github.com/MemQL/Engine/component/auth"
var mark = ContextWithInternalOrigin`, "component/node/a.go:3"},
		{"the origin itself", "component/node/a.go", `package node
import "github.com/MemQL/Engine/component/auth"
var origin = auth.OriginInternal`, "component/node/a.go:3"},
		{"a marked context out of another package", "component/grpc/a.go", `package grpc
import ("context"; "github.com/MemQL/Engine/integrations/store")
func do(ctx context.Context, run func(context.Context)) { run(store.Marked(ctx)) }`, "component/grpc/a.go:3"},
		{"one that went through two", "component/grpc/a.go", `package grpc
import ("context"; "github.com/MemQL/Engine/integrations/store")
func do(ctx context.Context, run func(context.Context)) { run(store.Again(ctx)) }`, "component/grpc/a.go:3"},
		{"a method that hands one out", "integrations/store/b.go", `package store
import "context"
type Store struct{}
func (Store) Context(ctx context.Context) context.Context { return Marked(ctx) }`, "Store.Context"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := checkServerOrigin(map[string]string{
				"component/auth/call_origin.go": `package auth
import "context"
const OriginInternal = 1
func ContextWithInternalOrigin(ctx context.Context) context.Context { return ctx }
func Checked(ctx context.Context) context.Context { return ContextWithInternalOrigin(ctx) }`,
				"integrations/store/a.go": store + `
func Marked(ctx context.Context) context.Context { return auth.ContextWithInternalOrigin(ctx) }
func Again(ctx context.Context) context.Context { return Marked(ctx) }`,
				tc.file: tc.src,
			}, map[string]string{"component/auth": "declares it", "integrations/store": "checks first"})
			if tc.says == "" && len(problems) > 0 || tc.says != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.says)) {
				t.Fatalf("got %q, want one problem that says %q", problems, tc.says)
			}
		})
	}
	t.Run("the list itself", func(t *testing.T) {
		problems := checkServerOrigin(map[string]string{"integrations/store/a.go": store},
			map[string]string{"integrations/store": "checks first", "integrations/gone": "was there once", "component/grpc": "no"})
		if len(problems) != 2 || !strings.Contains(problems[0], "component/grpc") || !strings.Contains(problems[1], "integrations/gone") {
			t.Fatalf("got %q, want component/grpc and integrations/gone refused", problems)
		}
	})
}

// name is a package's name for something: the package's folder and the name.
type name struct{ folder, name string }

// checkServerOrigin reads the sources, given by their path in the repository,
// and says where one sets the server's mark that may not.
func checkServerOrigin(sources, may map[string]string) (problems []string) {
	fset := token.NewFileSet()
	type use struct {
		of name
		at token.Pos
	}
	type function struct {
		is      name   // what other code calls it by
		shown   string // with its receiver, if it has one
		method  bool
		returns bool // a context
		uses    []use
	}
	var functions []function
	byFolder := map[string][]use{}
	for _, file := range sortedKeys(sources) {
		folder := path.Dir(file)
		parsed, err := parser.ParseFile(fset, file, sources[file], parser.SkipObjectResolution)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		imports, dots := map[string]string{}, []string{folder}
		for _, spec := range parsed.Imports {
			from, _ := strconv.Unquote(spec.Path.Value)
			from = strings.TrimPrefix(from, modulePath)
			switch {
			case spec.Name == nil:
				imports[path.Base(from)] = from
			case spec.Name.Name == ".":
				dots = append(dots, from)
			default:
				imports[spec.Name.Name] = from
			}
		}
		// uses is every name a piece of code takes from this repository's
		// packages, its own included.
		uses := func(n ast.Node) (found []use) {
			var visit func(ast.Node) bool
			visit = func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && imports[x.Name] != "" {
						found = append(found, use{name{imports[x.Name], n.Sel.Name}, n.Pos()})
						return false
					}
					ast.Inspect(n.X, visit)
					return false
				case *ast.Ident:
					for _, from := range dots {
						found = append(found, use{name{from, n.Name}, n.Pos()})
					}
				}
				return true
			}
			ast.Inspect(n, visit)
			return found
		}
		for _, decl := range parsed.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Body == nil {
					continue
				}
				f := function{is: name{folder, decl.Name.Name}, shown: decl.Name.Name, uses: uses(decl.Body)}
				if decl.Recv != nil {
					f.method, f.shown = true, receiver(decl)+"."+decl.Name.Name
				}
				if decl.Type.Results != nil {
					for _, result := range decl.Type.Results.List {
						selected, ok := result.Type.(*ast.SelectorExpr)
						if ok && selected.Sel.Name == "Context" {
							f.returns = true
						}
					}
				}
				functions = append(functions, f)
				byFolder[folder] = append(byFolder[folder], f.uses...)
			case *ast.GenDecl:
				if decl.Tok != token.VAR && decl.Tok != token.CONST {
					continue
				}
				for _, spec := range decl.Specs {
					spec := spec.(*ast.ValueSpec)
					var used []use
					for _, value := range spec.Values {
						used = append(used, uses(value)...)
					}
					for _, declared := range spec.Names {
						functions = append(functions, function{is: name{folder, declared.Name}, shown: declared.Name, returns: true, uses: used})
					}
					byFolder[folder] = append(byFolder[folder], used...)
				}
			}
		}
	}

	// marks is every name that sets the mark: those that declare it, and
	// whatever hands out a context one of them made.
	marks := map[name]bool{}
	for _, declared := range serverOriginNames {
		marks[name{serverOrigin, declared}] = true
	}
	set := func(uses []use) bool {
		return slices.ContainsFunc(uses, func(u use) bool { return marks[u.of] })
	}
	for grew := true; grew; {
		grew = false
		for _, f := range functions {
			if !f.returns || marks[f.is] || !set(f.uses) {
				continue
			}
			if f.method {
				if token.IsExported(f.is.name) {
					marks[f.is], grew = true, true
					problems = append(problems, fmt.Sprintf("%s: %s hands out a context that carries the server's origin, and nobody sees who takes it: "+
						"pass the marked context to the one call that needs it", f.is.folder, f.shown))
				}
				continue
			}
			marks[f.is], grew = true, true
		}
	}

	listed := map[string]bool{}
	for _, folder := range sortedKeys(may) {
		if within(folder, neverForTheServer) {
			problems = append(problems, fmt.Sprintf("%s is on the list of those who speak for the server: every context there comes from a client's request", folder))
		} else if !set(byFolder[folder]) {
			problems = append(problems, fmt.Sprintf("%s is on the list of those who speak for the server and does not: take it off", folder))
		}
		listed[folder] = true
	}
	for _, folder := range sortedKeys(byFolder) {
		never := within(folder, neverForTheServer)
		if listed[folder] && !never {
			continue
		}
		for _, u := range byFolder[folder] {
			if !marks[u.of] || u.of.folder == folder {
				continue
			}
			at, what := fset.Position(u.at), path.Base(u.of.folder)+"."+u.of.name
			if never {
				problems = append(problems, fmt.Sprintf("%s: %s marks a client's request as the server's own. Let the construct name its caller (actor.userId, "+
					"@requiresRank, @requiresCapability), or put the operation in a package of its own that asks for the right first", at, what))
			} else {
				problems = append(problems, fmt.Sprintf("%s: %s marks a call as the server's own, and %s is not on the list of those who may "+
					"(speaksForTheServer): see \"what to do when you hit the ban\" in component/auth/call_origin.go", at, what, folder))
			}
		}
	}
	return problems
}

func within(folder string, folders []string) bool {
	return slices.ContainsFunc(folders, func(above string) bool { return folder == above || strings.HasPrefix(folder, above+"/") })
}

func receiver(decl *ast.FuncDecl) string {
	of := decl.Recv.List[0].Type
	if star, ok := of.(*ast.StarExpr); ok {
		of = star.X
	}
	if of, ok := of.(*ast.Ident); ok {
		return of.Name
	}
	return "?"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
