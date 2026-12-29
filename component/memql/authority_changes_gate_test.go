package memql

// authority_changes_gate_test.go -- the lists of authority_changes.go, held to what
// the program says. It needs no database: it reads declarations and the Go source.
//
// An operation of the list is asked before its handler does anything, and not where it
// stores a row, with half of its work done. So every handler is followed through the
// source to whatever it writes, and the list is exactly those that write a row which
// says who may do what. It is followed by name and without types: through functions,
// methods, variables and tables, and through functions and tables of them that are put
// into the field of a struct.
//
// That is a help to whoever writes an operation, and no proof. It reads this repository
// only, so it knows no app's operation, and it does not find a row that is written by a
// logic, a statement that a field holds or that is put together from parts, a function
// that a package's variable is given later, a listed operation that a statement calls,
// or the farther of two methods with one name. There it is the question on the handler's
// context that holds, and authority_changes.go says for what there is none: SQL, and
// what runs on a context of its own.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/core/repowalk"
)

// noAuthority is every kind whose rows do not say who may do what, and what they are.
var noAuthority = map[string]string{
	"v1:cluster:cluster":            "what the deployment is made of",
	"v1:cluster:database":           "the database behind the deployment",
	"v1:cluster:identityProvider":   "a record of the service that people sign in with, by which nothing is decided",
	"v1:cluster:license":            "which apps the instance has, for everybody alike, by the signature in it",
	"v1:cluster:node":               "a node, where it listens and how it fares",
	"v1:cluster:nodeType":           "a sort of node, and the image that it runs",
	"v1:cluster:spawnEvent":         "when a node started, stopped or failed",
	"v1:common:attachment":          "a file that somebody uploaded",
	"v1:identity:account":           "what somebody notes about a customer of theirs",
	"v1:identity:auditEvent":        "what was decided, and by whom",
	"v1:identity:authActivity":      "who signed in, and when",
	"v1:platform:automationNode":    "no row of it is stored",
	"v1:platform:dataOrigin":        "no row of it is stored",
	"v1:platform:globalSecret":      "a setting of the deployment, sealed",
	"v1:platform:globalVariable":    "a setting of the deployment, which plug-ins and automations read",
	"v1:platform:inboundRequest":    "what another system sent",
	"v1:platform:outboundRequest":   "what goes out to another system, or by mail",
	"v1:platform:partitionSecret":   "a setting of the deployment, sealed",
	"v1:platform:partitionVariable": "a setting of the deployment, which plug-ins and automations read",
}

// Whoever adds a kind says whether its rows say who may do what. What a client writes
// of one that does is asked about as what the server writes.
func TestEveryKindSaysWhoMayDoWhatOrDoesNot(t *testing.T) {
	for kind := range readByWhom {
		if _, other := noAuthority[kind]; authorityKinds[kind] == other {
			t.Errorf("%s: put it into authorityKinds if a row of it says who may do what, and into noAuthority with what it is if not", kind)
		}
	}
	for _, kind := range slices.Concat(slices.Collect(maps.Keys(authorityKinds)), slices.Collect(maps.Keys(noAuthority))) {
		require.Contains(t, readByWhom, kind, "there is no kind %s", kind)
	}
}

// whatABadgeChanges is each mutation it keeps, with the fields it writes.
var whatABadgeChanges = map[string]string{
	"identity.updateMyName":        "displayName, firstName, lastName",
	"identity.updateMyPreferences": "preferences",
	"identity.setMyAvatar":         "avatar",
	"identity.clearMyAvatar":       "avatar",
}

// The mutations that are let through write the row of whoever calls them, and of it a
// name, a photo and preferences.
func TestABadgeKeepsWhatIsAPersonsOwn(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	is := map[string]string{}
	for name := range ownRowMutations {
		fn, ok := engine.Functions().Lookup(name)
		require.True(t, ok && fn.MutationTemplate != nil, "there is no mutation %s", name)
		template := fn.MutationTemplate
		require.Equal(t, conceptIdentityUser, template.Concept, name)
		require.True(t, isCallersId(template.IDTemplate), "%s writes another row than the caller's own", name)
		require.Equal(t, "update", string(template.Kind), name)
		fields, stated := template.PayloadTemplate.(map[string]any)
		require.True(t, stated, "%s does not name the fields it writes", name)
		is[name] = strings.Join(slices.Sorted(maps.Keys(fields)), ", ")
		require.Empty(t, template.PayloadOverlayTemplate, name)
	}
	require.Equal(t, whatABadgeChanges, is)
}

// alsoReads is each operation that shares its code with one that writes, and why it
// writes nothing itself.
var alsoReads = map[string]string{
	"accountAccess":                          "it has accountAccessOperation read, and accountAccessUpdate has it write",
	"integration.identity.personInviteCheck": "it has the rules of personInvite decide, which stop for it before anything is made",
}

func TestEveryOperationThatChangesWhoMayDoWhatIsListed(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	var mutations, builtins []string
	engine.Functions().Range(func(_ string, fn *Function) bool {
		if fn.MutationTemplate != nil && authorityKinds[fn.MutationTemplate.Concept] {
			mutations = append(mutations, fn.Name)
		}
		if fn.IsBuiltin() {
			builtins = append(builtins, fn.Executor)
		}
		return true
	})
	require.Greater(t, len(mutations), 50, "the mutations over the kinds were not found")
	source := readGoSource(t, os.DirFS("../.."), mutations)
	for _, problem := range operationProblems(source, builtins, authorityOperations, alsoReads) {
		t.Error(problem)
	}
}

// operationProblems compares the operations with what their handlers write, and says of
// each that differs what to do.
func operationProblems(source *goSource, builtins []string, listed map[string]bool, reads map[string]string) []string {
	var out []string
	say := func(form string, args ...any) { out = append(out, fmt.Sprintf(form, args...)) }
	for _, name := range slices.Compact(slices.Sorted(slices.Values(builtins))) {
		handler := source.handlers[name]
		if handler == nil {
			say("%s: no handler of it was found, so nobody knows what it writes. Register it as the others are, or teach readGoSource how it is", name)
			continue
		}
		way := source.writes(handler)
		switch _, excused := reads[name]; {
		case way != "" && !listed[name] && !excused:
			say("%s changes who may do what: %s. Add it to authorityOperations, so that its caller is asked about before it does anything", name, way)
		case way == "" && (listed[name] || excused):
			say("%s changes nothing about who may do what, as far as the source says. Take it out of the list", name)
		case listed[name] && excused:
			say("%s is listed, and said to read", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		if !slices.Contains(builtins, name) {
			say("%s is listed, and there is no such operation. Take it out", name)
		}
	}
	return out
}

// The comparison finds a writer however it is written, says of a handler it cannot see
// that it cannot, and holds the list to what is there.
func TestTheListOfOperationsNoticesAChange(t *testing.T) {
	const integration = `package fixture
import ("context"; "github.com/MemQL/Engine/component/helper"; m "github.com/MemQL/Engine/component/memql")
type I struct{ engine engine }
func (i *I) IntegrationName() string { return "fixture" }
func (i *I) Capabilities() []m.Capability { return []m.Capability{{Name: "act", Handler: i.act}} }
func (i *I) act(ctx context.Context, args map[string]any) error { `
	const helper = `package helper
const makes = "createGrant"
var made = map[string]string{"a": "mutation createGrant()"}
type Store struct{ engine engine }
type Note struct{ Put, put string }
func (s Store) Put(ctx context.Context) error { return s.write(ctx, "mutation createGrant()") }
func (s Store) Save(ctx context.Context) error { return s.Put(ctx) }
func (s Store) write(ctx context.Context, q string) error { return s.engine.Execute(ctx, q) }
func (s Store) Execute(ctx context.Context, q string) error { return s.Put(ctx) }
func Fill(j *J, s Store) { j.Lend = s.Save }
func Name() string { return makes }
func Table() string { return made["a"] }
func Read() string { return "query grants()" }
`
	for _, tc := range []struct {
		what, does string
		listed     bool
		says       string
	}{
		{"it reads", `_ = helper.Read(); return nil }`, false, ""},
		{"it says so itself", "return i.engine.Execute(ctx, `mutation createGrant(id: \"x\")`) }", false, "act > mutation createGrant"},
		{"it is listed", "return i.engine.Execute(ctx, `mutation createGrant(id: \"x\")`) }", true, ""},
		{"a method of its own", `return i.does(ctx) }
func (i *I) does(ctx context.Context) error { return i.engine.Execute(ctx, "mutation createGrant()") }`, false, "act > does > "},
		{"a store elsewhere", `return helper.Store{}.Put(ctx) }`, false, "act > Put > "},
		{"a field with the name of such a method", `_ = helper.Note{}.Put; return nil }`, false, ""},
		{"a method that is handed on", `return i.later(helper.Store{}.Save) }`, false, "act > Save > Put > "},
		{"one of its own, with the name of a field", `return i.later(i.put) }
func (i *I) put(ctx context.Context) error { return i.engine.Execute(ctx, "mutation createGrant()") }`, false, "act > put > "},
		{"by the name of a constant", `return i.engine.Execute(ctx, helper.Name()) }`, false, "act > Name > makes > "},
		{"out of a table", `return i.engine.Execute(ctx, helper.Table()) }`, false, "act > Table > made > "},
		{"a mutation the text does not name", `return i.engine.Execute(ctx, fmt.Sprintf("mutation %s(%s)", args["name"], args["args"])) }`, false, "act > mutation %"},
		{"a call made of its name", `return i.engine.Execute(ctx, "mutation " + render("access.createGrant", args)) }`, false, "act > access.createGrant"},
		{"a sentence about one", `return errors.New("createGrant is the mutation for it") }`, false, ""},
		{"an insert of such a kind", "return i.engine.Execute(ctx, `insert(\"v1:rbac:grant\", id=\"x\")`) }", false, `act > insert("v1:rbac:grant"`},
		{"an insert of another kind", "return i.engine.Execute(ctx, `insert(\"v1:content:note\", id=\"x\")`) }", false, ""},
		{"an insert whose kind the text does not name", "return i.engine.Execute(ctx, fmt.Sprintf(`insert(%q, id=%q)`, args[\"kind\"], args[\"id\"])) }", false, "act > insert(%"},
		{"a row of such a kind", `return i.w.appendRow(ctx, kind, "x", nil) }
const kind = "v1:rbac:role"`, false, "act > appendRow of v1:rbac:role"},
		{"a row of another kind", `return i.w.appendRow(ctx, kind, "x", nil) }
const kind = "v1:identity:auditEvent"`, false, ""},
		{"a row of any kind", `return i.w.appendRow(ctx, args["kind"].(string), "x", nil) }`, false, "act > appendRow of "},
		{"a store of its own", `return newBunStore(i.db).InsertMemoryNode(ctx, nil) }`, false, "act > the store"},
		{"a function in a field that a constructor sets", `return i.lend(ctx) }
type J struct{ lend func(context.Context) error }
func New(e engine) J { return J{lend: func(ctx context.Context) error { return e.Execute(ctx, "mutation createGrant()") }} }`, false, "act > lend > mutation createGrant"},
		{"one that is put there later", `return i.lend(ctx) }
type J struct{ lend func(context.Context) error }
func (j *J) Use(s helper.Store) { j.lend = s.Save }`, false, "act > lend > Save > Put > "},
		{"one that another package puts there", `return i.Lend(ctx) }
type J struct{ Lend func(context.Context) error }`, false, "act > Lend > Save > Put > "},
		{"a table in one", `return i.lends["a"](ctx) }
type J struct{ lends map[string]func(context.Context) error }
func New(s helper.Store) J { return J{lends: map[string]func(context.Context) error{"a": s.Save}} }`, false, "act > lends > Save > Put > "},
		{"a function in one, that reads", `return i.lend(ctx) }
type J struct{ lend func(context.Context) error }
func New() J { return J{lend: func(context.Context) error { return errors.New(helper.Read()) }} }`, false, ""},
		{"a field that is set, with the name of a function that writes", `_ = J{lend: 1}; return nil }
type J struct{ lend int }
func lend(e engine) error { return e.Execute(nil, "mutation createGrant()") }`, false, ""},
		{"what executes a statement writes what the statement says", `return i.engine.Execute(ctx, "query grants()") }`, false, ""},
		{"it is listed and reads", `return nil }`, true, "changes nothing about who may do what"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			source := readGoSource(t, fstest.MapFS{
				"integrations/fixture/a.go": {Data: []byte(integration + tc.does)},
				"component/helper/b.go":     {Data: []byte(helper)},
			}, []string{"createGrant"})
			problems := operationProblems(source, []string{"integration.fixture.act"}, map[string]bool{"integration.fixture.act": tc.listed}, nil)
			if tc.says == "" {
				require.Empty(t, problems)
				return
			}
			require.Len(t, problems, 1)
			require.Contains(t, problems[0], tc.says)
		})
	}

	nothing := &goSource{handlers: map[string]*goBody{}}
	require.Len(t, operationProblems(nothing, []string{"integration.fixture.other"}, nil, nil), 1, "a handler that is not found")
	require.Len(t, operationProblems(nothing, nil, map[string]bool{"integration.fixture.gone": true}, nil), 1, "an operation that is not there")
}

// goSource is Go source as far as names go, without types. That says at times that an
// operation writes when it does not, and then the list of those that read says why.
type goSource struct {
	named    map[string][]*goBody // functions, constants and variables, by folder and name
	methods  map[string][]*goBody // by name
	fields   map[string]bool      // the names that the fields of its structs have
	held     map[string][]*goBody // what is put into a field, by the field's name
	handlers map[string]*goBody   // of the builtins, by executor
}

// goBody is what one of them says.
type goBody struct {
	folder, name string
	mentions     []string        // "folder.name", or ".name" of a method or a field
	called       map[string]bool // the names of the latter that it calls
	written      []string        // each way it writes a row of the kinds itself
}

// writes is the shortest way from a handler to a row of the kinds, or "".
func (s *goSource) writes(from *goBody) string {
	came := map[*goBody]*goBody{from: nil}
	for queue := []*goBody{from}; len(queue) > 0; queue = queue[1:] {
		at := queue[0]
		if len(at.written) > 0 {
			way := at.written[0]
			for ; at != nil; at = came[at] {
				way = at.name + " > " + way
			}
			return way
		}
		for _, mentioned := range at.mentions {
			for _, next := range s.of(at, mentioned) {
				if _, seen := came[next]; !seen {
					came[next] = at
					queue = append(queue, next)
				}
			}
		}
	}
	return ""
}

// of is what a name stands for where it is mentioned. A method is looked for in the same
// folder, then in the two packages whose interfaces the others call, then anywhere, and
// with it whatever is put into a field of that name, if it is called. What is not called
// and has the name of a field is a method in the same folder or none. What executes a
// statement or appends a row is not followed: what it writes stands in the statement, or
// in the call.
func (s *goSource) of(from *goBody, mentioned string) []*goBody {
	name, method := strings.CutPrefix(mentioned, ".")
	if !method {
		return s.named[mentioned]
	}
	if slices.Contains([]string{"Execute", "ExecuteShaped", "executeWith", "appendRow"}, name) {
		return nil
	}
	in := func(near func(folder string) bool) (found []*goBody) {
		methods := s.methods[name]
		if from.called[name] {
			methods = slices.Concat(methods, s.held[name])
		}
		for _, m := range methods {
			if near(m.folder) {
				found = append(found, m)
			}
		}
		return found
	}
	field := s.fields[name] && !from.called[name]
	if own := in(func(folder string) bool { return folder == from.folder }); len(own) > 0 || field || !ast.IsExported(name) {
		return own
	}
	if served := in(func(folder string) bool {
		return folder == "component/memql" || strings.HasPrefix(folder, "component/identity")
	}); len(served) > 0 {
		return served
	}
	return in(func(string) bool { return true })
}

// readGoSource reads what is no test, but for the language, which knows no rows. A row
// of the kinds is written by a statement with one of the mutations or an insert of such
// a kind, by whatever is given the name of the mutation, and by appendRow of such a
// kind. A statement or a call whose text does not say which counts as one, and so does
// whatever opens the store itself.
func readGoSource(t *testing.T, tree fs.FS, mutations []string) *goSource {
	t.Helper()
	names := `([a-z]+\.)?(` + strings.Join(mutations, "|") + `)`
	statement := regexp.MustCompile(`^` + names + `$|\bmutation (` + names + `\b|%)|\binsert\((%|"(` +
		strings.Join(slices.Collect(maps.Keys(authorityKinds)), "|") + `)")`)
	type file struct {
		folder  string
		imports map[string]string // folder by name, "" for another module's
		*ast.File
	}
	var files []file
	require.NoError(t, fs.WalkDir(tree, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (repowalk.SkipDir(d.Name()) || d.Name() == "testdata" || name == "sdk" || name == "component/language"):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go"):
			return nil
		}
		text, err := fs.ReadFile(tree, name)
		if err != nil {
			return err
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, text, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		imports := map[string]string{}
		for _, spec := range parsed.Imports {
			from, _ := strconv.Unquote(spec.Path.Value)
			as := path.Base(from)
			if spec.Name != nil {
				as = spec.Name.Name
			}
			imports[as], _ = strings.CutPrefix(from, "github.com/MemQL/Engine/")
		}
		files = append(files, file{path.Dir(name), imports, parsed})
		return nil
	}))

	s := &goSource{named: map[string][]*goBody{}, methods: map[string][]*goBody{}, fields: map[string]bool{}, held: map[string][]*goBody{}, handlers: map[string]*goBody{}}
	texts := map[string]string{} // of the constants, by folder and name
	for _, f := range files {
		ast.Inspect(f.File, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if i < len(n.Values) {
						if is, ok := goText(n.Values[i]); ok {
							texts[f.folder+"."+name.Name] = is
						}
					}
				}
			case *ast.StructType:
				for _, field := range n.Fields.List {
					for _, name := range field.Names {
						s.fields[name.Name] = true
					}
				}
			}
			return true
		})
	}

	integrations := map[string]string{} // the name of each, by folder
	type capability struct {
		name string
		does *goBody
	}
	var capabilities []capability
	for _, f := range files {
		text := func(of ast.Expr) string {
			switch of := of.(type) {
			case *ast.Ident:
				return texts[f.folder+"."+of.Name]
			case *ast.SelectorExpr:
				if x, ok := of.X.(*ast.Ident); ok {
					return texts[f.imports[x.Name]+"."+of.Sel.Name]
				}
			}
			is, _ := goText(of)
			return is
		}
		body := func(name string, of ast.Node) *goBody {
			is := &goBody{folder: f.folder, name: name, called: map[string]bool{}}
			var key ast.Node
			ast.Inspect(of, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.KeyValueExpr:
					key = n.Key
				case *ast.BasicLit:
					if says, ok := goText(n); ok {
						is.written = append(is.written, statement.FindAllString(says, -1)...)
					}
				case *ast.CallExpr:
					does := n.Fun
					if table, ok := does.(*ast.IndexExpr); ok {
						does = table.X
					}
					m, ok := does.(*ast.SelectorExpr)
					if !ok {
						break
					}
					is.called[m.Sel.Name] = true
					if m.Sel.Name == "appendRow" && len(n.Args) > 1 {
						if kind := text(n.Args[1]); kind == "" || authorityKinds[kind] {
							is.written = append(is.written, "appendRow of "+kind)
						}
					}
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && f.imports[x.Name] != "" {
						is.mentions = append(is.mentions, f.imports[x.Name]+"."+n.Sel.Name)
						return false
					}
					is.mentions = append(is.mentions, "."+n.Sel.Name)
				case *ast.Ident:
					if n == key && s.fields[n.Name] {
						break // the field that a struct's literal sets
					}
					if n.Name == "bunStore" || n.Name == "newBunStore" {
						is.written = append(is.written, "the store")
					}
					is.mentions = append(is.mentions, f.folder+"."+n.Name)
				}
				return true
			})
			return is
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if spec, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range spec.Names {
							s.named[f.folder+"."+name.Name] = append(s.named[f.folder+"."+name.Name], body(name.Name, spec))
						}
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				if is := body(d.Name.Name, d.Body); d.Recv == nil {
					s.named[f.folder+"."+d.Name.Name] = append(s.named[f.folder+"."+d.Name.Name], is)
				} else {
					s.methods[d.Name.Name] = append(s.methods[d.Name.Name], is)
				}
				if d.Name.Name == "IntegrationName" {
					if is, ok := d.Body.List[0].(*ast.ReturnStmt); ok {
						integrations[f.folder] = text(is.Results[0])
					}
				}
			}
		}
		puts := func(field string, value ast.Expr) {
			if s.fields[field] {
				s.held[field] = append(s.held[field], body(field, value))
			}
		}
		// The handlers stand in initBuiltinExecutorHandlers' table, by executor, and in
		// the capabilities of the integrations, by name.
		ast.Inspect(f.File, func(n ast.Node) bool {
			if set, ok := n.(*ast.AssignStmt); ok && len(set.Lhs) == len(set.Rhs) {
				for i, to := range set.Lhs {
					if field, ok := to.(*ast.SelectorExpr); ok {
						puts(field.Sel.Name, set.Rhs[i])
					}
				}
			}
			literal, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			table, _ := literal.Type.(*ast.MapType)
			var own bool
			if table != nil {
				of, _ := table.Value.(*ast.Ident)
				own = of != nil && of.Name == "builtinExecutorHandler"
			}
			var name string
			var handler ast.Expr
			for _, element := range literal.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, _ := pair.Key.(*ast.Ident)
				if key != nil {
					puts(key.Name, pair.Value)
				}
				switch {
				case own:
					s.handlers[text(pair.Key)] = body(text(pair.Key), pair.Value)
				case key != nil && key.Name == "Name":
					name = text(pair.Value)
				case key != nil && key.Name == "Handler":
					handler = pair.Value
				}
			}
			if name != "" && handler != nil {
				capabilities = append(capabilities, capability{name, body(name, handler)})
			}
			return true
		})
	}
	for _, c := range capabilities {
		s.handlers["integration."+integrations[c.does.folder]+"."+c.name] = c.does
	}
	return s
}

// goText is a string literal's text.
func goText(of ast.Expr) (string, bool) {
	literal, ok := of.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "", false
	}
	is, err := strconv.Unquote(literal.Value)
	return is, err == nil
}
