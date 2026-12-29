package identity_test

// server_writes_gate_test.go -- what the identity service sends, and as whom.
//
// Its stores and the operations of administrators write rows that are the
// server's alone to write, and ask with constructs that are @serverOnly. A
// statement that does not say that the server sends it is refused, so a method
// that forgets to say it is a way to sign in, enrol or recover that no longer
// works.
//
// Nothing here names a method or a construct. Every exported method of every
// store is run, with values made from its own declaration, and each statement it
// sends is held to what the loaded declarations say. What there is to send is
// read from the sources: a call of a @serverOnly construct that stands in one of
// these packages and that no run sent is a failure as well, so a new one is
// asked without anybody adding it.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/accounttoken"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/webauthn"
	langast "github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// whatSends is everything that sends a statement for the identity service. What
// is missing here shows as statements that no run sent.
func whatSends() []any {
	return []any{
		&identity.Store{}, &identity.EngineAuditSink{}, &identity.ActivitySink{},
		&accounttoken.Store{}, &badge.Store{}, &devicecode.Store{}, &enrolment.Store{},
		&pat.Store{}, &recoverykey.Store{}, &webauthn.Store{}, &adminops.Service{},
	}
}

func TestTheIdentityServiceSendsAsTheServer(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))             // a link is sealed before it is written
	t.Cleanup(identity.LettersWait(time.Millisecond, time.Millisecond)) // nobody answers here
	declared := shippedConstructs(t)
	source := readSource(t)
	engine := &statementEngine{}
	authtest.EverybodyIs(t, auth.PlaceOwner)
	for state := range 1 << 7 {
		has := func(bit int) bool { return state&(1<<bit) != 0 }
		with := values{ctx: signedInOwner(rowsPerson), engine: engine, yes: has(0)}
		if has(1) {
			with.ctx = signedInOwner("v1:identity:user:somebody")
		}
		engine.status = map[bool]string{false: "pending", true: "active"}[has(2)]
		engine.role = map[bool]string{false: "reader", true: "owner"}[has(3)]
		engine.refusesSecondWrite = has(4)
		engine.empty = has(5)
		with.taken = has(5)
		undo := auth.SetPlacesDecide(has(6)) // some of it is sent on one of the two ways alone
		for _, sender := range whatSends() {
			v := reflect.ValueOf(sender)
			with.fill(v.Elem())
			for i := range v.NumMethod() {
				engine.reads, engine.writes = 0, 0
				with.call(v.Method(i), source.parameters[v.Elem().Type().String()+"."+v.Type().Method(i).Name])
			}
		}
		undo()
	}

	sent := map[written]bool{}
	for _, s := range engine.sent {
		expression, err := langparser.ParseExpression(s.text)
		call, ok := expression.(*langast.FunctionCallExpr)
		if err != nil || !ok || call.Kind == "" {
			t.Errorf("%s: the statement is no call of a construct: %v", s.text, err)
			continue
		}
		for _, place := range slices.Concat(s.functions, s.files) {
			sent[written{place, call.Name}] = true
		}
		fn, err := declared.Get(call.Name)
		if err != nil {
			t.Errorf("%s: %v", s.text, err)
			continue
		}
		if fn.ServerOnly && s.origin != auth.OriginInternal {
			t.Errorf("%s is @serverOnly, and %s does not say that the server sends it", call.Name, s.functions[0])
		}
	}
	asked := 0
	for _, w := range source.statements {
		if fn, err := declared.Get(w.construct); err != nil || !fn.ServerOnly {
			continue // it needs no mark, or an app declares it
		}
		asked++
		if !sent[w] {
			t.Errorf("%s holds a call of %s that no run sent: give the run what the method needs to come that far", w.place, w.construct)
		}
	}
	if asked < 60 {
		t.Errorf("read %d calls of @serverOnly constructs in the sources: the walk misses them", asked)
	}
}

// written is a construct called in a function, or in a file where the function
// only hands the statement to another one of its file.
type written struct{ place, construct string }

// shippedConstructs is the registry as a node loads it, without a database.
func shippedConstructs(t *testing.T) *memqlengine.FunctionRegistry {
	t.Helper()
	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatal(err)
	}
	shipped, err := memqlengine.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	shipped.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := shipped.Init(concept.DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	return shipped.Functions()
}

// signedInOwner is a call of the instance's owner in their own session, as it comes in:
// the origin is a client's, so a method that needs the server's has to say so itself.
func signedInOwner(id string) context.Context {
	return auth.ContextWithClientOrigin(auth.ContextWithClaims(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: id, PrimaryEmail: "owner@example.test", Role: auth.RoleOwner, IdentityId: "v1:identity:identity:owner",
	}), map[string]any{"sub": id}))
}

const (
	rowsPerson = "v1:identity:user:person"
	soon       = "2099-01-01T00:00:00Z"
)

// statementEngine answers every read with one row that fits whatever was asked
// for, or none with any, and keeps every statement: its text, its origin and what
// sent it.
type statementEngine struct {
	status             string // of the first row a method reads; any other is active
	role               string // of every row
	refusesSecondWrite bool   // of a method
	empty              bool   // no read finds anything
	reads, writes      int    // of the method that runs
	sent               []sentStatement
}

type sentStatement struct {
	text             string
	origin           auth.CallOrigin
	functions, files []string // the innermost first
}

func (e *statementEngine) Execute(ctx context.Context, text string) (*memqlengine.ExecuteResult, error) {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	statement := sentStatement{text: text, origin: auth.OriginFromContext(ctx)}
	for more := true; more; {
		var frame runtime.Frame
		frame, more = frames.Next()
		statement.functions = append(statement.functions, functionName(frame.Function))
		statement.files = append(statement.files, filepath.Base(frame.File))
	}
	e.sent = append(e.sent, statement)
	if strings.HasPrefix(text, "mutation ") {
		if e.writes++; e.refusesSecondWrite && e.writes == 2 {
			return nil, errors.New("it did not work")
		}
		return &memqlengine.ExecuteResult{}, nil
	}
	if e.empty {
		return &memqlengine.ExecuteResult{}, nil
	}
	status := "active"
	if e.reads++; e.reads == 1 {
		status = e.status
	}
	row := map[string]any{
		"id": "row", "userId": rowsPerson, "subject": rowsPerson, "accountId": "row", "clientId": "row",
		"displayName": "Person", "primaryEmail": "person@example.test", "email": "person@example.test",
		"role": e.role, "active": true, "status": status, "label": "theirs", "identityType": "passkey",
		"actorRole": "owner", "canReplaceOwner": true, "groups": []any{map[string]any{"id": "row"}, map[string]any{"id": "acct-row"}},
		"bootstrapEmail": "person@example.test", "expiresAt": soon, "deletionScheduledAt": soon,
		"credentials": map[string]any{"keyHash": "hash", "nodeId": "n1", "nodeType": "host", "credentialId": "id", "publicKey": "key"},
	}
	payload, err := structpb.NewStruct(row)
	if err != nil {
		return nil, err
	}
	// A shaped read answers with its rows, any other with the records.
	result := memqlengine.NewResultWithOutput([]any{row})
	result.Bundle = &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{
		{Id: "row", CreatedAt: timestamppb.New(time.Unix(1, 0)), Payload: payload},
	}}
	return result, nil
}

// MayManageClientAccount and MayManageClientPerson are the engine's answers
// about somebody in a client's account.
func (e *statementEngine) MayManageClientAccount(context.Context, string) bool { return true }
func (e *statementEngine) MayManageClientPerson(context.Context, string) (bool, error) {
	return true, nil
}

// openDatabase is a database that grants every lock and holds no row.
type openDatabase struct{}

func (openDatabase) Connect(context.Context) (driver.Conn, error) { return openDatabase{}, nil }
func (openDatabase) Driver() driver.Driver                        { return nil }
func (openDatabase) Prepare(string) (driver.Stmt, error)          { return openDatabase{}, nil }
func (openDatabase) Begin() (driver.Tx, error)                    { return openDatabase{}, nil }
func (openDatabase) Commit() error                                { return nil }
func (openDatabase) Rollback() error                              { return nil }
func (openDatabase) NumInput() int                                { return -1 }
func (openDatabase) Exec([]driver.Value) (driver.Result, error)   { return driver.RowsAffected(1), nil }
func (openDatabase) Query([]driver.Value) (driver.Rows, error)    { return openDatabase{}, nil }
func (openDatabase) Columns() []string                            { return nil }
func (openDatabase) Next([]driver.Value) error                    { return io.EOF }
func (openDatabase) Close() error                                 { return nil }

// functionName is "store.Store.Create" of
// "github.com/.../store.(*Store).Create.func1".
func functionName(full string) string {
	name := strings.NewReplacer("(*", "", ")", "").Replace(full[strings.LastIndex(full, "/")+1:])
	return regexp.MustCompile(`(\.func\d+|\.\d+)+$`).ReplaceAllString(name, "")
}

// values makes what a method is called with.
type values struct {
	ctx    context.Context
	engine *statementEngine
	yes    bool // what a bool is, and whether what is called back does its work
	taken  bool // whether an approval was given out already
}

var (
	contextType  = reflect.TypeFor[context.Context]()
	errorType    = reflect.TypeFor[error]()
	timeType     = reflect.TypeFor[time.Time]()
	loggerType   = reflect.TypeFor[*slog.Logger]()
	databaseType = reflect.TypeFor[*sql.DB]()
	requestType  = reflect.TypeFor[*identity.ApprovalRequestRow]()
)

func (v values) call(method reflect.Value, names []string) {
	args := make([]reflect.Value, method.Type().NumIn())
	for i := range args {
		name := ""
		if i < len(names) {
			name = names[i]
		}
		args[i] = v.make(name, method.Type().In(i))
	}
	if method.Type().IsVariadic() {
		method.CallSlice(args)
		return
	}
	method.Call(args)
}

func (v values) fill(s reflect.Value) {
	for i := range s.NumField() {
		if s.Field(i).CanSet() {
			s.Field(i).Set(v.make(s.Type().Field(i).Name, s.Field(i).Type()))
		}
	}
}

func (v values) make(name string, t reflect.Type) reflect.Value {
	made := reflect.New(t).Elem()
	switch {
	case t == contextType:
		return reflect.ValueOf(v.ctx)
	case t == timeType && v.yes && (name == "ConsumedAt" || name == "AddressShownAt"):
		return made // of a code that nobody has used, and of an address that nobody has shown
	case t == timeType:
		return reflect.ValueOf(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))
	case t == loggerType:
		return reflect.ValueOf(slog.New(slog.NewTextHandler(io.Discard, nil)))
	case t == databaseType:
		return reflect.ValueOf(sql.OpenDB(openDatabase{}))
	case t == requestType:
		return reflect.ValueOf(v.request())
	case t == errorType && !v.yes:
		return reflect.ValueOf(errors.New("it did not work"))
	}
	switch t.Kind() {
	case reflect.Interface:
		store := &identity.Store{Engine: v.engine, DirectDB: func() *sql.DB { return sql.OpenDB(openDatabase{}) }}
		sink := &identity.EngineAuditSink{Engine: v.engine}
		for _, fits := range []any{v.engine, store, sink, &identity.SlogAuditLogger{DB: sink}} {
			if reflect.TypeOf(fits).Implements(t) && t.NumMethod() > 0 {
				made.Set(reflect.ValueOf(fits))
				break
			}
		}
	case reflect.Func:
		return reflect.MakeFunc(t, func(args []reflect.Value) []reflect.Value {
			out := make([]reflect.Value, t.NumOut())
			for i := range out {
				out[i] = v.make(name, t.Out(i))
			}
			return out
		})
	case reflect.String:
		made.SetString(v.text(name))
	case reflect.Bool:
		made.SetBool(v.yes)
	case reflect.Int, reflect.Int32, reflect.Int64:
		if v.yes {
			made.SetInt(2)
		}
	case reflect.Uint8, reflect.Uint32, reflect.Uint64:
		made.SetUint(1)
	case reflect.Slice:
		if v.yes {
			made.Set(reflect.Append(made, v.make(name, t.Elem())))
		}
	case reflect.Pointer:
		if t.Elem().Kind() == reflect.Struct && strings.HasPrefix(t.Elem().PkgPath(), "github.com/MemQL/Engine/component/identity") {
			made.Set(reflect.New(t.Elem()))
			v.fill(made.Elem())
		}
	case reflect.Struct:
		v.fill(made)
	}
	return made
}

// request is a request that a method can change: one that waits, one that was approved,
// or one whose approval was given out. It is read, because only a read gives it the version that the change is
// fenced on.
func (v values) request() *identity.ApprovalRequestRow {
	read, err := (&identity.Store{Engine: &statementEngine{}}).LookupApprovalRequestById(v.ctx, "row")
	if err != nil {
		panic(err)
	}
	read.State, read.ExpiresAt = identity.ApprovalWaiting, read.ExpiresAt.AddDate(1, 0, 0)
	if v.yes {
		read.State = identity.ApprovalGiven
	}
	if v.taken {
		read.State = identity.ApprovalTaken
	}
	return read
}

// text is one that a parameter or a field of the name takes.
func (v values) text(name string) string {
	name = strings.ToLower(name)
	for _, is := range [][3]string{
		{"decision", "approve", "reject"}, {"accountrole", "viewer", "owner"}, {"role", "reader", "reader"},
		{"email", "person@example.test"}, {"policy", "passkey_only"}, {"mode", "open"}, {"json", "[]"}, {"samesite", "lax"},
		{"origin", "https://app.example.test"}, {"url", "https://app.example.test"}, {"uri", "https://app.example.test"},
		{"domain", "example.test"}, {"hash", identity.HashSessionToken("row")}, {"digest", identity.HashSessionToken("row")},
	} {
		if strings.Contains(name, is[0]) {
			if is[2] != "" && !v.yes {
				return is[2]
			}
			return is[1]
		}
	}
	if strings.HasSuffix(name, "at") {
		return soon
	}
	return "row"
}

// readSource reads the packages of the identity service: what each method's
// parameters are called, and where each construct is called.
func readSource(t *testing.T) (read struct {
	parameters map[string][]string
	statements []written
}) {
	t.Helper()
	read.parameters = map[string][]string{}
	statement := regexp.MustCompile(`^(?:query|mutation|builtin) (\w+)\(`)
	files := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := file.Name.Name + "."
			if fn.Recv != nil {
				receiver := fn.Recv.List[0].Type
				if pointer, ok := receiver.(*ast.StarExpr); ok {
					receiver = pointer.X
				}
				if of, ok := receiver.(*ast.Ident); ok {
					name += of.Name + "."
				}
			}
			name += fn.Name.Name
			place := name
			if results := fn.Type.Results; results != nil && fmt.Sprint(results.List[0].Type) == "string" {
				place = filepath.Base(path)
			}
			for _, field := range fn.Type.Params.List {
				for _, parameter := range field.Names {
					read.parameters[name] = append(read.parameters[name], parameter.Name)
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == token.STRING {
					text, _ := strconv.Unquote(literal.Value)
					if m := statement.FindStringSubmatch(text); m != nil {
						read.statements = append(read.statements, written{place, m[1]})
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return read
}
