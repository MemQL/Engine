package app

// caller_query.go -- the calls an app runs behind the door for assistants
// (assistant_door.go). ASSISTANT_DOOR.md is their page.
//
// The app has no power of its own there. While the node starts it names the
// builtins and queries its door runs, and a call is written here, from one of
// those names and its arguments. The call goes down the stream POST
// /memql/query uses, with the credential the request came in at the door with,
// which the app itself never sees. So it does no more than the person who
// connected the assistant may do, and changes something only through a builtin.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/auth"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// CallerQuery runs calls for the assistants that come in at the door.
type CallerQuery struct {
	app *App
	// operations are what it runs, by the name the app gave each.
	operations map[string]doorOperation
}

// doorOperation is a builtin or a query a door runs.
type doorOperation struct {
	// construct is which one it is, by whichever of its names it was given.
	construct string
	// call is how a call of it begins: the word for its kind, and its name.
	call string
	// builtin is whether it is one, whose rows travel in nodes.
	builtin bool
	// takes are the arguments a call can give it, true for one it needs.
	takes map[string]bool
	// barred are the others it declares, and why no call can give it those.
	barred map[string]error
	// absent is the plug-in that does its work, if the engine runs without it.
	absent string
}

// CallerQuery is what the handler of an AssistantDoor route runs its calls
// with. The operations are the names of the builtins and queries this door
// runs. They are fixed here, when the node starts: nothing in a request can add
// to them.
//
// It is an error to give none, to give one twice, or to give one an assistant
// cannot have run: a name that is no loaded builtin or query, such as a
// mutation's or a logic's; one that is server-only or disabled; or one that no
// call reaches, because the language keeps its name for itself, or that of an
// argument it needs. It is an error too where DoorPath is false, because nobody
// comes in there. A builtin whose plug-in this node runs without is taken, with
// a warning on the log: every call of it fails.
func (w *Wiring) CallerQuery(operations ...string) (*CallerQuery, error) {
	if err := w.open("CallerQuery asked for"); err != nil {
		return nil, err
	}
	if w.app.surfaceSealed {
		return nil, fmt.Errorf("app %s: CallerQuery: the node's routes were fixed when its HTTP server was built", w.name)
	}
	path, _ := w.DoorPath()
	if err := w.app.checkDoorRoute(path); err != nil {
		return nil, fmt.Errorf("app %s: what CallerQuery needs %w", w.name, err)
	}
	runs, err := doorOperations(w.app.engine, operations)
	if err != nil {
		return nil, fmt.Errorf("app %s: CallerQuery: %w", w.name, err)
	}
	for _, name := range operations {
		if plugin := runs[name].absent; plugin != "" {
			w.app.Logger.Warn("a door runs a builtin whose plug-in is not on this node, so every call of it fails",
				"app", w.name, "operation", name, "plugin", plugin)
		}
	}
	return &CallerQuery{app: w.app, operations: runs}, nil
}

// CheckDoorOperations is the check CallerQuery makes of the names it is given,
// for a test of the app's own: an engine that has the definitions is enough, and
// no node is started. A nil error means that a node with a door would take these
// names. It says nothing of a plug-in that is missing.
func CheckDoorOperations(engine *memql.MemQLEngine, operations ...string) error {
	_, err := doorOperations(engine, operations)
	return err
}

// doorOperations are the loaded builtins and queries of these names, each by the
// name it was given, if a door can run every one of them.
func doorOperations(engine *memql.MemQLEngine, names []string) (map[string]doorOperation, error) {
	if len(names) == 0 {
		return nil, errors.New("it is given the names of the builtins and queries the door runs, and there are none")
	}
	operations, constructs := map[string]doorOperation{}, map[string]bool{}
	for _, name := range names {
		op, err := operationNamed(engine, name)
		if err == nil && constructs[op.construct] {
			err = fmt.Errorf("%q is named twice", name)
		}
		if err != nil {
			return nil, err
		}
		constructs[op.construct], operations[name] = true, op
	}
	return operations, nil
}

// operationNamed is the loaded builtin or query of this name, if a door can run
// it. An app is wired once every definition is loaded.
func operationNamed(engine *memql.MemQLEngine, name string) (doorOperation, error) {
	fn, err := engine.Functions().Get(name)
	if err == nil && name != strings.TrimSpace(name) {
		// The registry looks past blanks around a name. A door does not.
		err = fmt.Errorf("function %q not found", name)
	}
	if err != nil {
		return doorOperation{}, err
	}
	op := doorOperation{construct: memql.BuiltinConstructKey(fn), takes: map[string]bool{}, barred: map[string]error{}}
	var declared []*memql.FunctionArgsField
	switch {
	case fn.IsBuiltin():
		op.call, op.builtin, declared = "builtin "+name, true, fn.BuiltinArgs.Fields
		if capability, ok := strings.CutPrefix(fn.Executor, "integration."); ok {
			if plugin, _, _ := strings.Cut(capability, "."); engine.IntegrationByName(plugin) == nil {
				op.absent = plugin
			}
		}
	case fn.FunctionKind == "query" || fn.FunctionKind == "":
		op.call = "query " + name
		if fn.ArgsSchema != nil {
			declared = fn.ArgsSchema.Fields
		}
	default:
		return doorOperation{}, fmt.Errorf("%q is a %s, and a door runs builtins and queries", name, fn.FunctionKind)
	}
	switch {
	case fn.ServerOnly:
		return doorOperation{}, fmt.Errorf("%q is server-only", name)
	case !fn.Enabled:
		return doorOperation{}, fmt.Errorf("%q is disabled", name)
	}
	args := map[string]any{}
	if err := reaches(engine, op, args); err != nil {
		return doorOperation{}, fmt.Errorf("a call of %q does not reach it: %w", name, err)
	}
	for _, arg := range declared {
		args[arg.Name] = nil
		switch err := reaches(engine, op, args); {
		case err == nil:
			op.takes[arg.Name] = !arg.Optional
		case arg.Optional:
			// It can do without this one, which Run then refuses by its name.
			op.barred[arg.Name] = err
			delete(args, arg.Name)
		default:
			return doorOperation{}, fmt.Errorf("%q needs the argument %q, which no call can give it: %w", name, arg.Name, err)
		}
	}
	return op, nil
}

// reaches is nil when a call of op with these arguments, as Run writes it, is
// read as that and as nothing else. The language has names of its own, and where
// an app gave one of them to an operation or to an argument, the call is the
// language's: it fails, or it is answered and the operation was never asked.
// What the arguments hold makes no difference to it.
func reaches(engine *memql.MemQLEngine, op doorOperation, args map[string]any) error {
	call, err := langparser.RenderCall(op.call, args)
	if err != nil {
		return err
	}
	read, err := langparser.ParseExpression(call)
	if err != nil {
		return fmt.Errorf("the language keeps that name for itself: %w", err)
	}
	it, ok := read.(*langparser.FunctionCallExpr)
	if !ok || it.Kind+" "+it.Name != op.call || !maps.Equal(it.Args, args) {
		return errors.New("the language keeps that name for itself")
	}
	// The engine refuses some of what the language reads, such as each name that
	// ends in ".shape".
	verb, err := engine.DataVerb(context.Background(), call)
	if err == nil && verb != auth.VerbRead {
		// The stream refuses an assistant what it takes for a write by itself.
		return errors.New("it counts as a write, which no assistant can have run")
	}
	if op.builtin || errors.Is(err, memql.ErrUnsupportedQueryShape) {
		return err
	}
	// Any other error of a query is about a value: of an argument, which is
	// nothing here, of the person, of a setting or of the query itself. The
	// stream reads the call again when it has its values.
	return nil
}

// QueryResult is a call's answer, or one page of it.
type QueryResult struct {
	// Rows are the answer's rows as POST /memql/query gives them. A row of a
	// builtin is what it answered, without the node it travels in.
	Rows    []map[string]any
	HasMore bool
	// Cursor is what Run takes to fetch the next page of the same call.
	Cursor string
}

// QueryRefusal is a call that was refused or that failed. What went wrong is
// on the line of the node's log its reference names, and nowhere else.
type QueryRefusal struct {
	// Code is the protocol's own code, such as memql.CodeCapabilityNotHeld, the
	// one a builtin refused with (memql.BuiltinRefusal), or the name of the gRPC
	// code of a failure that has none.
	Code string
	// Status is the HTTP status that goes with it.
	Status int
	// Reference is the reference to give a person who asks.
	Reference string
}

func (r *QueryRefusal) Error() string {
	return fmt.Sprintf("the call was refused or failed: %s (status %d, reference %s)", r.Code, r.Status, r.Reference)
}

// Run runs one of those operations as the person r's assistant works for, in
// the account it works in. args are its arguments by their names. cursor is "",
// or the Cursor of the page before.
//
// r is the request as the door gave it to the app, or a copy of it with a
// context made from its own, such as the one Approvals.With gives. For any other, and for one with an Authorization
// header, which the door took out, Run fails and sends nothing.
//
// It does the same when the app gets the call wrong: the operation is not one
// it named, letter for letter; an argument is not one the operation declares, or
// has a name the language keeps for itself; one it needs is not there; a value
// is one that a call cannot carry; or there is a cursor for a builtin, whose
// answer is one page. The error says which operation or argument that is, and
// shows no value.
//
// A call that was refused or that failed is a *QueryRefusal, and its Status says
// what became of a change the call was to make: with 400, 403, 404 and 503 there
// is none, and with any other there may be one. The call lasts no longer than r's
// context: when that ends first the error wraps its cause, and there may be a
// change too.
func (q *CallerQuery) Run(r *http.Request, operation string, args map[string]any, cursor string) (QueryResult, error) {
	call, err := q.callOf(operation, args)
	if err != nil {
		return QueryResult{}, err
	}
	builtin := q.operations[operation].builtin
	if builtin && cursor != "" {
		// Its answer is one page and hands out none, so this one is another call's.
		return QueryResult{}, fmt.Errorf("the operation %q is a builtin, which takes no cursor, so it is not run", operation)
	}
	answer, err := q.run(r, call, cursor)
	if builtin {
		answer.Rows = payloads(answer.Rows)
	}
	return answer, err
}

// callOf writes the call of an operation.
func (q *CallerQuery) callOf(operation string, args map[string]any) (string, error) {
	op, named := q.operations[operation]
	if !named {
		return "", fmt.Errorf("the app did not name the operation %q when the node started, so it is not run", operation)
	}
	for _, arg := range slices.Sorted(maps.Keys(args)) {
		if err := op.barred[arg]; err != nil {
			return "", fmt.Errorf("no call can give the operation %q its argument %q, so it is not run: %w", operation, arg, err)
		}
		if _, declared := op.takes[arg]; !declared {
			return "", fmt.Errorf("the operation %q declares no argument %q, so it is not run", operation, arg)
		}
		if !carried(args[arg]) {
			return "", fmt.Errorf("a call cannot carry the value of the argument %q, so the operation %q is not run", arg, operation)
		}
	}
	for _, arg := range slices.Sorted(maps.Keys(op.takes)) {
		// A pointer or a list that is nil arrives as nil itself does.
		if value, _ := json.Marshal(args[arg]); op.takes[arg] && string(value) == "null" {
			return "", fmt.Errorf("the operation %q needs the argument %q, so it is not run", operation, arg)
		}
	}
	return langparser.RenderCall(op.call, args)
}

// carried reports whether a call can carry v as it is. A call is UTF-8, and the
// encoder puts another text in place of one that is not. fmt shows each text in
// v as it stands, unless a pointer or a String method hides it.
func carried(v any) bool {
	call, err := langparser.RenderCall("v", map[string]any{"v": v})
	return err == nil && utf8.ValidString(call+fmt.Sprint(v))
}

// run runs a call by its text, whoever wrote it, and leaves its rows as they
// come. It is what the tests of the stream's own rules ask with: an app has Run.
func (q *CallerQuery) run(r *http.Request, call, cursor string) (QueryResult, error) {
	credential, err := credentialOf(r)
	if err != nil {
		return QueryResult{}, err
	}
	approval, _ := r.Context().Value(approvedChangeKey{}).(string)
	answer, err := q.app.doorGateway.QueryApproved(r.Context(), credential, approval, call, cursor)
	var refusal *memqlgrpc.QueryRefusal
	if errors.As(err, &refusal) {
		return QueryResult{}, (*QueryRefusal)(refusal)
	}
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{Rows: answer.Data, HasMore: answer.HasMore, Cursor: answer.Cursor}, nil
}

// doorCredential gives the Authorization header a request came in at the door
// with. It is on the request's context as a function, because whatever prints a
// context, or dumps one, shows the values it carries.
type doorCredential func() string

type doorCredentialKey struct{}

// keepCredential gives a door's handler every request without its credential,
// and keeps that where credentialOf alone finds it.
func keepCredential(door http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		kept := doorCredential(func() string { return header })
		// A copy: what stands around the handler goes on with the request it had.
		r = r.Clone(context.WithValue(r.Context(), doorCredentialKey{}, kept))
		r.Header.Del("Authorization")
		door.ServeHTTP(w, r)
	})
}

// credentialOf is the credential r came in at the door with. The door took the
// Authorization header out, so one that is there now was put in since. No call
// runs with that one, whatever it holds, and whoever put it in may think so: the
// request is refused.
func credentialOf(r *http.Request) (string, error) {
	if r == nil {
		return "", errors.New("a call needs the request it is run for")
	}
	credential, kept := r.Context().Value(doorCredentialKey{}).(doorCredential)
	if _, assistant := AssistantFrom(r.Context()); !kept || !assistant {
		return "", errors.New("the request did not come in at the door for assistants, so no call is run for it")
	}
	if len(r.Header.Values("Authorization")) > 0 {
		return "", errors.New("the request has an Authorization header, which the door took out, so no call is run for it")
	}
	return credential(), nil
}

// payloads are the rows of a builtin's answer without the nodes they travel in.
// The answer is one object of nodes by their ids. Its order is lost there, and
// the stamps tell it: the engine gives the first node the latest
// (memql.IntegrationCapability.PreserveOrder).
func payloads(answer []map[string]any) []map[string]any {
	type entry struct {
		id  string
		at  time.Time
		row map[string]any
	}
	var entries []entry
	for _, nodes := range answer {
		for id, value := range nodes {
			node, _ := value.(map[string]any)
			row, ok := node["payload"].(map[string]any)
			if !ok {
				row = map[string]any{"value": node["payload"]}
			}
			stamp, _ := node["createdAt"].(string)
			at, _ := time.Parse(time.RFC3339Nano, stamp)
			entries = append(entries, entry{id, at, row})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if later := b.at.Compare(a.at); later != 0 {
			return later
		}
		return strings.Compare(a.id, b.id)
	})
	var rows []map[string]any
	for _, e := range entries {
		rows = append(rows, e.row)
	}
	return rows
}
