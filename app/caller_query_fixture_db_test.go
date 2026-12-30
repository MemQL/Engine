package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// caller_query_fixture_db_test.go -- what the tests of a door's calls stand on
// (caller_query_db_test.go): a whole API node over a real database, with an app
// that keeps notes and serves the door, a person of its, and their assistant.

// noteApp is that app: its DSL, and the Go behind its builtins.
const noteApp = "doornotes"

var noteTree = map[string]string{
	"concepts.memql": `/// A note, of one account.
@belongsTo(account)
@rowAuthz(owner="ownerUserId", clusterOwner)
concept note {
  ownerUserId  string
  title        string
  accountId    string
}

/// A line of somebody's diary, which nobody else reads.
@rowAuthz(owner="ownerUserId")
concept diary {
  ownerUserId  string!
  text         string
}

/// A card pinned to something else, which it holds a copy of.
@rowAuthz(public, requiresIdentity, reason="Everybody who is signed in reads the cards.")
@serverWritten(clusterOwner)
concept card {
  about  object
}
`,
	"shapes.memql": `use doornotes.concepts.{ note, diary, card }

@row
shape note noteFull {
  row.id
  title
  accountId
}

@row
shape diary diaryLine {
  row.id
  text
}

@row
shape card cardFace {
  about
}
`,
	"queries.memql": `use doornotes.concepts.{ note, diary, card }
use doornotes.shapes.{ noteFull, diaryLine, cardFace }

/// Every note, two to a page.
query note notesAll {
  sort      "title", "asc", "row.id", "asc"
  paginate  2
  shape     noteFull
}

/// Every note, two to a page, from the other end.
query note notesBackwards {
  sort      "title", "desc", "row.id", "asc"
  paginate  2
  shape     noteFull
}

/// What is switched off.
@disabled
query note notesRetired {
  shape  noteFull
}

/// The notes of one account.
query note notesOf {
  args {
    account  string!
  }
  filter  row => row.accountId == args.account
  sort    "title", "asc"
  shape   noteFull
}

/// The caller's diary.
query diary diaryAll {
  shape  diaryLine
}

/// What every card is about.
query card cardsAll {
  shape  cardFace
}

/// What the app alone asks.
@serverOnly
query note notesOfAll {
  shape  noteFull
}
`,
	"mutations.memql": `use doornotes.concepts.{ note }

/// Write a note.
@requiresCapability("execute", "app:doornotes/write")
@actor
mutation note writeNote {
  args {
    noteId  string!
    title   string!
  }
  insert {
    accept { title }
    stamp {
      id: args.noteId
      ownerUserId: actor.userId
    }
  }
}

/// Give a note another title.
@requiresCapability("execute", "app:doornotes/write")
mutation note retitleNote {
  args {
    noteId  string!
    title   string!
  }
  update {
    accept { title }
    stamp { id: args.noteId }
  }
}
`,
	"logic.memql": `use doornotes.mutations.{ writeNote }

/// Write a note, and return it.
@requiresCapability("execute", "app:doornotes/write")
logic keepNote {
  args {
    noteId  string!
    title   string!
  }
  written := mutation writeNote(noteId: args.noteId, title: args.title)
  return written.first()
}
`,
	"builtins.memql": `/// Who asks, and in which account.
@executor("integration.doornotes.whoAsks")
@description("Who asks, and in which account.")
builtin whoAsks { }

/// The notes of the account the caller's session acts in.
@executor("integration.doornotes.notesHere")
@description("The notes of the account the caller's session acts in.")
builtin notesHere { }

/// Have the app write a note.
@requiresCapability("execute", "app:doornotes/write")
@executor("integration.doornotes.jotDown")
@description("Have the app write a note.")
builtin jotDown {
  noteId  string!
  title   string!
}

/// Hear what it is given. The language keeps the name trace for itself.
@executor("integration.doornotes.hears")
@description("Hear what it is given.")
builtin hears {
  text    string!
  trace   string
  list    []string
  object  object
  any     any
}

/// What needs an argument whose name the language keeps for itself.
@executor("integration.doornotes.hears")
@description("What needs an argument whose name the language keeps for itself.")
builtin configured {
  config  string!
}

/// What a plug-in does that is not in this program.
@executor("integration.elsewhere.does")
@description("What a plug-in does that is not in this program.")
builtin doneElsewhere { }

/// What is switched off.
@disabled
@executor("integration.doornotes.hears")
@description("What is switched off.")
builtin retired { }

/// What has a mutation's name, and is none.
@executor("integration.doornotes.hears")
@description("What has a mutation's name, and is none.")
builtin mutationsHeard { }

/// What only a person may do.
@executor("integration.doornotes.personsOwn")
@description("What only a person may do.")
builtin personsOwn { }

/// Do what the test says.
@requiresCapability("execute", "app:doornotes/write")
@executor("integration.doornotes.acts")
@description("Do what the test says.")
builtin acts { }

/// What is always refused, in a code of its own.
@executor("integration.doornotes.refuses")
@description("What is always refused, in a code of its own.")
builtin refuses { }

/// What the owner alone may do.
@requiresCapability("create", "role")
@executor("integration.doornotes.hears")
@description("What the owner alone may do.")
builtin ownersOnly { }

/// What always fails.
@executor("integration.doornotes.breaks")
@description("What always fails.")
builtin breaks { }

/// What ends when its caller has gone.
@executor("integration.doornotes.waits")
@description("What ends when its caller has gone.")
builtin waits { }
`,
}

// noteWriters gives every older role the app's one right.
func noteWriters() string {
	seeds := "use rbac.concepts.{ capability }\n"
	for _, role := range []string{"owner", "developer", "admin", "user", "viewer"} {
		seeds += fmt.Sprintf("@description(\"%s: the notes.\")\nseed capability doornotes-%s { roleSlug: %q  verb: \"execute\"  resourceType: \"app:doornotes/write\"  predefined: true }\n", role, role, role)
	}
	return seeds
}

// home is the account that an assistant works in: one that its person owns or, where places
// decide, the organization's, which is the only one there is.
func home() string {
	if auth.PlacesDecide() {
		return primaryAccount
	}
	return "a1"
}

// noteOperations are what the app runs behind its door. One is named the longer
// way, which tells it from another app's of the same name.
var noteOperations = []string{
	"notesAll", "notesBackwards", "notesOf", "diaryAll", "cardsAll", "whoAsks", noteApp + ".notesHere", "jotDown", "hears", "personsOwn", "acts", "breaks", "waits",
}

// enginesOperations are some of the Engine's own that go by the person's role
// and do not ask who is calling.
var enginesOperations = []string{"roleCreate", "grantSet", "personInvitationCallOff"}

// isInvited stores an invitation into the organization that is still open.
func (n *notesNode) isInvited(t *testing.T, id string) {
	t.Helper()
	_, err := n.db.ExecContext(n.ctx, `INSERT INTO "MemoryNodes" (id, type, "createdBy", "createdAt", schema, payload, concept) VALUES (?, 'object', 'test', now(), '{}',
		jsonb_build_object('kind', 'user', 'status', 'pending', 'active', true, 'inviterId', 'v1:identity:user:somebody', 'inviteeEmail', ?::text, 'tokenHash', ?::text,
			'accountId', 'self', 'accountRole', 'member', 'expiresAt', to_char(now() + interval '1 day', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')), 'v1:identity:invitation')`,
		"v1:identity:invitation:"+id, id+"@example.test", id)
	require.NoError(t, err)
}

// breaksWith is what the app's failing builtin says, which no caller is told.
const breaksWith = "the ledger at 10.0.0.7 refused the connection"

// noSuchNote is what the app's refusing builtin answers.
var noSuchNote = &memql.BuiltinRefusal{Status: int32(codes.NotFound), Code: "note_not_found", Sentence: "there is no such note"}

// notesOn is whether the nodes a test starts have the app's plug-in. Plug-ins
// are registered for good, so the other tests' nodes opt out of it.
var notesOn atomic.Bool

func init() {
	memql.RegisterPlugin(noteApp, func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		if !notesOn.Load() {
			return nil, nil
		}
		return &notesPlugin{engine: pctx.Engine, heard: make(chan map[string]any, 1), began: make(chan struct{}, 1), ended: make(chan struct{}, 1)}, nil
	})
}

type notesPlugin struct {
	engine memql.IntegrationEngineAccess
	// asked counts the calls of whoAsks.
	asked atomic.Int32
	// heard holds the arguments of the last call of hears.
	heard chan map[string]any
	// acts is what the builtin of this name does.
	acts func(ctx context.Context) error
	// began and ended tell of each call of waits.
	began, ended chan struct{}
}

func (*notesPlugin) IntegrationName() string { return noteApp }

func (p *notesPlugin) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{
		{Name: "whoAsks", Handler: p.whoAsks},
		{Name: "notesHere", Handler: p.notesHere},
		{Name: "jotDown", Handler: p.jotDown},
		{Name: "hears", Handler: func(_ context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			p.heard <- args
			return nil, nil
		}},
		{Name: "personsOwn", Handler: p.personsOwn},
		{Name: "acts", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return nil, p.acts(ctx)
		}},
		{Name: "refuses", Handler: func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
			return nil, noSuchNote
		}},
		{Name: "breaks", Handler: func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
			return nil, errors.New(breaksWith)
		}},
		{Name: "waits", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			p.began <- struct{}{}
			<-ctx.Done()
			p.ended <- struct{}{}
			return nil, ctx.Err()
		}},
	}
}

// reply is one row of a builtin's answer.
func reply(id string, payload map[string]any) memorynodes.MemoryNode {
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return memorynodes.MemoryNode{ID: id, Concept: "integration:" + noteApp, Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: raw}
}

func (p *notesPlugin) whoAsks(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	p.asked.Add(1)
	caller, _ := auth.AccessFromContext(ctx)
	account, bound := auth.SessionAccountFromContext(ctx)
	assistant, isAssistant := auth.AssistantSession(ctx)
	answer := map[string]any{
		"user": caller.UserId, "role": string(caller.Role),
		"accountIsKnown": bound, "account": account.Account, "accountSetBy": account.SetBy,
		"isAssistant": isAssistant, "assistant": assistant,
	}
	if assistant.Approval != "" {
		answer["approval"] = assistant.Approval // which the assistant's own form leaves out
	}
	return []memorynodes.MemoryNode{reply("whoAsks", answer)}, nil
}

func (p *notesPlugin) notesHere(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	here, _ := auth.SessionAccountFromContext(ctx)
	found, err := p.engine.Execute(ctx, fmt.Sprintf("query notesOf(account: %q)", here.Account))
	if err != nil {
		return nil, err
	}
	var out []memorynodes.MemoryNode
	for _, row := range memql.MaterializeRows(found) {
		out = append(out, reply(fmt.Sprint(row["id"]), row))
	}
	return out, nil
}

// jotDown writes with the mutation a person may call themselves, as its caller.
func (p *notesPlugin) jotDown(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	call, err := langparser.RenderCall("mutation writeNote", args)
	if err != nil {
		return nil, err
	}
	if _, err := p.engine.Execute(ctx, call); err != nil {
		return nil, err
	}
	_, forAnAssistant := auth.AssistantSession(ctx)
	return []memorynodes.MemoryNode{reply("jotDown", map[string]any{"forAnAssistant": forAnAssistant})}, nil
}

func (*notesPlugin) personsOwn(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	person, err := auth.RequirePersonSession(ctx)
	if err != nil {
		return nil, err
	}
	return []memorynodes.MemoryNode{reply("personsOwn", map[string]any{"person": person})}, nil
}

// notesNode is an API node with the app and its door.
type notesNode struct {
	*doorNode
	ctx    context.Context
	client *http.Client
	// calls are the app's own operations, and engines a second list with some
	// of the Engine's.
	calls, engines *CallerQuery
	// handle is what the app does with a request, of an assistant at the door
	// or of a person at the app's other route.
	handle http.HandlerFunc
}

// alsoDefine has the app's DSL hold these definitions too, for this test.
func alsoDefine(t *testing.T, definitions string) {
	t.Helper()
	noteTree["more.memql"] = "use doornotes.concepts.{ note }\nuse doornotes.shapes.{ noteFull }\n" + definitions
	t.Cleanup(func() { delete(noteTree, "more.memql") })
}

// startNotesNode starts one. also is done while the app is wired.
func startNotesNode(t *testing.T, also ...func(*Wiring)) *notesNode {
	t.Helper()
	tree := fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
	}
	for name, text := range noteTree {
		tree[name] = &fstest.MapFile{Data: []byte(text)}
	}
	tree["seeds.memql"] = &fstest.MapFile{Data: []byte(noteWriters())}
	memqldsl.RegisterTree(noteApp, tree)
	auth.RegisterPermissions(noteApp, auth.Own, auth.Permission{ID: "write", Says: "Write notes", For: auth.ForTeam, Money: auth.NotMoney,
		Opens: []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:doornotes/write"}}})
	t.Cleanup(func() { auth.UnregisterPermissions(noteApp) })
	t.Cleanup(func() { memqldsl.UnregisterTree(noteApp) })
	notesOn.Store(true)
	t.Cleanup(func() { notesOn.Store(false) })

	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cluster := newStandingCluster(t)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":               "memql",
		"MEMQL_DATABASE_DSN":               dbtest.EmptyDatabase(t, "an API node with an app behind its door"),
		"MEMQL_DEPLOY_PROVIDER":            "docker-local",
		"MEMQL_IDENTITY_ENABLED":           "true",
		"MEMQL_IDENTITY_BASE_URL":          "",
		"MEMQL_IDENTITY_VERIFIER_BASE_URL": cluster.feedURL,
		"MEMQL_IDENTITY_VERIFIER_AUDIENCE": "memql",
		"MEMQL_ASSISTANT_DOOR_URL":         exampleDoor,
	} {
		t.Setenv(name, value)
	}
	nodeEnv(t, "bff", loopbackAddress(t))

	n := &notesNode{ctx: ctx, client: &http.Client{Timeout: 30 * time.Second}}
	RegisterWiring(noteApp, func(w *Wiring) (err error) {
		path, _ := w.DoorPath()
		if n.calls, err = w.CallerQuery(noteOperations...); err != nil {
			return err
		}
		if n.engines, err = w.CallerQuery(enginesOperations...); err != nil {
			return err
		}
		for _, do := range also {
			do(w)
		}
		handler := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { n.handle(rw, r) })
		return errors.Join(
			w.Handle(Route{Pattern: "POST " + path, Surface: AssistantDoor, Handler: handler}),
			w.Handle(Route{Pattern: "POST /notes", Surface: SignedIn, Handler: handler}))
	})
	t.Cleanup(func() { unregisterWiring(noteApp) })
	api, log := startNodeLogging(t, ctx, "API", buildAPINode)
	require.NoError(t, api.engine.ReloadCapabilityCatalog(ctx))
	n.doorNode = &doorNode{
		standingNode: &standingNode{app: api, db: api.BunDB(), store: &identity.Store{Engine: api.engine, Logger: api.Logger}},
		cluster:      cluster, log: log,
	}
	return n
}

// works is what whoever has this role acts as.
func works(role string) string {
	if !auth.PlacesDecide() {
		return role
	}
	if role == "reader" || role == "viewer" {
		return "member"
	}
	return "manager"
}

// notesPerson is a person of this role. Where places decide, whoever writes notes is a manager,
// and whoever only reads a member.
func (n *notesNode) notesPerson(t *testing.T, role string) string {
	t.Helper()
	user := n.person(t, role)
	if works(role) == "manager" && role != "admin" { // an admin is one already
		isAManager(t, n.app, user)
	}
	return user
}

// isAViewer takes the rights to change something from a person.
func (n *notesNode) isAViewer(t *testing.T, user string) {
	t.Helper()
	less := map[string]any{"role": "viewer"}
	if auth.PlacesDecide() {
		less = map[string]any{"place": "member"}
	}
	n.change(t, user, less)
}

// connected is a node with a person of this role who owns the accounts, works
// in the first of them by default, and has an assistant.
func connected(t *testing.T, role string, accounts ...string) *notesNode {
	t.Helper()
	n := startNotesNode(t)
	n.user = n.notesPerson(t, role)
	for _, account := range accounts {
		n.give(t, n.user, account)
	}
	if len(accounts) > 1 {
		// Where a person's sessions start is the account they chose last.
		n.ask(t, n.signIn(t, n.cluster, n.user).first, fmt.Sprintf("builtin accountSwitch(accountId: %q)", accounts[0]), "")
	}
	n.connect(t, "s1", n.user)
	return n
}

// give makes a person the owner of an account, in place of whoever was. The organization is
// everybody's who has a place.
func (n *notesNode) give(t *testing.T, person, account string) {
	t.Helper()
	if account == primaryAccount {
		return
	}
	const concept = "v1:accounts:account"
	payload, err := json.Marshal(map[string]any{
		"ownerUserId": memql.BareShortId(person), "name": account, "status": "active", "domainStatus": "unverified",
	})
	require.NoError(t, err)
	row := memorynodes.MemoryNode{ID: concept + ":" + account, Concept: concept, Type: memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond), CreatedBy: "test-fixture", Schema: json.RawMessage("{}"), Payload: payload}
	_, err = n.db.NewInsert().Model(&row).Exec(n.ctx)
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(concept)
}

// token is one of the assistant's, in the account that it works in.
func (n *notesNode) token(t *testing.T, change func(*identity.AssistantIssueInput)) string {
	t.Helper()
	return n.doorNode.token(t, func(in *identity.AssistantIssueInput) {
		in.Account = home()
		if change != nil {
			change(in)
		}
	})
}

// inAccount is a token of the connection "s1" for an account.
func (n *notesNode) inAccount(t *testing.T, account string) string {
	t.Helper()
	return n.token(t, func(in *identity.AssistantIssueInput) { in.Account, in.AccountName = account, account })
}

// operate has the app run one of its operations, in a request that came in at
// the door with this token.
func (n *notesNode) operate(t *testing.T, token, operation string, args map[string]any, cursor string) (QueryResult, error) {
	t.Helper()
	return n.atTheDoor(t, token, func(r *http.Request) (QueryResult, error) { return n.calls.Run(r, operation, args, cursor) })
}

// run has it run a call by its text, which an app cannot: what the stream
// itself refuses is asked this way.
func (n *notesNode) run(t *testing.T, token, call, cursor string) (QueryResult, error) {
	t.Helper()
	return n.atTheDoor(t, token, func(r *http.Request) (QueryResult, error) { return n.calls.run(r, call, cursor) })
}

func (n *notesNode) atTheDoor(t *testing.T, token string, runs func(*http.Request) (QueryResult, error)) (result QueryResult, err error) {
	t.Helper()
	err = errors.New("the request did not come to the app")
	n.handle = func(_ http.ResponseWriter, r *http.Request) { result, err = runs(r) }
	code, _, body := n.post(t, "/mcp", token, "")
	require.Equal(t, http.StatusOK, code, body)
	return result, err
}

// sendsToNobody puts a gateway in place of the door's that counts the
// connections it is asked for, and makes none.
func (n *notesNode) sendsToNobody(t *testing.T) (asked *atomic.Int32) {
	t.Helper()
	asked = new(atomic.Int32)
	counts, err := memqlgrpc.NewGateway(memqlgrpc.GatewayOptions{Logger: n.app.Logger, Endpoint: "passthrough:///nowhere", DialOpts: []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			asked.Add(1)
			return nil, errors.New("there is nothing there")
		}),
	}})
	require.NoError(t, err)
	t.Cleanup(counts.Close)
	n.app.doorGateway = counts
	return asked
}

// onceOpen has something happen while a call is on its way: the node has let the
// call's stream in and greeted it, and the call itself goes down it after that.
func (n *notesNode) onceOpen(t *testing.T, happens func()) {
	t.Helper()
	own := n.app.doorGateway
	held, err := memqlgrpc.NewGateway(memqlgrpc.GatewayOptions{Logger: n.app.Logger, Endpoint: "passthrough:///door", DialOpts: append(n.app.grpcServer.DoorDialOptions(),
		grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, open grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
			stream, err := open(ctx, desc, cc, method, opts...)
			return &heldStream{stream, happens}, err
		}))})
	require.NoError(t, err)
	t.Cleanup(func() { held.Close(); n.app.doorGateway = own })
	n.app.doorGateway = held
}

// heldStream is a stream whose call waits for the greeting and for what happens then.
type heldStream struct {
	grpc.ClientStream
	happens func()
}

func (s *heldStream) SendMsg(m any) error {
	if m.(*memqlv1.MemqlClientMessage).GetExecuteQuery() != nil {
		for said := new(memqlv1.MemqlServerMessage); said.GetServerHello() == nil; {
			if err := s.RecvMsg(said); err != nil {
				return err
			}
		}
		s.happens()
	}
	return s.ClientStream.SendMsg(m)
}

// refused is run for a call that must be refused: it returns the refusal.
func (n *notesNode) refused(t *testing.T, token, call string) *QueryRefusal {
	t.Helper()
	result, err := n.run(t, token, call, "")
	var refusal *QueryRefusal
	require.ErrorAs(t, err, &refusal, call)
	require.Zero(t, result, call)
	require.Regexp(t, `^ERR-[0-9a-f]{32}$`, refusal.Reference, call)
	return refusal
}

// ask is POST /memql/query for a person, in their own session.
func (n *notesNode) ask(t *testing.T, token, call, cursor string) QueryResult {
	t.Helper()
	code, _, body := n.post(t, "/memql/query", token, queryBody(t, call, cursor))
	require.Equal(t, http.StatusOK, code, body)
	var answer struct {
		Result struct {
			Data []map[string]any
			Meta struct {
				HasMore bool
				Cursor  string
			}
		}
		Errors []any
	}
	require.NoError(t, json.Unmarshal([]byte(body), &answer))
	require.Empty(t, answer.Errors, call)
	return QueryResult{Rows: answer.Result.Data, HasMore: answer.Result.Meta.HasMore, Cursor: answer.Result.Meta.Cursor}
}

// titles is the title of every note there is.
func (n *notesNode) titles(t *testing.T) (titles []string) {
	t.Helper()
	require.NoError(t, n.db.NewRaw(`SELECT DISTINCT payload->>'title' FROM "MemoryNodes" WHERE concept = 'v1:doornotes:note' ORDER BY 1`).Scan(n.ctx, &titles))
	return titles
}

// note is a note of the node's person, in this account.
func (n *notesNode) note(t *testing.T, account, title string) {
	t.Helper()
	n.asTheApp(t, fmt.Sprintf(`insert("v1:doornotes:note", id="n-%s", payload={"ownerUserId":%q,"title":%q,"accountId":%q})`, title, n.user, title, account))
}

// plugin is the app's plug-in on this node.
func (n *notesNode) plugin(t *testing.T) *notesPlugin {
	t.Helper()
	p, ok := n.app.engine.IntegrationByName(noteApp).(*notesPlugin)
	require.True(t, ok)
	return p
}

// noteRow is a note as noteFull shows it.
func noteRow(account, title string) map[string]any {
	return map[string]any{"id": "n-" + title, "title": title, "accountId": account}
}

// post sends one request to the node over loopback, as a client outside it
// does, and returns the answer whole.
func (n *notesNode) post(t *testing.T, path, token, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(n.ctx, http.MethodPost, "http://"+n.app.httpServer.Address()+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Host = "api.example.test"
	if token != "" {
		carryInHeader(req, token)
	}
	resp, err := n.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, string(answer)
}

// queryBody is the body of POST /memql/query for one call.
func queryBody(t *testing.T, call, cursor string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": call, "cursor": cursor})
	require.NoError(t, err)
	return string(body)
}

// asTheApp runs a call as the app itself, past every person's view.
func (n *notesNode) asTheApp(t *testing.T, call string) {
	t.Helper()
	writer, err := memql.ContextAsInstance(n.ctx, "system:app:"+noteApp)
	require.NoError(t, err)
	_, err = n.app.engine.Execute(auth.ContextWithInternalOrigin(writer), call)
	require.NoError(t, err, call)
}
