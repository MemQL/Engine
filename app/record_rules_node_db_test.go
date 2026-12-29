package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/sdk/go/client"
)

// ruleNode is an API node, built by the builder its program calls and with
// everything that builder wires, and a person of each role signed in on it.
//
// Who may write and read a kind of record is asked here, because a rule has to
// hold on the two routes a client has, its stream and POST /memql/query, with
// the plug-ins and the gates a started node puts on them.
type ruleNode struct {
	*replica
	cluster *standingCluster
	log     *lockedBuffer

	owner, developer, admin, writer, reader *rulePerson
}

// rulePerson is one person with a live session on the node, holding the token
// of their sign-in.
type rulePerson struct {
	signedIn
	node    *ruleNode
	role    string
	badge   bool   // they hold their badge to a terminal, and role is the terminal's
	as      string // what else a failure calls them, where others have the same role
	conn    *client.Connection
	queries *client.QueryClient
	turn    int        // how often they asked over the one route or the other
	until   *testing.T // the test that they are connected for
	cursor  string     // where a list goes on that they read, sent with whatever they ask
}

// withARole is the arguments that make somebody, with a new role for them where places decide.
func (n *ruleNode) withARole(t *testing.T, args map[string]any) map[string]any {
	t.Helper()
	if !auth.PlacesDecide() {
		return args
	}
	made, err := n.app.engine.ChangeRoles(t.Context(), n.owner.user, memqlengine.RoleChange{Does: memqlengine.RoleSaved,
		Name: fmt.Sprintf("Role %d", time.Now().UnixNano()), Permissions: []string{"settings/automations"}})
	require.NoError(t, err)
	args = maps.Clone(args)
	args["roleIds"] = []any{made.Role.ID}
	return args
}

func (p *rulePerson) who() string {
	return cmp.Or(p.as, p.role)
}

// startRuleNode starts the node on an empty database of the test's own, with what the
// test changes about it.
func startRuleNode(t *testing.T, changes ...func(*App)) *ruleNode {
	t.Helper()
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	// The people ask at the same time. The pool keeps its connections, or every
	// question would open one.
	t.Setenv("MEMORY_NODES_DATABASE_MAX_IDLE_CONNS", "10")
	// On a busy machine an answer may take longer than a node gives one in service.
	t.Setenv("MEMQL_SERVER_WRITE_TIMEOUT_MS", fmt.Sprint((3 * patient).Milliseconds()))
	cluster, api, log := startAPINode(t, ctx, "an API node that is asked who may write and read", changes...)
	n := &ruleNode{cluster: cluster, log: log, replica: api}
	n.owner, n.developer, n.admin = n.someone(t, "owner"), n.someone(t, "developer"), n.someone(t, "admin")
	n.writer, n.reader = n.someone(t, "writer"), n.someone(t, "reader")
	return n
}

// everyone is a person of each role, the highest first.
func (n *ruleNode) everyone() []*rulePerson {
	return []*rulePerson{n.owner, n.developer, n.admin, n.writer, n.reader}
}

// administrators is whoever looks after people, the owner first. Where places decide the admin
// is a manager (person), and a developer a member.
func (n *ruleNode) administrators() []*rulePerson {
	if auth.PlacesDecide() {
		return []*rulePerson{n.owner, n.admin}
	}
	return []*rulePerson{n.owner, n.developer, n.admin}
}

// someone is one more person of the role, signed in and connected.
func (n *ruleNode) someone(t *testing.T, role string) *rulePerson {
	t.Helper()
	return n.connect(t, role, n.person(t, role))
}

// connect signs a person of the role in, with a token that names them by the id
// as it is given here, and connects them.
func (n *ruleNode) connect(t *testing.T, role, user string) *rulePerson {
	t.Helper()
	p := &rulePerson{node: n, role: role, signedIn: n.signIn(t, n.cluster, user), until: t}
	p.opensAStream(t)
	return p
}

func (p *rulePerson) opensAStream(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patient)
	defer cancel()
	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: p.node.app.grpcServer.Address(), Token: p.first, Logger: p.node.app.Logger})
	require.NoError(t, err)
	p.until.Cleanup(conn.Close)
	p.conn, p.queries = conn, client.NewQueryClient(conn.Dispatcher())
}

// takesABadge has somebody hold their badge to the terminal that this person has open. It
// goes on as them from then on, on its stream and over HTTP, under the role of the terminal.
func (p *rulePerson) takesABadge(t *testing.T, of *rulePerson) {
	t.Helper()
	grant, _, err := p.node.cluster.issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
		UserId: of.user, RoleCeiling: p.role, BadgeIdentityId: "v1:identity:identity:a-badge",
		TTLOverride: 2 * time.Hour, // it outlasts the test, as a token of theirs does
	}, time.Now().UTC())
	require.NoError(t, err)
	p.goesOnWith(t, signedIn{user: of.user, first: grant})
	p.badge, p.as = true, fmt.Sprintf("%s's badge at the %s's terminal", of.role, p.role)
}

// goesOnWith has the stream that is open go on with another credential.
func (p *rulePerson) goesOnWith(t *testing.T, credential signedIn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patient)
	defer cancel()
	require.NoError(t, p.conn.Dispatcher().RotateAuth(ctx, credential.first))
	p.signedIn = credential
}

// send puts one stream message to the node and gives its reply.
func (p *rulePerson) send(t *testing.T, msg *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
	defer cancel()
	reply, err := p.conn.Dispatcher().SendAndWait(ctx, msg)
	require.NoError(t, err)
	return reply
}

// ruleAnswer is what one route said to one statement.
type ruleAnswer struct {
	route string
	text  string           // what the client was sent
	rows  []map[string]any // the rows of it
	// refused holds the node's own line about a refusal, empty when it answered.
	refused string
}

// everyRoute asks the same over the stream and over HTTP.
func (p *rulePerson) everyRoute(t *testing.T, statement string) []ruleAnswer {
	t.Helper()
	return []ruleAnswer{p.overTheStream(t, statement), p.overHTTP(t, statement)}
}

func (p *rulePerson) overTheStream(t *testing.T, statement string) ruleAnswer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
	defer cancel()
	got := ruleAnswer{route: "the stream"}
	result, err := p.executes(ctx, statement)
	if p.wentOver(err) {
		p.opensAStream(t)
		if result, err = p.executes(ctx, statement); p.wentOver(err) {
			p.opensAStream(t)
			got.text = memqlgrpc.AccountSwitchedReason // it is what the statement asked for
			return got
		}
	}
	if err != nil {
		var refused *client.QueryError
		require.ErrorAs(t, err, &refused, "the stream failed on %s", statement)
		got.text, got.refused = err.Error(), p.node.reason(t, refused.Reference, statement)
		return got
	}
	raw, err := json.Marshal(result.Raw())
	require.NoError(t, err)
	got.text = string(raw)
	for _, row := range result.Rows() {
		got.rows = append(got.rows, row)
	}
	return got
}

// executes sends a statement over the stream.
func (p *rulePerson) executes(ctx context.Context, statement string) (*client.Result, error) {
	if p.cursor == "" {
		return p.queries.ExecuteNamed(ctx, "asked", statement)
	}
	page, err := p.queries.ExecutePaginated(ctx, statement, p.cursor)
	if err != nil {
		return nil, err
	}
	return client.ResultFromRows(page.Rows), nil
}

// readsOnAt is this person with a list open, who asks from the middle of reading it: what
// their client sends has the place with it where the list goes on.
func (p *rulePerson) readsOnAt(cursor string) *rulePerson {
	reads := *p
	reads.cursor = cursor
	return &reads
}

// wentOver says whether a question was not answered because the node has ended the
// stream. It does so when the session acts in another account from now on, and a
// client then connects again.
func (p *rulePerson) wentOver(err error) bool {
	var refused *client.QueryError
	if err == nil || errors.As(err, &refused) {
		return false
	}
	select {
	case <-p.conn.Dispatcher().Done():
	case <-time.After(patient):
	}
	ended := p.conn.Dispatcher().RecvErr()
	return ended != nil && strings.Contains(ended.Error(), memqlgrpc.AccountSwitchedReason)
}

func (p *rulePerson) overHTTP(t *testing.T, statement string) ruleAnswer {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": statement, "cursor": p.cursor})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "http://"+p.node.app.httpServer.Address()+memqlgrpc.GatewayPath, bytes.NewReader(body))
	require.NoError(t, err)
	carryInHeader(req, p.first)
	resp, err := (&http.Client{Timeout: 3 * patient}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Reference string `json:"error_id"`
		}
		_ = json.Unmarshal(raw, &refusal)
		require.Fail(t, "not an answer to a statement", "%d to %s: %s %s", resp.StatusCode, statement, raw, p.node.reason(t, refusal.Reference, statement))
	}
	var reply struct {
		Result map[string]any `json:"result"`
		Errors []struct {
			Metadata map[string]string `json:"metadata"`
		} `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(raw, &reply), "%s: %s", statement, raw)
	got := ruleAnswer{route: "POST " + memqlgrpc.GatewayPath, text: string(raw)}
	if len(reply.Errors) > 0 {
		got.refused = p.node.reason(t, reply.Errors[0].Metadata["errorId"], statement)
		return got
	}
	bundle, _ := reply.Result["bundle"].(map[string]any)
	nodes, _ := bundle["nodes"].([]any)
	for _, entry := range nodes {
		node, _ := entry.(map[string]any)
		row, _ := node["payload"].(map[string]any)
		if row == nil {
			row = map[string]any{}
		}
		row["id"] = node["id"]
		got.rows = append(got.rows, row)
	}
	data, _ := reply.Result["data"].([]any)
	for _, entry := range data {
		if row, ok := entry.(map[string]any); ok {
			got.rows = append(got.rows, row)
		}
	}
	return got
}

// reason is the node's own line about a refusal: a client is given a reference
// only, and which rule refused stays in the log.
func (n *ruleNode) reason(t *testing.T, reference, statement string) string {
	t.Helper()
	require.NotEmpty(t, reference, "a refusal of %s has no reference", statement)
	return "refused: " + n.log.lastWith(reference)
}

// stored is the newest version of every row of a kind, by the row's id.
func (n *ruleNode) stored(t *testing.T, kind string) map[string]map[string]any {
	t.Helper()
	var nodes []concept.MemoryNode
	require.NoError(t, n.db.NewSelect().Model(&nodes).Where("concept = ?", kind).
		OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	out := map[string]map[string]any{}
	for _, node := range nodes {
		var row map[string]any
		require.NoError(t, json.Unmarshal(node.Payload, &row))
		out[node.ID] = row
	}
	return out
}
