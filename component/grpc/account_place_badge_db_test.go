package memql

// WHAT A PLACE IN AN ACCOUNT OPENS, OVER THE STREAM. Somebody asks as they came in: in their own
// session, or with their badge at a shared terminal, where their place counts for no more than the
// terminal's own role stands for. A change goes by two gates here: the stream's, which asks whether
// the role on the call may change data at all, and the engine's, which asks about the account. What
// an operation of an app stores for its caller goes by the second alone, and so somebody who is a
// viewer on the instance and a Member of their account works there. And a stream that goes on with
// another credential answers by the one it has then, in what it is asked and in what it is told as
// it happens.

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

const (
	deskPage = "v1:clientdesk:page"
	deskApp  = "app:clientdesk"
)

// clientDesk is an instance with a client's account whose list has one app, which of the
// built-in roles only an owner's and a developer's have. A page is a record of that app. The
// account is owned by a viewer, and has somebody of every other role.
type clientDesk struct {
	*doors
	own   func(user, email, role string) string
	badge func(user, terminal string, ttl time.Duration) string
}

// deskOperation is the app's one operation: it stores a page for whoever calls it, as they are.
type deskOperation struct{ engine *memqlengine.MemQLEngine }

func (*deskOperation) IntegrationName() string { return "clientdesk" }

func (o *deskOperation) Capabilities() []memqlengine.IntegrationCapability {
	return []memqlengine.IntegrationCapability{{Name: "keep", Handler: func(ctx context.Context, args map[string]any, _ int) ([]concept.MemoryNode, error) {
		call, err := parser.RenderCall("mutation writePage", args)
		if err != nil {
			return nil, err
		}
		_, err = o.engine.Execute(ctx, call)
		return nil, err
	}}}
}

func newClientDesk(t *testing.T) *clientDesk {
	t.Helper()
	memqldsl.RegisterTree("clientdesk", fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
		"concepts.memql": {Data: []byte(`use identity.concepts.{ user }

/// What an account's people write down and share.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, shared, stated)
concept page {
  ownerUserId string
  title       string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`)},
		"queries.memql": {Data: []byte(`use clientdesk.concepts.{ page }

/// Every page the caller's tier admits.
@actor
query page allPages {
  sort "title", "asc"
}
`)},
		"mutations.memql": {Data: []byte(`use clientdesk.concepts.{ page }

/// Give a page another title.
mutation page retitlePage {
  args {
    pageId string!
    title  string!
  }
  update {
    id:    args.pageId
    title: args.title
  }
}

/// Write a page of one's own.
@actor
mutation page writePage {
  args {
    pageId    string!
    accountId string!
  }
  insert {
    accept { accountId }
    stamp {
      id: args.pageId
      ownerUserId: actor.userId
      title: args.pageId
    }
  }
}
`)},
		"builtins.memql": {Data: []byte(`
/// Has the app write a page for whoever calls.
@executor("integration.clientdesk.keep")
builtin keepPage {
  pageId    string!
  accountId string!
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree("clientdesk") })
	memqlengine.RegisterOrganizationOwned(deskPage, deskApp)
	t.Cleanup(func() { memqlengine.UnregisterOrganizationOwned(deskPage) })
	d := &clientDesk{doors: newDoors(t)}
	d.own, d.badge, d.stream.verifier = newRotateAuthFixtureWithBadge(t)
	require.NoError(t, d.engine.RegisterIntegration(&deskOperation{engine: d.engine}))

	d.givesTheApp(t, "owner", "developer")
	d.write(t, "v1:accounts:account", "client", map[string]any{
		"name": "Client", "ownerUserId": "v1:identity:user:a-viewer", "status": "active", "domainStatus": "unverified", "allowedApps": []string{deskApp},
	})
	d.write(t, "v1:identity:group", "acct-client", map[string]any{
		"name": "Client", "kind": "account", "accountId": "v1:accounts:account:client", "status": "active", "ownerUserId": "",
	})
	for who, place := range map[string]string{
		"a-viewer": "admin", "another-viewer": "viewer", "a-user": "admin", "another-user": "member",
		"a-admin": "admin", "a-developer": "developer", "a-owner": "developer",
	} {
		d.write(t, "v1:identity:groupMembership", "acct-client-"+who, map[string]any{
			"groupId": "v1:identity:group:acct-client", "userId": "v1:identity:user:" + who, "accountId": "v1:accounts:account:client",
			"origin": "added", "status": "active", "organizationRole": place, "clientApprovedBy": "v1:identity:user:a-viewer",
		})
	}
	return d
}

// givesTheApp makes the app one of these roles' own.
func (d *clientDesk) givesTheApp(t *testing.T, roles ...string) {
	t.Helper()
	for _, role := range roles {
		d.write(t, "v1:rbac:capability", "cap-"+role+"-clientdesk", map[string]any{
			"roleSlug": role, "verb": "read", "resourceType": deskApp, "effect": "allow", "predefined": true, "active": true,
		})
	}
	require.NoError(t, d.engine.ReloadCapabilityCatalog(context.Background()))
}

// writesPage stores a page of the client's account that somebody wrote who has gone since.
func (d *clientDesk) writesPage(t *testing.T, id string) {
	t.Helper()
	d.write(t, deskPage, id, d.page(id))
}

func (d *clientDesk) page(id string) map[string]any {
	return map[string]any{"ownerUserId": "v1:identity:user:somebody-gone", "accountId": "client", "title": id}
}

// session is the token of somebody's own session, or of their badge at a terminal of this role.
func (d *clientDesk) session(who, role, terminal string) (token, name string) {
	user := "v1:identity:user:" + who
	if terminal == "" {
		return d.own(user, who+"@example.test", role), who + " in their own session"
	}
	return d.badge(user, terminal, time.Hour), who + " with a badge at the terminal of a " + terminal
}

// deskStream is a stream that somebody has open, and how many messages it was sent.
type deskStream struct {
	*clientDesk
	session *streamSession
	client  *recordingClientStream
	asked   int
}

// opens is a stream that was opened with a token and is told of every event.
func (d *clientDesk) opens(t *testing.T, token string) *deskStream {
	t.Helper()
	claims := said(t, token)
	subject, _ := claims["sub"].(string)
	client := newRecordingClientStream(auth.ContextWithToken(auth.ContextWithClaims(auth.ContextWithClientOrigin(context.Background()), claims),
		&auth.TokenInfo{Subject: subject, Claims: claims}))
	session := newTestStreamSession(d.stream, client)
	session.subscriptions.Store("every-event", &subscriptionInfo{
		kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS, patterns: []string{"graph.node.*.#"},
	})
	return &deskStream{clientDesk: d, session: session, client: client}
}

// asks executes a statement and is the bare ids of the rows that came back, or why it was refused.
func (s *deskStream) asks(t *testing.T, statement string, args map[string]any) (rows []string, refused string) {
	t.Helper()
	s.asked++
	request := fmt.Sprintf("request-%d", s.asked)
	require.NoError(t, s.session.handleMessage(&memqlv1.MemqlClientMessage{MessageId: request, Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
		ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: request, Query: called(t, statement, args)}}}))
	require.Eventually(t, func() bool {
		for _, reply := range s.client.snapshot() {
			if failed := reply.GetQueryError(); failed != nil && failed.GetRequestId() == request {
				refused = "refused: " + failed.GetError().GetCode()
				return true
			}
			if answer := reply.GetQueryResult(); answer != nil && answer.GetRequestId() == request && answer.GetDone() {
				for _, node := range answer.GetResult().GetBundle().GetNodes() {
					rows = append(rows, memqlengine.BareShortId(node.GetId()))
				}
				return true
			}
		}
		return false
	}, 30*time.Second, time.Millisecond, statement)
	return rows, refused
}

// goesOnWith is the same stream with another token.
func (s *deskStream) goesOnWith(t *testing.T, token string) {
	t.Helper()
	require.NoError(t, s.session.handleRotateAuth(&memqlv1.MemqlClientMessage{MessageId: "rotate"}, &memqlv1.RotateAuthMsg{AccessToken: token}))
	sent := s.client.snapshot()
	did := sent[len(sent)-1].GetRotateAuthResult()
	require.NotNil(t, did)
	require.True(t, did.GetOk(), "%s: %s", did.GetError(), did.GetErrorDescription())
}

// opened is what the one page of the account is to whoever has the stream: whether the list has
// it, whether they are told of it as it happens, and whether a change of it is stored.
func (s *deskStream) opened(t *testing.T, id string) (listed, told, changed bool) {
	t.Helper()
	listed, told = s.shows(t, id, s.page(id))
	title := fmt.Sprintf("changed %d", time.Now().UnixNano())
	_, refused := s.asks(t, "mutation retitlePage", map[string]any{"pageId": id, "title": title})
	changed = s.stored(t, deskPage+":"+id, "title") == title
	require.Equal(t, changed, refused == "", "it is refused and stored, or neither: %s", refused)
	return listed, told, changed
}

// shows is the first two of these, of a page that is stored like this.
func (s *deskStream) shows(t *testing.T, id string, page map[string]any) (listed, told bool) {
	t.Helper()
	rows, refused := s.asks(t, "query allPages", nil)
	require.Empty(t, refused)
	told = delivered(t, s.session, s.client, eventForFanOut{concept: deskPage, id: deskPage + ":" + id, row: page}) == 1
	return slices.Contains(rows, id), told
}

// keeps is whether a page of their own is stored in an account that somebody writes by one of the
// two ways there are: a mutation that they call, or the app's operation.
func (s *deskStream) keeps(t *testing.T, statement, account string) bool {
	t.Helper()
	id := fmt.Sprintf("kept-%d", time.Now().UnixNano())
	_, refused := s.asks(t, statement, map[string]any{"pageId": id, "accountId": account})
	n, err := s.db.NewSelect().Table("MemoryNodes").Where("id = ?", deskPage+":"+id).Count(context.Background())
	require.NoError(t, err)
	require.Equal(t, n == 1, refused == "", "it is refused and stored, or neither: %s", refused)
	return n == 1
}

const (
	aMutation     = "mutation writePage"
	theAppsOwnWay = "builtin keepPage"
)

func TestABadgeOpensAnAccountsRecordsOverTheStreamAsFarAsTheTerminalsRoleGoes(t *testing.T) {
	authtest.RolesDecide(t)
	d := newClientDesk(t)
	d.writesPage(t, "the-page")
	const nothing, shown, changed = "nothing", "shown", "shown and changed"
	for _, tc := range []struct{ who, role, at, opens string }{
		{"a-viewer", "viewer", "", shown}, // it is their account, and no viewer changes data over the stream
		{"another-viewer", "viewer", "", nothing},
		{"another-user", "user", "", nothing},
		{"a-user", "user", "", changed},
		{"a-admin", "admin", "", nothing}, // the app is not one of their role's
		{"a-developer", "developer", "", changed},
		{"a-owner", "owner", "", changed},

		{"a-viewer", "viewer", "viewer", nothing},
		{"a-viewer", "viewer", "user", nothing},
		{"a-viewer", "viewer", "admin", shown},
		{"a-viewer", "viewer", "developer", shown},
		{"a-user", "user", "viewer", nothing},
		{"a-user", "user", "user", nothing},
		{"a-user", "user", "admin", changed},
		{"a-user", "user", "developer", changed},
		{"a-admin", "admin", "viewer", nothing},
		{"a-admin", "admin", "user", nothing},
		{"a-admin", "admin", "admin", nothing},
		{"a-developer", "developer", "viewer", nothing},
		{"a-developer", "developer", "user", nothing},
		{"a-developer", "developer", "admin", nothing},
		{"a-developer", "developer", "developer", changed},
		{"a-owner", "owner", "viewer", nothing},
		{"a-owner", "owner", "user", nothing},
		{"a-owner", "owner", "admin", nothing},
		{"a-owner", "owner", "developer", changed},
	} {
		token, name := d.session(tc.who, tc.role, tc.at)
		listed, told, stored := d.opens(t, token).opened(t, "the-page")
		require.Equal(t, tc.opens != nothing, listed, "%s, in the list", name)
		require.Equal(t, tc.opens != nothing, told, "%s, as it happens", name)
		require.Equal(t, tc.opens == changed, stored, "%s, changed", name)
	}
}

// A CLIENT'S OWN PERSON IS A VIEWER ON THE INSTANCE, whatever place their account gave them. Their
// role lets no mutation of theirs through the stream, in their own session either. What the app
// stores for them goes by their place, so at a terminal that lends writing they store a record in
// their own account as they do in their own session, and at a viewer's they read.
func TestAClientsMemberWorksInTheirAccountAtATerminalThatLendsWriting(t *testing.T) {
	authtest.RolesDecide(t)
	d := newClientDesk(t)
	d.writesPage(t, "the-page")
	const who = "the-clients-own"
	d.write(t, "v1:identity:user", who, map[string]any{"displayName": who, "primaryEmail": who + "@example.test", "role": "viewer", "active": true})
	d.write(t, "v1:identity:groupMembership", "acct-client-"+who, map[string]any{
		"groupId": "v1:identity:group:acct-client", "userId": "v1:identity:user:" + who, "accountId": "v1:accounts:account:client",
		"origin": "added", "status": "active", "organizationRole": "member", "allowedApps": []string{deskApp},
	})
	for terminal, stores := range map[string]bool{"": true, "viewer": false, "reader": false, "user": true, "writer": true, "admin": true, "developer": true} {
		token, name := d.session(who, "viewer", terminal)
		stream := d.opens(t, token)
		listed, told, changed := stream.opened(t, "the-page")
		require.True(t, listed && told, "%s is shown the account's page", name)
		require.False(t, changed, "%s changes it by a mutation", name)
		require.False(t, stream.keeps(t, aMutation, "client"), "%s stores one by a mutation", name)
		require.Equal(t, stores, stream.keeps(t, theAppsOwnWay, "client"), "%s, by the app", name)
		require.False(t, stream.keeps(t, theAppsOwnWay, "self"), "%s, by the app, in an account they are not in", name)
	}
}

// OWNING THE PRIMARY ACCOUNT COUNTS LIKE A PLACE IN IT once its ownership is separate, whether its
// owner owns the instance too or not. At every terminal they are shown its records, and at each that
// lends writing they store one of their own.
func TestThePrimaryAccountsOwnerWorksInItAtATerminalThatLendsWriting(t *testing.T) {
	authtest.RolesDecide(t)
	d := newClientDesk(t)
	d.givesTheApp(t, "admin", "user", "viewer")
	page := d.page("the-page")
	page["accountId"] = "self"
	d.write(t, deskPage, "the-page", page)
	for owner, role := range map[string]string{"a-owner": "owner", "a-user": "user"} {
		d.write(t, "v1:accounts:account", "self", map[string]any{
			"name": "Primary", "ownerUserId": "v1:identity:user:" + owner, "status": "active", "domainStatus": "unverified", "separateOwnership": true,
		})
		for terminal, stores := range map[string]bool{"": true, "viewer": false, "user": true, "admin": true, "developer": true} {
			token, name := d.session(owner, role, terminal)
			stream := d.opens(t, token)
			listed, told := stream.shows(t, "the-page", page)
			require.True(t, listed, "%s, in the list", name)
			require.True(t, told, "%s, as it happens", name)
			for _, way := range []string{aMutation, theAppsOwnWay} {
				require.Equal(t, stores, stream.keeps(t, way, "self"), "%s, by %s", name, way)
			}
		}
	}
}

// The person and the role are the same before and after: the terminal lends the role that they
// have themselves.
func TestAStreamThatGoesOnWithABadgeOpensWhatTheBadgeDoes(t *testing.T) {
	authtest.RolesDecide(t)
	d := newClientDesk(t)
	d.writesPage(t, "the-page")
	const who = "v1:identity:user:a-user"
	own := func() string { return d.own(who, "a-user@example.test", "user") }
	badge := func() string { return d.badge(who, "user", time.Hour) }
	is := func(s *deskStream, opens bool, when string) {
		t.Helper()
		listed, told, changed := s.opened(t, "the-page")
		require.Equal(t, opens, listed, "%s, in the list", when)
		require.Equal(t, opens, told, "%s, as it happens", when)
		require.Equal(t, opens, changed, "%s, changed", when)
	}
	first := d.opens(t, own())
	is(first, true, "their own session")
	first.goesOnWith(t, badge())
	is(first, false, "the stream goes on with their badge")
	first.goesOnWith(t, d.badge(who, "admin", time.Hour))
	is(first, true, "it goes on with their badge at an administrator's terminal, where their place counts for more")
	first.goesOnWith(t, badge())
	is(first, false, "it goes on with the one before")
	first.goesOnWith(t, own())
	is(first, true, "it goes on with their own session")

	second := d.opens(t, badge())
	is(second, false, "their badge")
	second.goesOnWith(t, own())
	is(second, true, "the stream goes on with their own session")
	is(first, true, "the other stream, which has their own session too")
}
