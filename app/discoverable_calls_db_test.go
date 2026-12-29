package app

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// catalogue is an app of the test's own that tells whoever asks what they may
// do. It answers a call over the stream, and within that call asks the engine
// about each construct there is. Its notes are a kind of an account's that
// leaves its rows to the queries that say who may call them. Its settings are the
// cluster's, and the cluster's owner alone writes them.
type catalogue struct{ engine *memqlengine.MemQLEngine }

const catalogueApp = "catalogue"

// declareCatalogue adds the app's definitions to the nodes that start after it.
func declareCatalogue(t *testing.T) {
	t.Helper()
	memqldsl.RegisterTree(catalogueApp, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"builtins.memql": {Data: []byte(`/// The names of everything the caller may do.
@executor("integration.catalogue.mayDo")
builtin mayDo { }
`)},
		"concepts.memql": {Data: []byte(`/// A note about an account.
@serverWritten(through="addNote")
@rowAuthz(gatedQueries)
@belongsTo(account, stated)
concept note {
  accountId  string!
  text       string!
}

/// What the catalogue is set to.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept setting {
  text  string!
}
`)},
		"queries.memql": {Data: []byte(`use catalogue.concepts.{ note }

/// Every note.
@requiresRank("developer")
query note notesAll {
  filter  row => row.text != ""
}

/// Every note, asked for by nobody in particular.
query note notesOfAnybody {
  filter  row => row.text != ""
}
`)},
		"mutations.memql": {Data: []byte(`use catalogue.concepts.{ note, setting }

/// Add a note about an account.
@requiresRank("developer")
mutation note addNote {
  args {
    noteId     string!
    accountId  string!
    text       string!
  }
  insert {
    id: args.noteId
    args.accountId
    args.text
  }
}

/// Add a setting.
mutation setting addSetting {
  args {
    settingId  string!
    text       string!
  }
  insert {
    id: args.settingId
    args.text
  }
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree(catalogueApp) })
}

func (catalogue) IntegrationName() string { return catalogueApp }

func (c catalogue) Capabilities() []memqlengine.IntegrationCapability {
	return []memqlengine.IntegrationCapability{{Name: "mayDo", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]concept.MemoryNode, error) {
		names := []string{}
		c.engine.Functions().Range(func(_ string, fn *memqlengine.Function) bool {
			if _, told := c.engine.DiscoverableFunction(ctx, callName(fn)); told {
				names = append(names, callName(fn))
			}
			return true
		})
		payload, err := json.Marshal(map[string]any{"names": names})
		return []concept.MemoryNode{{ID: "mayDo", Concept: "integration:catalogue:answer", Type: concept.NodeTypeObject, CreatedAt: time.Now(), Payload: payload}}, err
	}}}
}

// oneRow is the one row a builtin of the node answers the person with.
func (p *rulePerson) oneRow(t *testing.T, call string) map[string]any {
	t.Helper()
	answer := p.overTheStream(t, call)
	require.Empty(t, answer.refused, call)
	require.Len(t, answer.rows, 1, call)
	return answer.rows[0]
}

// mayDo is what the catalogue tells the person they may do.
func (p *rulePerson) mayDo(t *testing.T) map[string]bool {
	t.Helper()
	told := map[string]bool{}
	names, _ := p.oneRow(t, "builtin catalogue.mayDo()")["names"].([]any)
	for _, name := range names {
		told[name.(string)] = true
	}
	return told
}

// isIn is the account the person's session is in, and what they are there.
func (p *rulePerson) isIn(t *testing.T) (account, role string) {
	t.Helper()
	says := p.oneRow(t, "builtin myAccounts()")
	account, _ = says["sessionAccountId"].(string)
	accounts, _ := says["accounts"].([]any)
	for _, entry := range accounts {
		if one, _ := entry.(map[string]any); one["accountId"] == account {
			role, _ = one["role"].(string)
		}
	}
	return account, role
}

// looksOn signs in one more person of the role, in a client's account where they
// may only look. The client's owner added them.
func (n *ruleNode) looksOn(t *testing.T, role string) *rulePerson {
	t.Helper()
	user, owner, account := n.person(t, role), n.person(t, "viewer"), "client-of-the-"+role
	for _, row := range []struct {
		kind, id string
		fields   map[string]any
	}{
		{clientAccount, account, map[string]any{"name": account, "status": "active", "domainStatus": "unverified", "ownerUserId": owner}},
		{"v1:identity:group", "acct-" + account, map[string]any{"name": account, "kind": "account", "status": "active", "accountId": account}},
		{"v1:identity:groupMembership", "acct-" + account + "-" + memqlengine.BareShortId(user), map[string]any{
			"groupId": "acct-" + account, "userId": user, "accountId": account, "status": "active", "origin": "added", "organizationRole": string(auth.AccountViewer),
			"addedBy": memqlengine.BareShortId(owner), "clientApprovedBy": memqlengine.BareShortId(owner)}},
	} {
		payload, err := json.Marshal(row.fields)
		require.NoError(t, err)
		_, err = n.db.NewInsert().Model(&concept.MemoryNode{
			ID: row.kind + ":" + row.id, Concept: row.kind, Type: concept.NodeTypeObject, CreatedAt: time.Now(), CreatedBy: "system:test",
			Schema: json.RawMessage(`{}`), Payload: payload, Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
		}).Exec(t.Context())
		require.NoError(t, err)
		n.app.engine.InvalidateCacheForConcept(row.kind)
	}
	// A session starts in the account that its person was in last.
	n.connect(t, role, user).oneRow(t, fmt.Sprintf("builtin accountSwitch(accountId: %q)", account))
	p := n.connect(t, role, user)
	in, as := p.isIn(t)
	require.Equal(t, []string{account, "viewer"}, []string{in, as})
	return p
}

// asksNoAccount says whether no account has a say in a call of the construct. Its
// kind belongs to the cluster, or it is a query that says who may call it and the
// kind leaves the rows to that. Or it is a builtin that asks for a right over
// principals.
func (r *recordRules) asksNoAccount(fn *memqlengine.Function) bool {
	for _, c := range r.kinds {
		if c.Name == fn.BoundConcept {
			return c.ClusterWide() || fn.FunctionKind == "query" && r.leftToItsGate(fn)
		}
	}
	return fn.IsBuiltin() && fn.RequiresCapability.Resource == auth.ResourcePrincipal
}

// aCall is the person's call of a construct. One that changes a row is about a row
// that is there, and one that makes a row makes theirs, under the id.
func (r *recordRules) aCall(t *testing.T, p *rulePerson, fn *memqlengine.Function, id string) string {
	t.Helper()
	switch {
	case fn.IsBuiltin():
		args := map[string]any{}
		for _, arg := range fn.BuiltinArgs.Fields {
			args[arg.Name] = anArgument(t, arg, id)
		}
		return rendered("builtin", callName(fn), args)
	case fn.MutationTemplate != nil:
		rows := r.rows[fn.BoundConcept]
		like := rows[slices.IndexFunc(rows, func(row *madeRow) bool { return row.id == fn.BoundConcept+":"+row.word })]
		if fn.MutationTemplate.Kind == ast.MutationKindUpdate {
			id = like.word
		}
		return rendered("mutation", callName(fn), r.argsFor(t, fn, id, p.user, like))
	}
	return callFor(fn, r.rows[fn.BoundConcept][0])
}

// refusedAtTheGate says whether a call was refused for who makes it, whatever row
// it is about.
func refusedAtTheGate(refusal string) bool {
	return capabilityRefused.MatchString(refusal) || rankRefused.MatchString(refusal) ||
		strings.Contains(refusal, "holds no create capability on the data plane") ||
		strings.Contains(refusal, "is server-only and cannot be called by a client") ||
		strings.Contains(refusal, "declares the clusterOwner tier")
}

// refusedForARow is what a call may be refused for though its caller is told of
// it: the row it is about is somebody else's, or is not there, or stands in a way
// that does not allow it. Or it is about permissions, and places do not decide here.
var refusedForARow = regexp.MustCompile(`declares the owned tier|no such (user|session)|a client writes no credential of type|last_owner|account_owner_required|permissions_not_used`)

// WHAT ASKS NO ACCOUNT IS TOLD AS IT RUNS, whichever account a person is in. A
// call about what belongs to the cluster asks what their role may do there. So
// does a query that says who may call it, over a kind that leaves its rows to
// such queries. People whose account lets them do less than their role does ask a
// catalogue what they may do, and then make a call of each of these. One they are
// told of runs, or is refused for the row it is about. They are read from the
// node's own registry, so one declared tomorrow is called without anybody adding
// it here.
func TestWhatAsksNoAccountIsToldAsItRuns(t *testing.T) {
	rolesDecide(t)
	declareCatalogue(t)
	r := newRecordRules(t)
	engine := r.app.engine
	require.NoError(t, engine.RegisterIntegration(catalogue{engine}))

	// Whose the organization is has not been said yet, so nobody but the cluster's owner
	// has a place in the instance's own account.
	require.NoError(t, engine.StartOwnership(t.Context(), r.owner.user, ""))
	r.owner.oneRow(t, `builtin accountSwitch(accountId: "self")`)
	owner := r.connect(t, "owner", r.owner.user)
	in, as := owner.isIn(t)
	require.Equal(t, []string{"self", "instance-owner"}, []string{in, as})
	require.True(t, engine.MayAccessAccountContent(auth.ContextWithAccess(t.Context(), &auth.AccessContext{UserId: owner.user, Role: auth.RoleOwner}), in))
	require.False(t, engine.MayAccessAccountContent(auth.ContextWithAccess(t.Context(), &auth.AccessContext{UserId: r.developer.user, Role: auth.RoleDeveloper}), in))

	// What the cluster's owner alone writes: new rows and a change of one.
	owners := []string{"catalogue.addSetting", "cluster.createNode", "cluster.updateNodeHealth", "platform.setGlobalSecret"}
	for _, who := range []struct {
		name   string
		person *rulePerson
		// runs names some of the calls that run for them, refused some that do not.
		runs, refused []string
		// looks says whether their account lets them look at what is its own.
		looks bool
	}{
		{"the cluster's owner, who has every right in the instance's account", owner,
			append(owners, "identity.auditEventsBrowse", "identity.createPATIdentity", "identity.invitationById", "identity.nodeTokenIdentitiesAdmin", "identity.pendingUserInvitations"), nil, true},
		{"a developer, who has no place in the instance's account", r.connect(t, "developer", r.developer.user),
			[]string{"identity.auditEventsBrowse", "identity.createPATIdentity"}, owners, false},
		{"an admin, who has no place in the instance's account", r.connect(t, "admin", r.admin.user),
			[]string{"identity.auditEventsBrowse", "identity.createPATIdentity"}, owners, false},
		{"a writer who only looks on in a client's account", r.looksOn(t, "writer"),
			[]string{"identity.createPATIdentity", "identity.updateMyName"}, append(owners, "identity.nodeTokenIdentitiesAdmin", "identity.pendingUserInvitations"), true},
		{"a reader who only looks on in a client's account", r.looksOn(t, "reader"),
			[]string{"identity.authActivityForSelf", "identity.scheduleMyAccountDeletion", "identity.cancelMyScheduledDeletion"},
			[]string{"identity.createPATIdentity", "identity.updateMyName"}, true},
	} {
		t.Run(who.name, func(t *testing.T) {
			told, ran := who.person.mayDo(t), map[string]bool{}
			for i, fn := range r.calls {
				if !r.asksNoAccount(fn) {
					continue
				}
				name, call := callName(fn), r.aCall(t, who.person, fn, fmt.Sprintf("%s%dx", who.person.role, i))
				got := who.person.overTheStream(t, call)
				ran[name] = got.refused == ""
				assert.Equal(t, !refusedAtTheGate(got.refused), told[name], "told %t, and %s: %s%s", told[name], call, got.text, got.refused)
				if told[name] && !ran[name] {
					assert.Regexp(t, refusedForARow, got.refused, "told, and %s is refused for what may be no row", call)
				}
			}
			for _, name := range who.runs {
				assert.True(t, told[name] && ran[name], "%s: told %t, ran %t", name, told[name], ran[name])
			}
			for _, name := range who.refused {
				assert.False(t, told[name] || ran[name], "%s: told %t, ran %t", name, told[name], ran[name])
			}
			// About everything else their account is asked as well.
			var others []string
			for _, fn := range r.calls {
				if name := callName(fn); told[name] && !r.asksNoAccount(fn) {
					others = append(others, name)
				}
			}
			assert.Equal(t, who.looks, len(others) > 0, "told of what their account has a say in: %q", others)
		})
	}
}

// A WRITE ASKS THE ACCOUNT, also where the queries over its kind ask none. The
// account that a new row names judges it. So whoever has no place in the account
// they are in is told of the query and not of the mutation, and that is how
// their calls go. The cluster's owner has every right there, whosever it is.
func TestAWriteOverAnAccountsKindAsksTheAccount(t *testing.T) {
	rolesDecide(t)
	declareCatalogue(t)
	n := startRuleNode(t)
	engine := n.app.engine
	require.NoError(t, engine.RegisterIntegration(catalogue{engine}))
	asks := func(p *rulePerson, note string) (told map[string]bool, refused string) {
		told = p.mayDo(t)
		assert.True(t, told["catalogue.notesAll"])
		assert.Empty(t, p.overTheStream(t, "query catalogue.notesAll()").refused)
		return told, p.overTheStream(t, rendered("mutation", "catalogue.addNote", map[string]any{"noteId": note, "accountId": "self", "text": note})).refused
	}
	for _, p := range []*rulePerson{n.owner, n.developer} {
		told, refused := asks(p, "by the "+p.role)
		assert.True(t, told["catalogue.addNote"], p.role)
		assert.Empty(t, refused, p.role)
	}

	require.NoError(t, engine.StartOwnership(t.Context(), n.owner.user, ""))
	told, refused := asks(n.owner, "by the owner again")
	assert.True(t, told["catalogue.addNote"])
	assert.Empty(t, refused)
	told, refused = asks(n.developer, "by the developer again")
	assert.False(t, told["catalogue.addNote"])
	assert.Contains(t, refused, "organization_forbidden")
}

// AN ACCOUNT'S TOOL IS TOLD OF WHERE THE ACCOUNT GIVES THE RIGHT. It asks for a
// right that a developer has in the instance's account. In a client's account
// where they only look on they do not have it.
func TestAnAccountsToolIsToldOfWhereTheAccountGivesTheRight(t *testing.T) {
	rolesDecide(t)
	declareCatalogue(t)
	n := startRuleNode(t)
	require.NoError(t, n.app.engine.RegisterIntegration(catalogue{n.app.engine}))
	asks := func(p *rulePerson) (told bool, refused string) {
		account, _ := p.isIn(t)
		call := rendered("builtin", "accounts.accountInventory", map[string]any{"accountId": account})
		return p.mayDo(t)["accounts.accountInventory"], p.overTheStream(t, call).refused
	}
	told, refused := asks(n.developer)
	assert.True(t, told)
	assert.Empty(t, refused)

	told, refused = asks(n.looksOn(t, "developer"))
	assert.False(t, told)
	assert.Contains(t, refused, "account_access_refused")
}
