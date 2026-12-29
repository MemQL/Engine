package memql

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// oneOperation is an integration that has one operation.
type oneOperation struct {
	of, name string
	does     builtinExecutorHandler
}

func (o oneOperation) IntegrationName() string { return o.of }

func (o oneOperation) Capabilities() []IntegrationCapability {
	return []IntegrationCapability{{Name: o.name, Handler: o.does}}
}

// aWayToLend is how the operation of the app below stores its row.
type aWayToLend struct {
	row  string // the row that it stores
	asks int    // how often it is asked about the credential of whoever called
	does func(ctx context.Context, id string) error
}

// appThatLends is an engine with an app whose one operation, lend, stores a row that says
// who may do what, in the way it is told.
type appThatLends struct {
	*MemQLEngine
	ways  map[string]aWayToLend
	began string // whom the operation of the list was called for last
	calls int
}

func newAppThatLends(t *testing.T) *appThatLends {
	t.Helper()
	sharedReadMergeEngine(t) // starts without the app, which other tests do not know
	memqldsl.RegisterTree("lending", withLanguageLine(fstest.MapFS{"builtins.memql": {Data: []byte(`
/// Stores a row that says who may do what, in the way it is told.
@executor("integration.lending.lend")
builtin lend {
  way string!
  id  string!
}
`)}}))
	t.Cleanup(func() { memqldsl.UnregisterTree("lending") })
	a := &appThatLends{MemQLEngine: boundaryCast(t)}
	seedPrincipal(t, a.MemQLEngine, "the-owner", auth.RoleOwner)

	server := auth.ContextWithInternalOrigin
	system := func(ctx context.Context) context.Context { return server(systemActorContext(ctx)) }
	const (
		grant     = `mutation writeGrant(grantId: %[1]q, subjectKind: "user", subjectId: %[1]q, verb: "read", resourceType: "app:first", effect: "allow")`
		operation = `builtin grantSet(subjectKind: "user", subjectId: %q, verb: "read", resourceType: "app:first", effect: "allow")`
	)
	a.ways = map[string]aWayToLend{
		"as the server": {"v1:rbac:grant:%s", 1, func(ctx context.Context, id string) error { return a.says(server(ctx), grant, id) }},
		"as the system": {"v1:rbac:grant:%s", 1, func(ctx context.Context, id string) error { return a.says(system(ctx), grant, id) }},
		"by an operation of the list, as the server": {"v1:rbac:grant:%s", 2, func(ctx context.Context, id string) error { return a.says(server(ctx), operation, id) }},
		"by an operation of the list, as the system": {"v1:rbac:grant:%s", 1, func(ctx context.Context, id string) error { return a.says(system(ctx), operation, id) }},
		"as whoever called": {conceptAccount + ":%s", 1, func(ctx context.Context, id string) error {
			return a.says(ctx, `mutation createClientAccount(accountId: %q, name: "Another")`, id)
		}},
		"by the engine's writer of places": {conceptIdentityGroupMembership + ":acct-client-%s", 1, func(ctx context.Context, id string) error {
			return a.AcceptAccountInvitation(ctx, "invite-"+id, id)
		}},
	}
	require.NoError(t, a.RegisterIntegration(oneOperation{"lending", "lend", func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
		return nil, a.ways[stringFromAny(args["way"])].does(ctx, stringFromAny(args["id"]))
	}}))
	// What stands here for the integration that has grantSet writes the grant as that does.
	require.NoError(t, a.RegisterIntegration(oneOperation{"rbac", "grantSet", func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
		a.began = stringFromAny(args["subjectId"])
		return nil, a.says(server(ctx), grant, a.began)
	}}))
	return a
}

func (a *appThatLends) says(ctx context.Context, statement string, args ...any) error {
	_, err := a.Execute(ctx, fmt.Sprintf(statement, args...))
	return err
}

// lend calls the operation. It answers how many rows are stored of what that is to store,
// and whether the operation of the list has begun.
func (a *appThatLends) lend(t *testing.T, ctx context.Context, way string) (stored int64, began bool, err error) {
	t.Helper()
	a.calls++
	id := fmt.Sprintf("lent-%d", a.calls)
	seedPrincipal(t, a.MemQLEngine, id, clientOwnerRole)
	seedAcceptedInvitation(t, a.MemQLEngine, "invite-"+id, "client", auth.AccountViewer, "client-owner", id, nil)
	err = a.says(ctx, `builtin lend(way: %q, id: %q)`, way, id)
	stored, readErr := a.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("id = ?", fmt.Sprintf(a.ways[way].row, id)).Count(context.Background())
	require.NoError(t, readErr)
	return stored, a.began == id, err
}

// AN OPERATION THAT NO LIST HERE KNOWS. An app brings its own, and its handler writes as
// the server or as the system, or has the engine write, so nothing where the row is
// stored names who called. Whoever comes as themselves changes with it who may do what.
// For a badge, for a program that runs for somebody, and for work carried on without a
// grant, it stores nothing of that in any of these ways, and an operation of the list that
// it calls does not begin.
func TestAnAppsOperationChangesNothingOfWhoMayDoWhatForABadge(t *testing.T) {
	a := newAppThatLends(t)
	for who, caller := range callers(t) {
		ac, _ := auth.AccessFromContext(caller.ctx)
		for way := range a.ways {
			if way == "as whoever called" && (ac.Synthetic || !ac.IsClusterOwner()) {
				continue // a client's account is opened by a person who has an owner's role
			}
			stored, began, err := a.lend(t, caller.ctx, way)
			if caller.may {
				assert.NoError(t, err, "%s, %s", who, way)
				assert.EqualValues(t, 1, stored, "%s, %s: what it stores", who, way)
				continue
			}
			assert.True(t, auth.IsPersonSessionRequired(err), "%s, %s: %v", who, way, err)
			assert.Zero(t, stored, "%s, %s: it is stored", who, way)
			assert.False(t, began, "%s, %s: the operation of the list began", who, way)
		}
	}
	require.Equal(t, 14*6-4, a.calls)
}

// SUCH AN OPERATION ASKS WHETHER THE CREDENTIAL STANDS that its caller came with, in each
// of these ways, whoever the row is stored as. Where it has ended since they connected,
// the operation is refused with what became of it, and stores nothing. It asks once. An
// operation of the list that it calls for the same person asks for itself besides.
func TestAnAppsOperationChangesItWithACredentialThatStands(t *testing.T) {
	a, own := newAppThatLends(t), callers(t)["their own session"].ctx
	ended := errors.New("the credential has ended")
	for name, way := range a.ways {
		asked := 0
		came := func(verdict error) context.Context {
			asked = 0
			return auth.ContextWithCredentialStanding(own, theOwner, func() error { asked++; return verdict })
		}
		stored, _, err := a.lend(t, came(nil), name)
		assert.NoError(t, err, "%s", name)
		assert.EqualValues(t, 1, stored, "%s: what it stores", name)
		assert.Equal(t, way.asks, asked, "%s: how often it asked", name)

		stored, began, err := a.lend(t, came(ended), name)
		assert.ErrorIs(t, err, ended, "%s", name)
		assert.Zero(t, stored, "%s: it is stored", name)
		assert.False(t, began, "%s: the operation of the list began", name)
		assert.Equal(t, 1, asked, "%s: how often it asked", name)
	}
}

// ownedRowsEngine is an engine that has the two owned kinds of ownerKeepConcepts.
func ownedRowsEngine(t *testing.T) (*MemQLEngine, *bun.DB, context.Context) {
	t.Helper()
	before := memorynodes.All()
	memqldsl.RegisterTree(ownerKeepDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(ownerKeepConcepts)},
		"mutations.memql": {Data: []byte(ownerKeepMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(ownerKeepDomain)
		memorynodes.ReplaceAll(before)
	})
	return readMergeTestEngine(t)
}

// WHOSE A STORED ROW IS says who may do what with it, so a badge's write leaves it as it
// is. Every mutation over an owned kind stamps whoever calls it as the owner, and a
// cluster owner may write over a row of somebody else's. In their own session that takes
// the row over. With a badge, by a program that runs for them, and in work carried on
// without a grant, the change of what the row says is stored and the row stays whose it
// was.
func TestABadgesWriteLeavesAStoredRowWhoseItIs(t *testing.T) {
	authtest.RolesDecide(t)
	eng, db, ctx := ownedRowsEngine(t)
	for who, caller := range callers(t) {
		if ac, _ := auth.AccessFromContext(caller.ctx); !ac.IsClusterOwner() || auth.OriginFromContext(caller.ctx).IsInternal() {
			continue
		}
		for _, owner := range []string{"somebody-else", ""} {
			t.Run(fmt.Sprintf("%s, a row of %q", who, owner), func(t *testing.T) {
				id := fmt.Sprintf("%s-%d", uniqueSuffix("whose"), time.Now().UnixNano())
				creates, create, change, args := auth.ContextWithUserActor(ctx, owner), "createGizmoOwnerKeep", "suspendGizmoOwnerKeep", map[string]any{"gizmoId": id}
				kind := ownerKeepGizmo
				if owner == "" {
					// A row that is nobody's is the server's to write.
					creates = auth.ContextWithInternalOrigin(auth.ContextWithUserActor(ctx, "x"))
					create, change, args, kind = "createCogWithoutOwner", "suspendCogOwnerKeep", map[string]any{"cogId": id}, ownerKeepCog
				}
				stored := runMutation(t, creates, eng, create, args)
				was := latestPayload(t, ctx, db, kind, stored)["ownerUserId"]
				runMutation(t, caller.ctx, eng, change, args)
				now := latestPayload(t, ctx, db, kind, stored)
				require.Equal(t, "suspending", now["status"], "what the row says is not changed")
				if caller.may {
					require.Equal(t, conceptIdentityUser+":the-owner", now["ownerUserId"])
				} else {
					require.Equal(t, was, now["ownerUserId"])
				}
			})
		}
	}
}

// WHOSE THE ROW OF A BARE INSERT IS is for a cluster owner to say, who comes as themselves:
// it may name somebody else, or nobody. With a badge, and in work carried on without a
// grant, the row is the caller's own, as it is for everybody who is no cluster owner. The
// row that a program inserts is the person's whom it runs for.
func TestTheRowOfABadgesBareInsertIsTheCallers(t *testing.T) {
	authtest.RolesDecide(t)
	eng, db, ctx := ownedRowsEngine(t)
	for who, caller := range callers(t) {
		if ac, _ := auth.AccessFromContext(caller.ctx); !ac.IsClusterOwner() || auth.OriginFromContext(caller.ctx).IsInternal() {
			continue
		}
		for _, owner := range []any{conceptIdentityUser + ":somebody-else", nil} {
			t.Run(fmt.Sprintf("%s, a row of %v", who, owner), func(t *testing.T) {
				id, payload := fmt.Sprintf("%s-%d", uniqueSuffix("new"), time.Now().UnixNano()), map[string]any{"status": "running"}
				if owner != nil {
					payload["ownerUserId"] = owner
				}
				_, err := eng.Execute(caller.ctx, rawInsertOf(t, ownerKeepCog, id, payload))
				require.NoError(t, err)
				is := latestPayload(t, ctx, db, ownerKeepCog, ownerKeepCog+":"+id)
				require.Equal(t, "running", is["status"])
				if caller.may {
					require.Equal(t, owner, is["ownerUserId"])
				} else {
					require.Equal(t, conceptIdentityUser+":the-owner", is["ownerUserId"])
				}
			})
		}
	}
}
