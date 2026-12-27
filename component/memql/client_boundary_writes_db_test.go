package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
)

// The client boundary on the WRITE path: a person cannot create a row in, or
// move a row into, a client account they are not in.
// client_boundary_reads_db_test.go holds what a read returns; this file holds
// what a write may change and where it may put a row.
//
// Four rules, each for a person the boundary judges and a kind it covers, and
// for nobody else:
//  1. a stored row must pass the boundary before it is changed
//     (contentWriteAllowed, first in the write guard, ahead of the
//     cluster-owner escape and internal origin);
//  2. a Viewer of the account a row records does not change it;
//  3. a row is stored only under accounts the caller is in, at Member or above
//     (validateContentPlacement, after the account stamp);
//  4. an account a write names is held to the same set (callerMayWriteAccount,
//     the stamp's own check).
// An organization's own decision is held too: organizationDecision asks
// MayAccessAccountContent, and bars a decision about an account the caller is
// not in.
//
// THE CAST is boundaryCast's: primary-owner (a Developer of "client" and the
// owner of "other"), dev, adm and own2 in no client account, the client's own
// people, and "third", a client account nobody from the primary side is in.
//
// THE KINDS are the catalog's (mountCatalogKinds), mounted before the engines
// boot: a board is a thing an account's people build and share (an
// organization kind, whose rows are the account's whoever they name), a bin a
// person's own row the cluster owner reaches as well, a sheet a person's own
// row and nobody else's, an item a person's row shared by its list, and an
// entry and a part the rows that follow an item one and two links down.

// catalogCast is boundaryCast over engines booted with the catalog kinds
// mounted, so a write through the engine is judged by the catalog's
// declarations and the catalog's mutations are served.
func catalogCast(t *testing.T) *MemQLEngine {
	t.Helper()
	mountCatalogKinds(t)
	return boundaryCast(t)
}

// rawInsertOf is the raw insert literal for one row, the surface every writer
// has. On an id that already has a row it is an update: the executor
// read-merges onto the stored row.
func rawInsertOf(t *testing.T, concept, id string, payload map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	return fmt.Sprintf(`insert(%s, id=%s, payload=%s)`, langparser.QuoteString(concept), langparser.QuoteString(id), string(encoded))
}

// renameBinCall is the raw insert that renames a stored bin: an update, read
// merged onto the row as stored.
func renameBinCall(t *testing.T, id, name string) string {
	t.Helper()
	return rawInsertOf(t, catalogBin, id, map[string]any{"name": name})
}

// storedVersionOf is the newest stored version of a row, nil when none is.
func storedVersionOf(t *testing.T, e *MemQLEngine, concept, id string) map[string]any {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), concept, id)
	require.NoError(t, err)
	if !found {
		return nil
	}
	return accountRowPayload(row)
}

// writeOn runs one write through Execute, the path every client and every
// server writer reaches executeWrite by.
func writeOn(e *MemQLEngine, ctx context.Context, call string) error {
	_, err := e.Execute(ctx, call)
	return err
}

// edgePublishContext is a server actor holding the owner role: an id under
// system:, and no Synthetic flag, on all three surfaces a write reads (the
// claims, the token and the access context).
func edgePublishContext() context.Context {
	claims := map[string]any{"sub": "system:edge-publish", "role": string(auth.RoleOwner)}
	ctx := auth.ContextWithClaims(context.Background(), claims)
	ctx = auth.ContextWithToken(ctx, auth.BuildTokenInfo(claims))
	return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: "system:edge-publish", Role: auth.RoleOwner})
}

// demoteToViewer is the client's owner removing primary-owner from "client"
// and adding them back as a Viewer, through account access management.
func demoteToViewer(t *testing.T, e *MemQLEngine) {
	t.Helper()
	_, err := accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "remove": true})
	require.NoError(t, err)
	_, err = accessChange(t, e, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{"primary-owner"}, "role": "viewer"})
	require.NoError(t, err)
	require.Equal(t, auth.AccountViewer, inAccountOf(t, e, "client", "primary-owner"), "fixture: the account made them a Viewer")
}

func TestAPrimaryPersonCannotCreateARowInAClientAccountTheyAreNotIn(t *testing.T) {
	e := catalogCast(t)
	board := func(id, owner string) string {
		return rawInsertOf(t, catalogBoard, id, map[string]any{"ownerUserId": owner, "title": id, "status": "draft", "accountId": "client"})
	}

	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }
	require.ErrorIs(t, writeOn(e, dev(), board("board-dev-client", "dev")), ErrClientAccountNotJoined,
		"a raw insert filed a board in a client account dev is not in")
	require.Nil(t, storedVersionOf(t, e, catalogBoard, "board-dev-client"))

	// The same write by somebody the account admitted.
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.NoError(t, writeOn(e, owner(), board("board-owner-client", "primary-owner")))
	require.Equal(t, "client", bareAccount(storedVersionOf(t, e, catalogBoard, "board-owner-client")["accountId"]))
}

func TestAPrimaryPersonCannotMoveARowIntoOne(t *testing.T) {
	e := catalogCast(t)
	seedBoardFor(t, e, "board-dev-self", "dev", "self")
	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }
	move := func(account string) string {
		return rawInsertOf(t, catalogBoard, "board-dev-self", map[string]any{"accountId": account})
	}

	require.ErrorIs(t, writeOn(e, dev(), move("client")), ErrClientAccountNotJoined)
	require.Equal(t, "self", bareAccount(storedVersionOf(t, e, catalogBoard, "board-dev-self")["accountId"]), "the refused move left the row where it was")

	// Placed in "other", dev may move the same board there: the refusal above
	// was the account, not the board or the move.
	placeStaff(t, e, "other", "dev", auth.AccountDeveloper)
	require.NoError(t, writeOn(e, dev(), move("other")))
	require.Equal(t, "other", bareAccount(storedVersionOf(t, e, catalogBoard, "board-dev-self")["accountId"]))

	// A CHILD THAT FOLLOWS ITS PARENT. The stamp files a bookmark under the
	// account of the row it points at (`via`), and on a write the server makes
	// in a person's name (internal origin, stating the owner it writes for) it
	// follows the parent whoever writes. There is no owner arm at placement:
	// dev's own new row is not filed in "client" for them.
	seedRowIn(t, e, catalogSheet, "sheet-client", "ownerUserId", userRef("member"), "client", map[string]any{"body": "The client's sheet"})
	bookmark := func(id, owner string) string {
		return rawInsertOf(t, catalogBookmark, id, map[string]any{"ownerUserId": owner, "sourceRef": catalogSheet + ":sheet-client"})
	}
	bookmarks := func() int {
		t.Helper()
		n, err := e.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).
			Where("concept = ?", catalogBookmark).Where("payload->>'sourceRef' = ?", catalogSheet+":sheet-client").Count(context.Background())
		require.NoError(t, err)
		return int(n)
	}
	require.ErrorIs(t, writeOn(e, auth.ContextWithInternalOrigin(dev()), bookmark("bookmark-dev", "dev")), ErrClientAccountNotJoined)
	require.Zero(t, bookmarks(), "the refused child was stored")

	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.NoError(t, writeOn(e, auth.ContextWithInternalOrigin(owner()), bookmark("bookmark-owner", "primary-owner")))
	require.Equal(t, 1, bookmarks())
}

func TestAPrimaryPersonCannotEditAClientsRowThroughTheClusterOwnerEscape(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogBin, "bin-client", "ownerUserId", userRef("member"), "client", map[string]any{"name": "Client bin"})

	// own2 holds the owner role and is in no client account. The bin's tier
	// admits a cluster owner and the write guard's escape returns before any
	// owner is read; the boundary answers first.
	own2 := func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) }
	require.ErrorIs(t, writeOn(e, own2(), renameBinCall(t, "bin-client", "Renamed by own2")), ErrOrganizationRowForbidden)
	// Internal origin says trusted Go is writing. The actor is still own2.
	require.ErrorIs(t, writeOn(e, auth.ContextWithInternalOrigin(own2()), renameBinCall(t, "bin-client", "Renamed by own2's server")), ErrOrganizationRowForbidden)
	require.Equal(t, "Client bin", storedVersionOf(t, e, catalogBin, "bin-client")["name"])

	// primary-owner is a Developer of "client", and inside it they hold that
	// role and nothing more: the cluster-owner escape does not apply to a row
	// recorded under a client account (client_boundary_cluster_owner.go), and
	// the bin is member's private row, which a client's own Developer does not
	// rename either.
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-client", "Renamed by a Developer")), ErrClientAccountRoleBinds)
	require.Equal(t, "Client bin", storedVersionOf(t, e, catalogBin, "bin-client")["name"])
}

func TestAViewerOfAClientAccountCannotChangeAnyOfItsRows(t *testing.T) {
	e := catalogCast(t)
	seedBoardFor(t, e, "board-client", "member", "client")
	seedRowIn(t, e, catalogBin, "bin-client", "ownerUserId", userRef("member"), "client", map[string]any{"name": "Client bin"})
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }
	retitle := func(title string) string {
		return rawInsertOf(t, catalogBoard, "board-client", map[string]any{"title": title})
	}

	// As a Developer of "client" they change the account's board, as its own
	// Developer does. A member's private bin is no row of a Developer's, and
	// the cluster-owner escape does not apply inside the account
	// (client_boundary_cluster_owner.go).
	require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-client", "As a Developer")), ErrClientAccountRoleBinds)
	require.NoError(t, writeOn(e, owner(), retitle("As a Developer")))

	demoteToViewer(t, e)
	require.False(t, gateAdmitsStored(t, e, owner(), catalogBin, "bin-client"),
		"a Viewer does not read a member's private bin, as the account's own Viewer does not: the cluster-owner arm does not apply inside it")
	require.True(t, rootsVisibleTo(t, e, owner(), rawRead(catalogBoard))["board-client"], "a Viewer reads the board")

	require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-client", "As a Viewer")), ErrClientAccountViewer)
	require.ErrorIs(t, writeOn(e, auth.ContextWithInternalOrigin(owner()), renameBinCall(t, "bin-client", "As a Viewer's server")), ErrClientAccountViewer)
	require.Equal(t, "Client bin", storedVersionOf(t, e, catalogBin, "bin-client")["name"])

	err := writeOn(e, owner(), retitle("As a Viewer"))
	require.ErrorContains(t, err, "organization_forbidden")
	require.ErrorIs(t, err, ErrClientAccountViewer)
	require.Equal(t, "As a Developer", storedVersionOf(t, e, catalogBoard, "board-client")["title"])

	// A NEW board is refused by the placement rule, in the Viewer's words, as
	// the write guard refuses a stored row.
	err = writeOn(e, owner(), rawInsertOf(t, catalogBoard, "board-viewer-client", map[string]any{
		"ownerUserId": "primary-owner", "title": "A Viewer's board", "status": "draft", "accountId": "client",
	}))
	require.ErrorIs(t, err, ErrClientAccountViewer, "a Viewer filed a new board in the account, or was refused in other words")
	require.Nil(t, storedVersionOf(t, e, catalogBoard, "board-viewer-client"))
}

func TestAPersonEditsTheirOwnRowWhereverItIsRecorded(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogSheet, "sheet-third", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Mine", "body": "In third"})
	seedRowIn(t, e, catalogItem, "item-third", "ownerUserId", userRef("dev"), "third",
		map[string]any{"accountIds": []string{"third"}, "title": "Mine", "status": "open"})
	seedRowIn(t, e, catalogBoard, "board-third", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Third's board", "status": "live"})
	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }

	// Their own rows, edited in place, stay where they are recorded.
	require.NoError(t, writeOn(e, dev(), `mutation updateSheet(sheetId: "sheet-third", payload: {"title": "Edited", "body": "In third"})`))
	require.NoError(t, writeOn(e, dev(), rawInsertOf(t, catalogItem, "item-third", map[string]any{"title": "Edited"})))
	sheet, item := storedVersionOf(t, e, catalogSheet, "sheet-third"), storedVersionOf(t, e, catalogItem, "item-third")
	require.Equal(t, "Edited", sheet["title"])
	require.Equal(t, "third", bareAccount(sheet["accountId"]))
	require.Equal(t, "Edited", item["title"])
	require.Equal(t, "third", bareAccount(item["accountId"]))

	// Filing it somewhere else is not an edit in place. The stamp holds the
	// list a person names to the accounts they may write to (rule 4), and dev
	// is not in "client".
	err := writeOn(e, dev(), rawInsertOf(t, catalogItem, "item-third", map[string]any{"accountIds": []string{"client"}}))
	require.ErrorContains(t, err, "organization_forbidden: you are not a member of the account this v1:catalog:item row is shared with")
	require.Equal(t, "third", bareAccount(storedVersionOf(t, e, catalogItem, "item-third")["accountId"]))

	// A board names dev and is the account's row, not dev's own: an
	// organization kind has no owner arm.
	edit := rawInsertOf(t, catalogBoard, "board-third", map[string]any{"title": "Edited"})
	require.Error(t, writeOn(e, dev(), edit), "dev's own session edited the account's board")
	for name, ctx := range map[string]func() context.Context{
		"dev's own session under internal origin": func() context.Context { return auth.ContextWithInternalOrigin(dev()) },
		"dev borrowed under internal origin":      func() context.Context { return auth.ContextWithInternalOrigin(borrowedRequest(e, "dev")) },
	} {
		require.ErrorIs(t, writeOn(e, ctx(), edit), ErrOrganizationRowForbidden, "%s edited the account's board", name)
	}
	require.Equal(t, "Third's board", storedVersionOf(t, e, catalogBoard, "board-third")["title"])

	// The same edit, made as the server's own work for the account (marked
	// for it), is admitted.
	marked := auth.ContextWithUnattendedAccount(auth.ContextWithInternalOrigin(borrowedRequest(e, "dev")), "third")
	require.NoError(t, writeOn(e, marked, edit))
	require.Equal(t, "Edited", storedVersionOf(t, e, catalogBoard, "board-third")["title"])
}

// TestTheBoundaryLeavesRowsWithNoRecordedAccountAlone: the boundary takes nothing
// from a row that records no account, and decides nothing about a new row that
// is filed nowhere or under the primary account.
func TestTheBoundaryLeavesRowsWithNoRecordedAccountAlone(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogBin, "bin-none", "ownerUserId", userRef("member"), "", map[string]any{"name": "Untied"})

	// The cluster owner's escape.
	owner := "own2"
	if castHasTwoOwners {
		// Where the organization has an owner of its own it is the Instance Owner's alone: a
		// session of own2, a developer, that still says owner has none.
		require.ErrorIs(t, writeOn(e, ownSession(t, e, "own2", auth.RoleOwner), renameBinCall(t, "bin-none", "Renamed by own2")), ErrClientAccountRoleBinds)
		require.Equal(t, "Untied", storedVersionOf(t, e, catalogBin, "bin-none")["name"])
		owner = "primary-owner"
	}
	require.NoError(t, writeOn(e, ownSession(t, e, owner, auth.RoleOwner), renameBinCall(t, "bin-none", "Renamed by "+owner)))
	require.Equal(t, "Renamed by "+owner, storedVersionOf(t, e, catalogBin, "bin-none")["name"])

	// A row created with no account by a primary person in their own session
	// is filed under the primary account.
	require.NoError(t, writeOn(e, ownSession(t, e, "dev", auth.RoleDeveloper), rawInsertOf(t, catalogBin, "bin-dev-untied", map[string]any{"name": "Untied by dev"})))
	require.Equal(t, "self", bareAccount(storedVersionOf(t, e, catalogBin, "bin-dev-untied")["accountId"]))
}

func TestTheClusterActingStillWritesAClientsRows(t *testing.T) {
	e := catalogCast(t)
	seedBoardFor(t, e, "board-third", "client-owner", "third")
	for _, actor := range []struct {
		name string
		ctx  func() context.Context
	}{
		{"the seeding actor", groupSeedCtx},
		{"the cluster acting for itself", func() context.Context { return auth.ContextWithSystemActor(context.Background(), "boundary-writes") }},
		{"a server actor holding the owner role", edgePublishContext},
	} {
		require.False(t, e.humanContentOperator(contextWithAccountScopeMemo(actor.ctx(), e)), "%s is not judged", actor.name)
		require.NoError(t, writeOn(e, actor.ctx(), rawInsertOf(t, catalogBoard, "board-third", map[string]any{"title": actor.name})), actor.name)
		require.Equal(t, actor.name, storedVersionOf(t, e, catalogBoard, "board-third")["title"])
	}
}

// A board dev built in "third" is the account's row, and nothing changes a
// built row's owner, so dev being in no client account is a normal state. In
// dev's own name the server neither reads it nor changes it; marked as the
// server's own work for the account, it does both.
func TestABuiltRowsOwnerOutsideTheAccountIsRefusedInTheirOwnName(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogBoard, "board-third", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Third's board", "status": "active"})
	borrowed := func(internal, marked bool) func() context.Context {
		return func() context.Context {
			ctx := auth.ContextWithUserActor(context.Background(), "dev")
			if internal {
				ctx = auth.ContextWithInternalOrigin(ctx)
			}
			if marked {
				ctx = auth.ContextWithUnattendedAccount(ctx, "third")
			}
			return ctx
		}
	}
	read := func(ctx context.Context) bool {
		return rootsVisibleTo(t, e, ctx, rawRead(catalogBoard))["board-third"]
	}
	update := rawInsertOf(t, catalogBoard, "board-third", map[string]any{"status": "paused"})

	for _, internal := range []bool{false, true} {
		ctx := borrowed(internal, false)
		require.False(t, read(ctx()), "internal origin %v: dev's own name reads the board", internal)
		require.ErrorIs(t, writeOn(e, ctx(), update), ErrOrganizationRowForbidden, "internal origin %v: dev's own name changed the board", internal)
	}
	require.Equal(t, "active", storedVersionOf(t, e, catalogBoard, "board-third")["status"], "a refused update changed the board")

	// The server's own work for the board, marked for its account.
	for _, internal := range []bool{false, true} {
		ctx := borrowed(internal, true)
		require.True(t, read(ctx()), "internal origin %v: the board's own work reads it", internal)
		require.NoError(t, writeOn(e, ctx(), update), "internal origin %v", internal)
	}
	require.Equal(t, "paused", storedVersionOf(t, e, catalogBoard, "board-third")["status"])
}

func TestAnOrganizationActionIsBarredOutsideTheAccount(t *testing.T) {
	e := boundaryCast(t)
	dev := func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }

	d := e.organizationDecision(dev(), "client", auth.VerbRead, auth.ResourceData)
	require.False(t, d.Held, "dev decided about the data of a client account dev is not in")
	require.True(t, d.Barred, "the refusal is the boundary's bar, not a missing grant")
	require.False(t, e.OrganizationCapable(dev(), "client", auth.VerbRead, auth.ResourceData))
	require.False(t, e.OrganizationCapable(borrowedRequest(e, "dev"), "client", auth.VerbRead, auth.ResourceData), "dev's borrowed authority")

	// The primary account is answered by the role: a developer reads its data.
	self := e.organizationDecision(dev(), "self", auth.VerbRead, auth.ResourceData)
	require.True(t, self.Held)
	require.False(t, self.Barred)

	// primary-owner is a Developer of "client".
	require.True(t, e.OrganizationCapable(ownSession(t, e, "primary-owner", auth.RoleOwner), "client", auth.VerbRead, auth.ResourceData))
}

// TestClientBoundaryWriteRefusalIsWhatTheWriteReturns holds the exported answer
// (ClientBoundaryWriteRefusal, the question a caller asks before it writes) to
// the write guard's: for one caller and one stored row, the error is the one
// the real write is refused with.
func TestClientBoundaryWriteRefusalIsWhatTheWriteReturns(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogBin, "bin-client", "ownerUserId", userRef("member"), "client", map[string]any{"name": "Client bin"})
	seedBoardFor(t, e, "board-client", "member", "client")
	seedRowIn(t, e, catalogBoard, "board-third-dev", "ownerUserId", userRef("dev"), "third", map[string]any{"title": "Third's board", "status": "live"})
	owner := func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }

	ask := func(ctx context.Context, concept, id string) error {
		t.Helper()
		stored := storedVersionOf(t, e, concept, id)
		require.NotNil(t, stored)
		return e.ClientBoundaryWriteRefusal(ctx, concept, id, stored)
	}
	refusedAlike := func(name string, ctx func() context.Context, concept, id, call string, want error) {
		t.Helper()
		refusal := ask(ctx(), concept, id)
		require.ErrorIs(t, refusal, want, "%s: the exported answer", name)
		written := writeOn(e, ctx(), call)
		require.ErrorIs(t, written, refusal, "%s: the write was refused with another error than the exported answer", name)
		require.Equal(t, want.Error(), refusal.Error(), "%s", name)
	}

	// The reachable positive: a Developer of the account is not refused, and
	// the write lands on the account's board.
	require.NoError(t, ask(owner(), catalogBoard, "board-client"))
	require.NoError(t, writeOn(e, owner(), rawInsertOf(t, catalogBoard, "board-client", map[string]any{"title": "By a Developer"})))
	// nil says only that the boundary does not refuse the write. The tier
	// still decides it: a member's private bin is no row of a Developer's, and
	// inside the account the cluster-owner escape does not apply
	// (client_boundary_cluster_owner.go).
	require.NoError(t, ask(owner(), catalogBin, "bin-client"))
	require.ErrorIs(t, writeOn(e, owner(), renameBinCall(t, "bin-client", "By a Developer")), ErrClientAccountRoleBinds)

	refusedAlike("an account that has not added the caller", func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) },
		catalogBin, "bin-client", renameBinCall(t, "bin-client", "By own2"), ErrOrganizationRowForbidden)
	refusedAlike("a row naming the caller that is not their own row",
		func() context.Context {
			return auth.ContextWithInternalOrigin(ownSession(t, e, "dev", auth.RoleDeveloper))
		},
		catalogBoard, "board-third-dev", rawInsertOf(t, catalogBoard, "board-third-dev", map[string]any{"title": "Edited"}), ErrOrganizationRowForbidden)
	demoteToViewer(t, e)
	refusedAlike("a Viewer", owner, catalogBin, "bin-client", renameBinCall(t, "bin-client", "By a Viewer"), ErrClientAccountViewer)

	// Nobody the boundary does not judge is refused by it.
	require.NoError(t, ask(groupSeedCtx(), catalogBin, "bin-client"))
	require.NoError(t, ask(ownSession(t, e, "member", clientOwnerRole), catalogBin, "bin-client"))
}

// TestRecordedAccountOfRowIsTheEnginesOwnRead holds RecordedAccountOfRow to its
// contract: the account a row records, read by the engine whoever asks, for a
// boundary kind only, and nothing about the request it is asked in.
func TestRecordedAccountOfRowIsTheEnginesOwnRead(t *testing.T) {
	e := catalogCast(t)
	seedBoardFor(t, e, "board-third", "client-owner", "third")
	seedBoardFor(t, e, "board-none", "member", "")
	seedRowIn(t, e, catalogBin, "bin-canonical", "ownerUserId", userRef("member"), conceptAccountsAccount+":client", map[string]any{"name": "Canonical"})
	ask := func(ctx context.Context, concept, id string) (string, bool) {
		t.Helper()
		account, found, err := e.RecordedAccountOfRow(ctx, concept, id)
		require.NoError(t, err, "%s %s", concept, id)
		return account, found
	}
	background := context.Background()

	account, found := ask(background, catalogBoard, "board-third")
	require.True(t, found)
	require.Equal(t, "third", account, "a row under a client account")
	account, found = ask(background, catalogBoard, catalogBoard+":board-third")
	require.True(t, found)
	require.Equal(t, "third", account, "the canonical spelling of the id is the same row")
	account, found = ask(background, catalogBin, "bin-canonical")
	require.True(t, found)
	require.Equal(t, "client", account, "only the bare account id leaves it")

	account, found = ask(background, catalogBoard, "board-none")
	require.True(t, found, "a row with no account exists")
	require.Empty(t, account, "and records none")
	account, found = ask(background, catalogBoard, "no-such-board")
	require.False(t, found, "an unknown id")
	require.Empty(t, account)
	require.False(t, accountContentConcept(conceptIdentityUser), "fixture: a user row records no account")
	account, found = ask(background, conceptIdentityUser, "dev")
	require.False(t, found, "a kind that records no account answers nothing, although the row exists")
	require.Empty(t, account)

	// The newest version decides, and a row stored under its bare id is the
	// same row as one stored under the canonical one: the newer head wins.
	seedRowIn(t, e, catalogBin, "bin-moved", "ownerUserId", userRef("member"), "client", map[string]any{"name": "Moved"})
	time.Sleep(2 * time.Millisecond)
	seedRowIn(t, e, catalogBin, "bin-moved", "ownerUserId", userRef("member"), "third", map[string]any{"name": "Moved"})
	account, _ = ask(background, catalogBin, "bin-moved")
	require.Equal(t, "third", account, "the newest version names the account")
	time.Sleep(2 * time.Millisecond)
	bareRow := memorynodes.MemoryNode{ID: "bin-moved", Concept: catalogBin, Type: memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond), CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`),
		Payload: json.RawMessage(`{"ownerUserId":"member","name":"Moved","accountId":"other"}`)}
	_, err := e.database().NewInsert().Model(&bareRow).Exec(background)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = e.database().NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id = ? AND concept = ?", bareRow.ID, bareRow.Concept).Exec(context.Background())
	})
	account, _ = ask(background, catalogBin, "bin-moved")
	require.Equal(t, "other", account, "a newer version stored under the bare id is the row's newest")

	// Asked inside a judged person's request, it answers the row's account,
	// which the person may not read, and it resolves nothing on their request:
	// no judged answer, no allowed set, no account scope, and the result cache
	// is neither read nor filled.
	request := ownSession(t, e, "dev", auth.RoleDeveloper)
	memo := request.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	before := e.cache.Stats()
	account, found = ask(request, catalogBoard, "board-third")
	require.True(t, found)
	require.Equal(t, "third", account)
	entries := 0
	memo.access.Range(func(any, any) bool { entries++; return true })
	require.Zero(t, entries, "the read memoised an answer on the caller's request")
	require.Nil(t, memo.scope, "the read resolved the caller's account scope")
	require.Nil(t, memo.clientRoles, "the read resolved where the caller is placed")
	require.Nil(t, memo.members, "the read resolved the caller's memberships")
	require.Equal(t, before, e.cache.Stats(), "the read touched the result cache")
	require.Equal(t, accountSpellings("self"), scopeAccounts(e.accountScopeFor(request)),
		"the request's own scope resolves afterwards as dev's, not as the engine's")
	require.False(t, rootsVisibleTo(t, e, ownSession(t, e, "dev", auth.RoleDeveloper), rawRead(catalogBoard))["board-third"],
		"dev still reads nothing of the row")
}

// TestWorkStartedInAClientAccountStopsAfterItsOwnerLeaves: a chain of rows a
// primary person started while acting in a client account (an item, the entry
// under it, the parts under that) is their own work, not the account's. Server
// code writing it in their name carries no mark, so it stops when they are not
// in the account. Edits of the entry pass, because the entry is its owner's own
// row; every new part is refused by the placement, which has no owner arm.
// Placed in the account, the same person's part is stored there.
func TestWorkStartedInAClientAccountStopsAfterItsOwnerLeaves(t *testing.T) {
	e := catalogCast(t)
	seedRowIn(t, e, catalogItem, "item-third", "ownerUserId", userRef("dev"), "third",
		map[string]any{"accountIds": []string{"third"}, "title": "Mine, in third", "status": "open"})
	seedRowIn(t, e, catalogEntry, "entry-third", "ownerUserId", userRef("dev"), "third", entryPayload("item-third"))
	// The chain's writer: dev's borrowed authority at internal origin, with no
	// mark.
	writer := func() context.Context {
		return auth.ContextWithInternalOrigin(auth.ContextWithUserActor(context.Background(), "dev"))
	}
	// Server code at internal origin states the owner it writes for, as a
	// mutation's stamp does: the raw surface's owner stamp leaves it to them.
	part := func(id string) string {
		return rawInsertOf(t, catalogPart, id, map[string]any{"ownerUserId": "dev", "entryId": "entry-third", "key": id, "status": "running"})
	}

	require.NoError(t, writeOn(e, writer(), rawInsertOf(t, catalogEntry, "entry-third", map[string]any{"status": "succeeded"})),
		"the entry is dev's own row, recorded under third")
	entry := storedVersionOf(t, e, catalogEntry, "entry-third")
	require.Equal(t, "succeeded", entry["status"])
	require.Equal(t, "third", bareAccount(entry["accountId"]), "an edit in place leaves the entry where it is recorded")

	// A new part follows its entry into third.
	require.ErrorIs(t, writeOn(e, writer(), part("part-outside")), ErrClientAccountNotJoined,
		"a new part of dev's entry was filed in a client account dev is not in")
	require.Nil(t, storedVersionOf(t, e, catalogPart, "part-outside"))

	placeStaff(t, e, "third", "dev", auth.AccountMember)
	require.NoError(t, writeOn(e, writer(), part("part-placed")), "placed in third, dev's work continues there")
	stored := storedVersionOf(t, e, catalogPart, "part-placed")
	require.Equal(t, "third", bareAccount(stored["accountId"]))
	require.Equal(t, userRef("dev"), stored["ownerUserId"])
}
