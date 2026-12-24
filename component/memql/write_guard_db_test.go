package memql

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// write_guard_db_test.go proves an app's write guard against a real store:
// the guard is shown every write to its concept, a direct insert() as well
// as a named mutation, and a write it refuses is not stored, on either path.
// A direct insert() over a stored id merges like an update. See
// write_guard.go.
//
// Postgres-gated: skips when no database is reachable.

// guardTestDomain stands for an app's own domain: one concept, with a
// reference to another row of it, and a named insert and update.
const guardTestDomain = "guardtest"

const guardTestItem = "v1:guardtest:item"

const guardTestConcepts = `/// A row an app keeps rules for.
@rowAuthz(clusterOwner)
concept item {
  label     string
  status    string
  note      string
  parentId  string
  @relationship(type="parent", field="parentId", target=item, direction="outgoing")
}
`

const guardTestMutations = `use guardtest.concepts.{ item }

/// Create an item as a draft.
mutation item createItem {
  args {
    itemId  string!
    label   string!
  }
  insert {
    accept { label }
    stamp {
      id:     args.itemId
      status: "draft"
    }
  }
}

/// Change an item's status.
mutation item setItemStatus {
  args {
    itemId  string!
    status  string!
  }
  update {
    accept { status }
    stamp {
      id: args.itemId
    }
  }
}
`

// guardTestEngine mounts the app's domain and boots an engine over it.
func guardTestEngine(t *testing.T) (*MemQLEngine, *bun.DB) {
	t.Helper()
	before := memorynodes.All()
	memqldsl.RegisterTree(guardTestDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(guardTestConcepts)},
		"mutations.memql": {Data: []byte(guardTestMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(guardTestDomain)
		memorynodes.ReplaceAll(before)
	})
	eng, db, _ := readMergeTestEngine(t)
	_, err := eng.Concepts().Get(guardTestItem)
	require.NoError(t, err, "the app's concept must load")
	return eng, db
}

// withWriteGuard registers a guard for the test's length.
func withWriteGuard(t *testing.T, concept string, guard WriteGuard) {
	t.Helper()
	require.NoError(t, registerWriteGuard(concept, guard))
	t.Cleanup(func() { UnregisterWriteGuard(concept) })
}

// seenWrite is what a guard was shown, copied out of the call.
type seenWrite struct {
	Concept, ID, Mutation string
	Writer                Writer
	Prior, Supplied, Row  map[string]any
}

// recordingGuard keeps what it is shown and refuses what refuse says to.
type recordingGuard struct {
	mu     sync.Mutex
	seen   []seenWrite
	refuse func(w *GuardedWrite) error
}

func (g *recordingGuard) guard(_ context.Context, w *GuardedWrite) error {
	g.mu.Lock()
	g.seen = append(g.seen, seenWrite{
		Concept: w.Concept, ID: w.ID, Mutation: w.Mutation, Writer: w.Writer,
		Prior: w.Prior, Supplied: w.Supplied, Row: w.Row(),
	})
	g.mu.Unlock()
	if g.refuse != nil {
		return g.refuse(w)
	}
	return nil
}

func (g *recordingGuard) last(t *testing.T) seenWrite {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	require.NotEmpty(t, g.seen, "the guard was not run")
	return g.seen[len(g.seen)-1]
}

func (g *recordingGuard) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}

// storedVersions counts the stored versions of one row.
func storedVersions(t *testing.T, ctx context.Context, db *bun.DB, concept, id string) int {
	t.Helper()
	n, err := db.NewSelect().Table("MemoryNodes").Where("concept = ?", concept).Where("id = ?", id).Count(ctx)
	require.NoError(t, err)
	return int(n)
}

// storedItemID is the id the engine stores an item under when a write names
// it by its bare id.
func storedItemID(t *testing.T, res *ExecuteResult) string {
	t.Helper()
	require.NotNil(t, res)
	require.NotNil(t, res.Bundle)
	require.NotEmpty(t, res.Bundle.Nodes, "the write stored no row")
	return res.Bundle.Nodes[0].Id
}

func TestAWriteGuardIsShownTheWriterThePriorRowTheSuppliedFieldsAndTheRowOnBothPaths(t *testing.T) {
	eng, db := guardTestEngine(t)
	g := &recordingGuard{}
	withWriteGuard(t, guardTestItem, g.guard)
	ctx := clusterOwnerCtx("u-guard-owner")
	sfx := uniqueSuffix("guard-shown")

	// A direct insert() creates the row: there is no prior row, and what it
	// supplied is its whole payload.
	directID := "direct-" + sfx
	res, err := eng.Execute(ctx, fmt.Sprintf(`insert(%q, id=%q, payload={"label":"Direct","status":"draft","note":"first"})`, guardTestItem, directID))
	require.NoError(t, err)
	stored := storedItemID(t, res)
	seen := g.last(t)
	require.Equal(t, guardTestItem, seen.Concept)
	require.Equal(t, directID, seen.ID)
	require.Empty(t, seen.Mutation, "a direct insert() is not a named mutation")
	require.Equal(t, Writer{ID: "u-guard-owner", Role: string(auth.RoleOwner)}, seen.Writer)
	require.Nil(t, seen.Prior, "a create replaces no stored row")
	require.Equal(t, map[string]any{"label": "Direct", "status": "draft", "note": "first"}, seen.Supplied)
	require.Equal(t, "Direct", seen.Row["label"])
	require.Equal(t, "first", seen.Row["note"])

	// A direct insert() over the stored id supplies one field: the guard is
	// shown the stored row, that one field, and the row the merge makes of
	// them.
	_, err = eng.Execute(ctx, fmt.Sprintf(`insert(%q, id=%q, payload={"status":"published"})`, guardTestItem, stored))
	require.NoError(t, err)
	seen = g.last(t)
	require.Empty(t, seen.Mutation)
	require.Equal(t, "draft", seen.Prior["status"])
	require.Equal(t, "Direct", seen.Prior["label"])
	require.Equal(t, map[string]any{"status": "published"}, seen.Supplied)
	require.Equal(t, "published", seen.Row["status"])
	require.Equal(t, "first", seen.Row["note"], "the row is the stored one with the update merged over it")

	// A named insert: the guard is told which mutation writes, and what its
	// body rendered is what was supplied.
	namedID := "named-" + sfx
	res, err = eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Named")`, namedID))
	require.NoError(t, err)
	namedStored := storedItemID(t, res)
	seen = g.last(t)
	require.Equal(t, "createItem", seen.Mutation)
	require.Nil(t, seen.Prior)
	require.Equal(t, "Named", seen.Supplied["label"])
	require.Equal(t, "draft", seen.Supplied["status"], "the body's stamp is part of what the write supplied")
	require.Equal(t, "draft", seen.Row["status"])

	// A named update.
	_, err = eng.Execute(ctx, fmt.Sprintf(`mutation setItemStatus(itemId: %q, status: "published")`, namedStored))
	require.NoError(t, err)
	seen = g.last(t)
	require.Equal(t, "setItemStatus", seen.Mutation)
	require.Equal(t, "draft", seen.Prior["status"])
	require.Equal(t, "Named", seen.Prior["label"])
	require.Equal(t, map[string]any{"status": "published"}, seen.Supplied)
	require.Equal(t, "published", seen.Row["status"])
	require.Equal(t, "Named", seen.Row["label"])

	require.Equal(t, 4, g.count(), "the guard runs once for each write")
	require.Equal(t, 2, storedVersions(t, ctx, db, guardTestItem, stored))
	require.Equal(t, 2, storedVersions(t, ctx, db, guardTestItem, namedStored))
}

func TestAWriteTheGuardRefusesIsNotStoredOnEitherPath(t *testing.T) {
	eng, db := guardTestEngine(t)
	errNoArchive := errors.New("an item is never archived")
	g := &recordingGuard{refuse: func(w *GuardedWrite) error {
		if w.Row()["status"] == "archived" {
			return errNoArchive
		}
		return nil
	}}
	withWriteGuard(t, guardTestItem, g.guard)
	ctx := clusterOwnerCtx("u-guard-refused")
	sfx := uniqueSuffix("guard-refused")

	// Creates the guard refuses store nothing.
	refusedDirect := "refused-direct-" + sfx
	_, err := eng.Execute(ctx, fmt.Sprintf(`insert(%q, id=%q, payload={"label":"No","status":"archived"})`, guardTestItem, refusedDirect))
	require.ErrorIs(t, err, errNoArchive)
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, refusedDirect))
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, guardTestItem+":"+refusedDirect))

	// Updates the guard refuses leave the stored row as it was, on both paths.
	res, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Kept")`, "kept-"+sfx))
	require.NoError(t, err)
	kept := storedItemID(t, res)
	require.Equal(t, 1, storedVersions(t, ctx, db, guardTestItem, kept))

	_, err = eng.Execute(ctx, fmt.Sprintf(`insert(%q, id=%q, payload={"status":"archived"})`, guardTestItem, kept))
	require.ErrorIs(t, err, errNoArchive, "the direct path")
	_, err = eng.Execute(ctx, fmt.Sprintf(`mutation setItemStatus(itemId: %q, status: "archived")`, kept))
	require.ErrorIs(t, err, errNoArchive, "the named path")

	require.Equal(t, 1, storedVersions(t, ctx, db, guardTestItem, kept), "a refused write adds no version")
	require.Equal(t, "draft", latestPayload(t, ctx, db, guardTestItem, kept)["status"])
	require.Equal(t, 4, g.count())
}

func TestAWriteGuardChangesOnlyTheAppsOwnFields(t *testing.T) {
	eng, db := guardTestEngine(t)
	var refusals []string
	withWriteGuard(t, guardTestItem, func(_ context.Context, w *GuardedWrite) error {
		// The guard carries a field over from the prior row, the way an app
		// carries a value the writer does not supply.
		if w.Prior != nil {
			if err := w.Set("note", w.Prior["label"]); err != nil {
				return err
			}
		}
		for _, field := range []string{"parentId", "id", "concept", "createdAt"} {
			if err := w.Set(field, "changed"); err != nil {
				refusals = append(refusals, field)
			}
		}
		return nil
	})
	ctx := clusterOwnerCtx("u-guard-set")
	sfx := uniqueSuffix("guard-set")

	res, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Carried")`, "set-"+sfx))
	require.NoError(t, err)
	stored := storedItemID(t, res)
	require.NotContains(t, latestPayload(t, ctx, db, guardTestItem, stored), "note", "a create has no prior row to carry from")

	_, err = eng.Execute(ctx, fmt.Sprintf(`mutation setItemStatus(itemId: %q, status: "published")`, stored))
	require.NoError(t, err)
	row := latestPayload(t, ctx, db, guardTestItem, stored)
	require.Equal(t, "Carried", row["note"], "a field the guard sets is stored")
	require.NotEqual(t, "changed", row["parentId"])

	require.Equal(t, []string{"parentId", "id", "concept", "createdAt", "parentId", "id", "concept", "createdAt"}, refusals,
		"a reference to another row and the engine's reserved fields are the engine's to set")
}

func TestAWriteGuardMayReadButNotWrite(t *testing.T) {
	eng, db := guardTestEngine(t)
	var readErr, writeErr error
	var readRows int
	sfx := uniqueSuffix("guard-reads")
	other := "other-" + sfx
	withWriteGuard(t, guardTestItem, func(ctx context.Context, w *GuardedWrite) error {
		if w.Mutation != "setItemStatus" {
			return nil
		}
		res, err := w.Engine.Execute(ctx, fmt.Sprintf(`concept==%s && label=="Other %s"`, guardTestItem, sfx))
		readErr = err
		if err == nil && res != nil && res.Bundle != nil {
			readRows = len(res.Bundle.Nodes)
		}
		_, writeErr = w.Engine.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Written by the guard")`, other))
		return nil
	})
	ctx := clusterOwnerCtx("u-guard-reads")

	_, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Other %s")`, "read-"+sfx, sfx))
	require.NoError(t, err)
	res, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "Guarded")`, "guarded-"+sfx))
	require.NoError(t, err)
	guarded := storedItemID(t, res)

	_, err = eng.Execute(ctx, fmt.Sprintf(`mutation setItemStatus(itemId: %q, status: "published")`, guarded))
	require.NoError(t, err)
	require.NoError(t, readErr, "a guard reads with the writer's context")
	require.Equal(t, 1, readRows)
	require.Error(t, writeErr, "a guard's context does not write")
	require.Contains(t, writeErr.Error(), "a write guard may read but not write")
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, other))
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, guardTestItem+":"+other))
}

// A client goes on with a page by sending the place where the last one ended. What it is
// sent with is a write here, and the guard reads from the first row all the same.
func TestAWriteGuardReadsFromTheFirstRowWhereverAPageGoesOn(t *testing.T) {
	eng, db := guardTestEngine(t)
	sfx := uniqueSuffix("guard-page")
	errTaken := errors.New("the label is taken")
	withWriteGuard(t, guardTestItem, func(ctx context.Context, w *GuardedWrite) error {
		there, err := w.Engine.Execute(ctx, fmt.Sprintf(`concept==%s && label==%q`, guardTestItem, w.Row()["label"]))
		if err == nil && len(there.Bundle.GetNodes()) > 0 {
			err = errTaken
		}
		return err
	})
	ctx := clusterOwnerCtx("u-guard-page")
	creates := func(ctx context.Context, name, label string) error {
		_, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: %q)`, name+"-"+sfx, label+" "+sfx))
		return err
	}
	require.NoError(t, creates(ctx, "first", "First"))
	page, err := eng.Execute(ctx, fmt.Sprintf(`paginate(concept==%s, 1)`, guardTestItem))
	require.NoError(t, err)
	goesOn := ContextWithCursor(ctx, page.GetMeta().Cursor)
	require.NotEmpty(t, page.GetMeta().Cursor, "the page has no place where it goes on")

	require.NoError(t, creates(ctx, "second", "Second"))
	require.ErrorIs(t, creates(ctx, "again", "Second"), errTaken)
	require.ErrorIs(t, creates(goesOn, "again", "Second"), errTaken, "sent with the place where a page goes on")
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, guardTestItem+":again-"+sfx))
}

func TestAWriteGuardSeesASystemWriter(t *testing.T) {
	eng, _ := guardTestEngine(t)
	g := &recordingGuard{}
	withWriteGuard(t, guardTestItem, g.guard)
	ctx := auth.ContextWithSystemActor(context.Background(), "guard-test")

	_, err := eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: "By the instance")`, "system-"+uniqueSuffix("guard-system")))
	require.NoError(t, err)
	seen := g.last(t)
	require.Equal(t, "system:guard-test", seen.Writer.ID)
	require.True(t, seen.Writer.System)
}
