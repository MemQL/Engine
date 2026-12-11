package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// Row-authz enforcement, end to end against a real store.
//
// Postgres-gated like its neighbours -- readMergeTestEngine skips when no
// DB is reachable. CI's db-tests lane runs this package with
// MEMQL_REQUIRE_DB=1, so a skip there is a failure rather than a green.
//
// The two claims that can only be made here: that an enforced read
// actually returns a NARROWED set, and that two callers issuing the
// identical query string inside the cache TTL never see each other's
// rows.

// rowAuthzCallerCtx is a caller as the request path builds one: an
// AccessContext (which is what actor.userId resolves from) plus a
// TokenInfo (which is what the mutation executor attributes writes to).
func rowAuthzCallerCtx(userId string) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   auth.Role("writer"),
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

// rowAuthzFixtureEngine boots a private engine with the fixture domain
// mounted, so it carries createOwnedRow, updateOwnedRow and ownedRows over
// declaredOwnedConcept. Private, because an engine only sees an overlay
// that was mounted before it booted.
func rowAuthzFixtureEngine(t *testing.T) (*MemQLEngine, *bun.DB) {
	t.Helper()
	withDeclaredTierConcepts(t)
	eng, db, _ := readMergeTestEngine(t)
	return eng, db
}

// resultBlob renders whatever a read returned -- shaped output or raw
// bundle -- so a test can ask whether a given row id is in it without
// depending on the projection's shape.
func resultBlob(t *testing.T, res *ExecuteResult) string {
	t.Helper()
	if res == nil {
		return ""
	}
	raw, err := json.Marshal(res.OutputPayload())
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	return string(raw)
}

// THE NARROWING, and the cache leak, in one fixture: two callers, one
// declared concept, one row each.
func TestEnforcedReadNarrowsAndTheCacheDoesNotLeakAcrossCallers(t *testing.T) {
	eng, _ := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-read")
	userA := "user-a-" + suffix
	userB := "user-b-" + suffix
	rowA := "row-a-" + suffix
	rowB := "row-b-" + suffix

	ctxA := rowAuthzCallerCtx(userA)
	ctxB := rowAuthzCallerCtx(userB)

	// createOwnedRow stamps ownerUserId from actor.userId, so each row is
	// genuinely owned by the caller that wrote it.
	runMutation(t, ctxA, eng, "createOwnedRow", map[string]any{
		"rowId": rowA, "title": "A's row", "body": "belongs to A",
	})
	runMutation(t, ctxB, eng, "createOwnedRow", map[string]any{
		"rowId": rowB, "title": "B's row", "body": "belongs to B",
	})

	// --- 1. THE NARROWED SET ---
	//
	// `ownedRows()` is a declared-concept construct. A sees exactly A's row.
	resA, err := eng.Execute(ctxA, "ownedRows()")
	if err != nil {
		t.Fatalf("A reading ownedRows(): %v", err)
	}
	blobA := resultBlob(t, resA)
	if !strings.Contains(blobA, rowA) {
		t.Errorf("caller A cannot see their own row: %s", blobA)
	}
	if strings.Contains(blobA, rowB) {
		t.Fatalf("caller A was returned caller B's row over a concept declaring the owned "+
			"tier: %s", blobA)
	}

	// --- 2. THE CACHE ---
	//
	// B issues the IDENTICAL query string, inside the default TTL. Had the
	// tier been injected anywhere but plan.Root, planReferencesActor would
	// stay false, the key would stay shared, and B would be served A's
	// cached rows.
	resB, err := eng.Execute(ctxB, "ownedRows()")
	if err != nil {
		t.Fatalf("B reading ownedRows(): %v", err)
	}
	blobB := resultBlob(t, resB)
	if strings.Contains(blobB, rowA) {
		t.Fatalf("caller B was served caller A's rows from the result cache: identical query "+
			"string, same TTL window, declared concept.\n  B saw: %s", blobB)
	}
	if !strings.Contains(blobB, rowB) {
		t.Errorf("caller B cannot see their own row: %s", blobB)
	}

	// And A reading again (now served from cache) still sees only A.
	resA2, err := eng.Execute(ctxA, "ownedRows()")
	if err != nil {
		t.Fatalf("A re-reading ownedRows(): %v", err)
	}
	if blob := resultBlob(t, resA2); strings.Contains(blob, rowB) {
		t.Fatalf("A's second read (cache hit) carried B's row: %s", blob)
	}
}

// A RAW query string naming another caller's row by id. There is no
// declared binding on this path -- handleExecuteQuery passes a
// client-supplied string straight to the engine -- so the per-row gate is
// the only thing between the caller and the row.
func TestRawQueryStringCannotReachAnotherCallersRow(t *testing.T) {
	eng, _ := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-raw")
	userA := "user-a-" + suffix
	userB := "user-b-" + suffix
	rowB := "row-b-" + suffix

	ctxA := rowAuthzCallerCtx(userA)
	ctxB := rowAuthzCallerCtx(userB)

	runMutation(t, ctxB, eng, "createOwnedRow", map[string]any{
		"rowId": rowB, "title": "B's row", "body": "belongs to B",
	})

	spellings := map[string]string{
		"by id":            fmt.Sprintf(`row.id=="%s:%s"`, declaredOwnedConcept, rowB),
		"concept equality": fmt.Sprintf(`concept=="%s"`, declaredOwnedConcept),
		"top-level or": fmt.Sprintf(`concept=="%s" || row.id=="%s:%s"`,
			declaredOwnedConcept, declaredOwnedConcept, rowB),
	}
	for name, query := range spellings {
		t.Run(name, func(t *testing.T) {
			res, err := eng.Execute(ctxA, query)
			if err != nil {
				// A refusal is an acceptable outcome; being shown the row is not.
				t.Logf("%s refused: %v", name, err)
				return
			}
			if blob := resultBlob(t, res); strings.Contains(blob, rowB) {
				t.Fatalf("a raw query string spelled %q returned caller B's row to caller A. "+
					"The tier must be enforced from the DECLARATION, not from whether the "+
					"filter happens to be a top-level `concept==<id>` equality.\n  A saw: %s",
					name, blob)
			}
		})
	}
}

// The owner still reads their own row through every one of those
// spellings -- enforcement narrows to the caller, it does not empty the
// concept.
func TestEnforcementDoesNotHideTheCallersOwnRows(t *testing.T) {
	eng, _ := rowAuthzFixtureEngine(t)

	suffix := uniqueSuffix("rowauthz-own")
	userA := "user-a-" + suffix
	rowA := "row-a-" + suffix
	ctxA := rowAuthzCallerCtx(userA)

	runMutation(t, ctxA, eng, "createOwnedRow", map[string]any{
		"rowId": rowA, "title": "A's row", "body": "belongs to A",
	})

	for name, query := range map[string]string{
		"named construct": "ownedRows()",
		"raw by id":       fmt.Sprintf(`row.id=="%s:%s"`, declaredOwnedConcept, rowA),
		"raw by concept":  fmt.Sprintf(`concept=="%s"`, declaredOwnedConcept),
	} {
		t.Run(name, func(t *testing.T) {
			res, err := eng.Execute(ctxA, query)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if blob := resultBlob(t, res); !strings.Contains(blob, rowA) {
				t.Fatalf("%s: the owner cannot read their own row: %s", name, blob)
			}
		})
	}
}

// A read of a declared owned concept from a context carrying no caller
// identity is REFUSED, not answered with whatever an
// `ownerUserId = <empty string>` term happens to match.
func TestActorlessReadOfADeclaredConceptIsRefused(t *testing.T) {
	eng, _ := rowAuthzFixtureEngine(t)

	_, err := eng.Execute(context.Background(), "ownedRows()")
	if err == nil {
		t.Fatal("a read over a concept declaring the owned tier ran with no caller identity")
	}
	if !strings.Contains(err.Error(), "row-authz") {
		t.Fatalf("the refusal does not name row-authz, so an operator cannot act on it: %v", err)
	}
}
