package memql

import (
	"os"
	"strings"
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// CANONICAL VS BARE OWNER SPELLINGS.
//
// An owner field is an outgoing `@relationship`, so executeWrite's
// canonicalizeRelationshipFields rewrites it before the row is stored: a
// record created by caller `u1` stores `ownerUserId:
// "v1:identity:user:u1"`, while the actor envelope carries the BARE `u1`.
// A plain `==` between the two, or against a filter RHS canonicalized only
// when the concept can be read off the filter text, is false for every
// row, so every declared concept would read back empty -- for its owners
// too.
//
// A DB-free test that builds its fixture rows by hand seeds the stored
// owner and the caller id with the SAME spelling, so it cannot see the
// mismatch: that only exists once canonicalizeRelationshipFields has run.
//
// So these tests do the one thing a DB-free test CAN do honestly: they
// run the real canonicalizer over the payload, exactly as the write path
// does, and then require every row-authz surface to agree with what it
// produced. No hand-spelled owner values.

// conceptEngine builds a DB-free engine that carries the loaded concept
// REGISTRY, which is what the id canonicalizers need (they resolve a
// relationship's target concept; they never touch the database).
func conceptEngine(t *testing.T, probes map[string]string, boundConcept string) *MemQLEngine {
	t.Helper()
	e := probeEngine(t, boundConcept, probes)
	e.concepts = memorynodes.DefaultRegistry()
	return e
}

// findRowAuthzComparison returns the injected owner comparison, or nil.
func findRowAuthzComparison(expr ExpressionNode) *ComparisonExpression {
	switch n := expr.(type) {
	case *ComparisonExpression:
		if n != nil && strings.TrimSpace(n.RowAuthzConcept) != "" {
			return n
		}
		return nil
	case *LogicalExpression:
		if n == nil {
			return nil
		}
		if found := findRowAuthzComparison(n.Left); found != nil {
			return found
		}
		return findRowAuthzComparison(n.Right)
	default:
		return nil
	}
}

// SURFACE 3 -- the raw-insert owner stamp.
//
// The stamp writes the caller id as the envelope carries it and relies
// on canonicalizeRelationshipFields running AFTERWARDS to bring it to
// the stored spelling. That ordering is load-bearing and nothing else
// pins it: move the stamp below the canonicalize call and it lands a
// bare owner in a canonical column, which is the same mismatch from the
// write side.
func TestTheOwnerStampRunsBeforeTheRelationshipCanonicaliser(t *testing.T) {
	src, err := os.ReadFile("executor_mutation.go")
	if err != nil {
		t.Fatalf("read executor_mutation.go: %v", err)
	}
	text := string(src)
	stamp := strings.Index(text, "stampRowAuthzOwner(")
	canon := strings.Index(text, "e.canonicalizeRelationshipFields(")
	if stamp < 0 {
		t.Fatal("executeWrite does not stamp the declared owner")
	}
	if canon < 0 {
		t.Fatal("executeWrite does not canonicalize relationship fields -- this guard needs re-aiming")
	}
	if stamp > canon {
		t.Fatal("the row-authz owner stamp now runs AFTER canonicalizeRelationshipFields, so the " +
			"stamped value never gets canonicalized: the row would carry a bare owner in a " +
			"field every other row stores canonically, and the read gate would compare it " +
			"against the wrong spelling.")
	}
}

// The shared helper's contract, stated directly: every spelling pair of
// one id matches, and different ids never do.
func TestSameRowAuthzOwnerAcceptsEverySpellingPairing(t *testing.T) {
	const (
		bare      = "u1"
		canonical = "v1:identity:user:u1"
	)
	for _, tc := range []struct {
		stored, caller string
		want           bool
	}{
		{bare, bare, true},
		{canonical, canonical, true},
		{canonical, bare, true},
		{bare, canonical, true},
		{canonical, "u2", false},
		{"v1:identity:user:u2", bare, false},
		{"", bare, false},
		{canonical, "", false},
		{"", "", false},
	} {
		if got := sameRowAuthzOwner(tc.stored, tc.caller); got != tc.want {
			t.Errorf("sameRowAuthzOwner(%q, %q) = %v, want %v", tc.stored, tc.caller, got, tc.want)
		}
	}
}

// The self-owned form uses the same helper, so it answers the same way
// for the same pairs. Pinned because a hand-rolled prefix strip of its
// own is how two spellings of one rule drift apart.
func TestSelfOwnedTierUsesTheSharedOwnerComparison(t *testing.T) {
	name := registerProbeConcept(t, "v1:rowauthzprobe:selfOwnedThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: langparser.RowAuthzSelfOwnedField})

	row := memorynodes.MemoryNode{ID: name + ":u1", Concept: name, Payload: []byte(`{}`)}
	if got := rowAuthzAdmits(callerCtx("u1"), row.Concept, row.ID, row.Payload); got != rowAuthzAdmit {
		t.Errorf("self-owned row denied to the bare caller id it belongs to: %v", got)
	}
	if got := rowAuthzAdmits(callerCtx(name+":u1"), row.Concept, row.ID, row.Payload); got != rowAuthzAdmit {
		t.Errorf("self-owned row denied to its own canonical id: %v", got)
	}
	if got := rowAuthzAdmits(callerCtx("u2"), row.Concept, row.ID, row.Payload); got != rowAuthzDeny {
		t.Errorf("self-owned row admitted to a stranger: %v", got)
	}
}

// SURFACE 2b -- the self-owned form (`@rowAuthz(owner="id")`), whose term
// names the ROW'S OWN identity rather than a payload field.
//
// It has the same spelling problem from a different direction: the id
// COLUMN stores canonical ids and actor.userId resolves to the bare
// form. No concept declares the form today, so this declares one
// synthetically rather than waiting for a real concept to declare it and
// the trap to spring with real rows behind it.
func TestSelfOwnedInjectedPredicateIsCanonicalised(t *testing.T) {
	const caller = "user-canon-self"
	name := registerProbeConcept(t, "v1:rowauthzprobe:selfOwnedFilterThing",
		&langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: langparser.RowAuthzSelfOwnedField})

	e := conceptEngine(t, map[string]string{
		// Again a top-level `||`, so there is no concept context for the
		// generic short-id resolution to work from.
		"probeSelfOwned": `concept=="` + name + `" || status=="published"`,
	}, name)

	plan, err := e.parseWithFunctions("probeSelfOwned()", e.functions)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !plan.RowAuthzInjected {
		t.Fatal("the self-owned probe was not enforced, so this test measures nothing")
	}

	ctx := callerCtx(caller)
	resolved, err := resolveActorReferences(ctx, plan.Root)
	if err != nil {
		t.Fatalf("resolveActorReferences: %v", err)
	}
	conceptContext := extractConceptFromExpression(resolved)
	resolved = e.canonicalizeRelationshipComparisons(ctx, resolved, conceptContext)

	injected := findRowAuthzComparison(resolved)
	if injected == nil {
		t.Fatal("no injected row-authz comparison survived the resolve/canonicalize passes")
	}
	want := name + ":" + caller
	if got, _ := injected.Value.(string); got != want {
		t.Fatalf("the self-owned term compares the id column against %q, but ids are STORED "+
			"canonically as %q -- the term would match no row, the caller's own included",
			got, want)
	}
}
