package memql

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/language/annotations"
)

// rowauthz_doc_gate_test.go -- the @rowAuthz annotation doc must say what the
// engine does.
//
// WHAT IT GUARDS. The @rowAuthz entry in component/language/annotations is
// what an author reads, and the same string feeds the editor's hover. A doc
// claiming row-authz is INERT -- "the tier is parsed, validated and carried on
// the concept, and nothing reads it at query time" -- would be false in the
// worst available direction: a reader who trusts it concludes that a
// @rowAuthz(clusterOwner) concept is readable by anyone and designs on that
// basis. A stale claim that made the system sound MORE locked down than it is
// costs an afternoon; this one costs a wrong authorization assumption.
//
// WHY THIS IS A TEST. Such a claim is not falsified by an edit to the file
// carrying it. It is falsified by a change in a different package entirely --
// enforcement in rowauthz_enforce.go -- and a comment cannot be reviewed
// against a change it never appears in. Prose fixes the instance; only a gate
// fixes the mechanism.
//
// SO THIS TEST LIVES HERE, NOT IN THE ANNOTATIONS PACKAGE. It sits beside the
// behaviour it describes, so anyone who makes row-authz inert -- or
// renames the enforcement away -- fails a test in the package they are editing,
// which tells them the annotation doc now lies. That is the direction of
// dependency that catches the failure.

func TestRowAuthzDocDoesNotClaimEnforcementIsInert(t *testing.T) {
	doc, ok := annotations.Docs["rowAuthz"]
	if !ok {
		t.Fatal("the annotation registry has no @rowAuthz entry at all")
	}

	// "Phase 1" and "inert" are the words such a false claim is made of;
	// either one in this entry means the doc describes a state the engine is
	// not in.
	for _, banned := range []string{"INERT", "inert", "PHASE 1 IS"} {
		if strings.Contains(doc, banned) {
			t.Errorf("the @rowAuthz doc contains %q.\n"+
				"Row-authz is ENFORCED on the read path -- "+
				"declaring a tier changes what reads return. A doc that calls it inert tells a "+
				"reader that a @rowAuthz(clusterOwner) concept is readable by anyone, which is "+
				"the one wrong conclusion that costs an authorization decision rather than an "+
				"afternoon. This string also feeds editor hover.", banned)
		}
	}

	// The doc must say what it IS, not merely avoid saying what it is not.
	// A doc emptied of the false claim and left silent would pass a
	// banned-words check while telling a reader nothing.
	for _, required := range []string{"ENFORCED ON THE READ PATH"} {
		if !strings.Contains(doc, required) {
			t.Errorf("the @rowAuthz doc does not state %q. Leaving out the false claim is only "+
				"half of it -- the doc has to say that declaring a tier changes what reads "+
				"return, or the next reader is left to guess.", required)
		}
	}
}

// The doc sends its reader to the tests that measure what it says.
func TestRowAuthzDocCitesTestsThatExist(t *testing.T) {
	theTestsItNamesAreThere(t, annotations.Docs["rowAuthz"])
}

// The language takes via=, and a concept with it shows its rows to nobody
// (TestNobodyIsShownARowThatARelationshipDecidesAbout). Whoever looks it up, under the
// annotation or under the key, is told so.
func TestRowAuthzDocDoesNotOfferVia(t *testing.T) {
	texts := []string{annotations.Docs["rowAuthz"]}
	for _, key := range annotations.KeywordArgsFor("rowAuthz") {
		if key.Name == "via" {
			texts = append(texts, key.Doc)
		}
	}
	require.Len(t, texts, 2)
	for _, text := range texts {
		require.Contains(t, text, "shows its rows to nobody: take another form")
	}
}

// TestRowAuthzEnforcementIsStillWired is the load-bearing one, and it is what
// makes the doc's claim a measured statement rather than a better-written
// assertion.
//
// The doc says enforcement runs on the read path and names where. If someone
// removes or renames that call, the doc becomes false -- by a change in a
// different file, which is exactly the failure this file guards against -- and
// this fails in the package holding the change.
func TestRowAuthzEnforcementIsStillWired(t *testing.T) {
	if _, err := os.Stat("rowauthz_enforce.go"); err != nil {
		t.Fatalf("component/memql/rowauthz_enforce.go is gone (%v), but the @rowAuthz "+
			"annotation doc names it as the implementation of read-path enforcement.", err)
	}

	src, err := os.ReadFile("parser.go")
	if err != nil {
		t.Fatalf("read parser.go: %v", err)
	}
	if !strings.Contains(string(src), "enforceRowAuthzOnPlan(") {
		t.Error("parser.go does not call enforceRowAuthzOnPlan.\n" +
			"The @rowAuthz annotation doc tells every reader -- and the editor's hover -- " +
			"that declaring a tier changes what reads return. If enforcement is not " +
			"wired into planning, that doc is false in the direction that costs an " +
			"authorization assumption. Update both together.")
	}
}
