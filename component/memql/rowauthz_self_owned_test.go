package memql

import (
	"strings"
	"testing"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

// rowauthz_self_owned_test.go -- the self-owned row-authz form
// (`owner="id"`): its injected predicate, and the analyzer's reading of it.
//
// The self-owned form asks a different question of a mutation. For
// `owner="ownerUserId"` it is "who writes that payload field"; for
// `owner="id"` it is **"can a caller write the ROW'S ID"** -- because the row's
// identity IS the owner.

// TestInjectedPredicate_SelfOwnedUsesRowNamespace: InjectedPredicate renders
// `decl.Owner + "==actor.userId"`, and concatenating blindly for the
// self-owned form would emit a bare `id==actor.userId` -- and a filter spells
// payload properties bare while row intrinsics take the `row.` namespace, so
// that reads as a payload property named `id` and compiles to an entirely
// different SQL path.
//
// What it must never do is silently emit a wrong predicate, which is exactly
// what the concatenation would do.
func TestInjectedPredicate_SelfOwnedUsesRowNamespace(t *testing.T) {
	got := InjectedPredicate(&langparser.RowAuthzDecl{
		Tier:  langparser.RowAuthzOwned,
		Owner: langparser.RowAuthzSelfOwnedField,
	})
	if got == "" {
		t.Fatal("InjectedPredicate declines to render the self-owned form, so a read over such a concept carries no term of its tier")
	}
	if !strings.Contains(got, "row.id") {
		t.Errorf("the self-owned predicate must name the row intrinsic as `row.id`. A bare `id` "+
			"reads as a payload property and compiles to a different SQL path -- a silently wrong "+
			"predicate, which is the one outcome this renderer must not produce."+
			"\n  got: %q", got)
	}
	if !strings.Contains(got, "actor.userId") {
		t.Errorf("the predicate must still compare against the actor. got: %q", got)
	}

	// The ordinary payload-field form is untouched.
	if plain := InjectedPredicate(&langparser.RowAuthzDecl{
		Tier: langparser.RowAuthzOwned, Owner: "ownerUserId",
	}); plain != "ownerUserId==actor.userId" {
		t.Errorf("the payload-field form must be unchanged, got %q", plain)
	}
}

// TestAnalyzeImplication_SelfOwnedPredicateRoundTrips is the assertion the
// test above cannot make on its own.
//
// Asserting the rendered STRING proves the renderer; it says nothing about
// whether the matcher can recognise what was rendered. A matcher that
// resolved conjuncts only through topLevelPayloadField, which returns "" for
// `["row","id"]`, would report a filter spelling the tier's own predicate
// VERBATIM as would-narrow -- an overstatement, which misleads as badly as an
// understatement. A round trip is the only assertion that catches a renderer
// and a matcher drifting apart.
func TestAnalyzeImplication_SelfOwnedPredicateRoundTrips(t *testing.T) {
	decl := &langparser.RowAuthzDecl{
		Tier:  langparser.RowAuthzOwned,
		Owner: langparser.RowAuthzSelfOwnedField,
	}

	// The predicate the renderer emits, parsed back into a filter.
	verdict, reason := analyzeImplication(ownerScoped("row.id"), decl)
	if verdict != verdictImplied {
		t.Errorf("a filter that IS the rendered predicate must be already-implied.\n"+
			"  rendered: %q\n  verdict:  %v\n  reason:   %s\n"+
			"The renderer and the matcher are describing the same predicate; if they disagree, "+
			"the land-time gate's verdict is wrong in the direction that overstates it.",
			InjectedPredicate(decl), verdict, reason)
	}

	// The normalised shape too. rewriteFilterFieldRefs normalises `row.id` to
	// the bare intrinsic, so a normalised filter reaches the matcher as
	// {Raw:"id", Parts:["id"]} where an authored one is {Raw:"row.id",
	// Parts:["row","id"]}. Asserting one shape leaves the other unguarded, and
	// they take different branches.
	if v, reason := analyzeImplication(ownerScoped("id"), decl); v != verdictImplied {
		t.Errorf("the post-normalisation spelling must also be recognised."+
			"\n  verdict: %v\n  reason:  %s", v, reason)
	}

	// The near-miss must NOT satisfy it. createdBy means "who wrote the row",
	// not "whose row it is" -- validateRowAuthz refuses it as an owner, so a
	// matcher that credited it would be looser than the validator.
	if v, _ := analyzeImplication(ownerScoped("row.createdBy"), decl); v == verdictImplied {
		t.Error("`row.createdBy==actor.userId` must not satisfy the self-owned predicate: it names " +
			"who WROTE the row, not whose row it is, and admitting it here would credit a scope " +
			"the tier can never have declared")
	}

	// An unrelated payload field must not satisfy it either.
	if v, _ := analyzeImplication(ownerScoped("ownerUserId"), decl); v == verdictImplied {
		t.Error("an unrelated payload field must not satisfy the self-owned predicate")
	}
}
