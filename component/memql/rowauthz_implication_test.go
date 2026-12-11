package memql

import (
	"strings"
	"testing"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

// ---- expression builders, in the pre-resolution shape ----

func fieldCmp(field string, op ComparisonOperator, value any) *ComparisonExpression {
	return &ComparisonExpression{
		Field:    FieldReference{Raw: field, Parts: strings.Split(field, ".")},
		Operator: op,
		Value:    value,
	}
}

// ownerScoped builds `<field> == actor.userId` the way the parser leaves
// it BEFORE resolveActorReferences: an unresolved *ActorReference.
func ownerScoped(field string) *ComparisonExpression {
	return fieldCmp(field, OpEq, &ActorReference{Path: "userId"})
}

func adminGate() *ComparisonExpression {
	return fieldCmp("actor.isClusterOwner", OpEq, true)
}

func and(l, r ExpressionNode) *LogicalExpression {
	return &LogicalExpression{Op: LogicalAnd, Left: l, Right: r}
}

func or(l, r ExpressionNode) *LogicalExpression {
	return &LogicalExpression{Op: LogicalOr, Left: l, Right: r}
}

func ownedTier(field string) *langparser.RowAuthzDecl {
	return &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: field}
}

// ---- the three verdicts ----

// A filter that already hand-writes the tier's term is unaffected by
// enforcement. This is the common case.
func TestImplicationAlreadyImplied(t *testing.T) {
	cases := []struct {
		name string
		expr ExpressionNode
		decl *langparser.RowAuthzDecl
	}{
		{"bare owner field", ownerScoped("ownerUserId"), ownedTier("ownerUserId")},
		{"payload-prefixed owner field", ownerScoped("payload.ownerUserId"), ownedTier("ownerUserId")},
		{"owner term as one conjunct", and(fieldCmp("status", OpEq, "active"), ownerScoped("ownerUserId")), ownedTier("ownerUserId")},
		{"owner term first", and(ownerScoped("ownerUserId"), fieldCmp("status", OpEq, "active")), ownedTier("ownerUserId")},
		{"admin gate", adminGate(), &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner}},
		{"admin gate as one conjunct", and(fieldCmp("kind", OpEq, "x"), adminGate()), &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner}},
		{"public injects nothing", fieldCmp("status", OpEq, "active"), &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic}},
		{"granted, spec named as a conjunct", and(&SpecReferenceExpression{Name: "groupMember"}, fieldCmp("k", OpEq, "v")),
			&langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "groupMember"}},
		// Every arm of the disjunction carries the term, so the whole
		// expression guarantees it even with no top-level conjunct.
		{"every disjunct carries the term",
			or(and(ownerScoped("ownerUserId"), fieldCmp("kind", OpEq, "doc")),
				and(ownerScoped("ownerUserId"), fieldCmp("kind", OpEq, "sheet"))),
			ownedTier("ownerUserId")},
		{"admin gate spelled != false", fieldCmp("actor.isClusterOwner", OpNe, false),
			&langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := analyzeImplication(tc.expr, tc.decl)
			if got != verdictImplied {
				t.Fatalf("verdict = %q (%s), want %q", got, reason, verdictImplied)
			}
		})
	}
}

// Enforcement would remove rows these filters return on their own.
func TestImplicationWouldNarrow(t *testing.T) {
	cases := []struct {
		name string
		expr ExpressionNode
		decl *langparser.RowAuthzDecl
	}{
		{"no caller term at all", fieldCmp("groupId", OpEq, "s1"), ownedTier("ownerUserId")},
		// A nested path whose LEAF happens to match is not the concept's
		// top-level column. Reading it as the owner term would report
		// already-implied for filters enforcement DOES narrow -- the
		// dangerous direction.
		{"nested path with a matching leaf", ownerScoped("input.ownerUserId"), ownedTier("ownerUserId")},
		{"deeply nested path", ownerScoped("a.b.c.ownerUserId"), ownedTier("ownerUserId")},
		{"row intrinsic, not a payload field", ownerScoped("row.ownerUserId"), ownedTier("ownerUserId")},
		{"different owner field", ownerScoped("requestedBy"), ownedTier("ownerUserId")},
		{"no filter at all", nil, ownedTier("ownerUserId")},
		{"admin tier, unrelated filter", fieldCmp("status", OpEq, "open"), &langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner}},
		// A term under a top-level `||` guarantees nothing -- the other
		// arm still returns rows the caller does not own.
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := analyzeImplication(tc.expr, tc.decl)
			if got != verdictWouldNarrow {
				t.Fatalf("verdict = %q (%s), want %q", got, reason, verdictWouldNarrow)
			}
			if reason == "" {
				t.Fatal("a would-narrow verdict must carry a reason")
			}
		})
	}
}

// Undecidable is never guessed into one of the other buckets: overstating
// what enforcement narrows misleads exactly as badly as understating it.
func TestImplicationUndecidable(t *testing.T) {
	cases := []struct {
		name string
		expr ExpressionNode
		decl *langparser.RowAuthzDecl
	}{
		{"unexpanded spec could itself carry the term",
			and(&SpecReferenceExpression{Name: "isActiveRecord"}, fieldCmp("k", OpEq, "v")), ownedTier("ownerUserId")},
		{"relationship traversal",
			and(&RelationshipExpression{}, fieldCmp("k", OpEq, "v")), ownedTier("ownerUserId")},
		{"builtin expression",
			and(&BuiltinFunctionExpression{Name: "concepts"}, fieldCmp("k", OpEq, "v")), ownedTier("ownerUserId")},
		{"granted tier needs relationship semantics",
			fieldCmp("groupId", OpEq, "s1"), &langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "groupMember"}},
		// One arm carries the term and the other does not, so the
		// disjunction guarantees nothing -- but it is not a CONFIDENT
		// narrowing either.
		{"owner term is only one arm of a disjunction",
			or(ownerScoped("ownerUserId"), fieldCmp("visibility", OpEq, "public")), ownedTier("ownerUserId")},
		{"owner term under a disjunction, && binding tighter",
			or(and(ownerScoped("ownerUserId"), fieldCmp("kind", OpEq, "doc")), fieldCmp("shared", OpEq, true)),
			ownedTier("ownerUserId")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := analyzeImplication(tc.expr, tc.decl)
			if got != verdictUndecidable {
				t.Fatalf("verdict = %q (%s), want %q", got, reason, verdictUndecidable)
			}
			if reason == "" {
				t.Fatal("an undecidable verdict must say what could not be decided")
			}
		})
	}
}

// THE POINT OF ANALYSING BEFORE RESOLUTION.
//
// resolveActorReferences turns `ownerUserId==actor.userId` into
// `ownerUserId=="u_123"`. Analysing that form reports would-narrow for
// every construct that already hand-writes the term -- which is most of
// the already-correct ones -- and the verdicts invert.
func TestImplicationMustSeeUnresolvedActorReferences(t *testing.T) {
	decl := ownedTier("ownerUserId")

	unresolved := ownerScoped("ownerUserId")
	if got, _ := analyzeImplication(unresolved, decl); got != verdictImplied {
		t.Fatalf("unresolved form: verdict = %q, want %q", got, verdictImplied)
	}

	// The same construct after resolution: a plain string literal.
	resolved := fieldCmp("ownerUserId", OpEq, "u_123")
	if got, _ := analyzeImplication(resolved, decl); got != verdictWouldNarrow {
		t.Fatalf("resolved form: verdict = %q, want %q -- if this ever reports already-implied "+
			"the analyzer could be given the resolved form without the test noticing", got, verdictWouldNarrow)
	}
}

// Graph expansion has no filter, so it cannot imply a narrowing tier.
// The verdict has to say so rather than skip the path.
func TestImplicationGraphExpansionHasNoFilter(t *testing.T) {
	got, reason := analyzeImplication(nil, ownedTier("ownerUserId"))
	if got != verdictWouldNarrow {
		t.Fatalf("verdict = %q, want %q for a filterless traversal", got, verdictWouldNarrow)
	}
	if !strings.Contains(reason, "no filter") {
		t.Fatalf("reason = %q, want it to say the access has no filter", reason)
	}
	// A public concept is still reachable by traversal without change.
	if got, _ := analyzeImplication(nil, &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic}); got != verdictImplied {
		t.Fatalf("public tier under traversal: verdict = %q, want %q", got, verdictImplied)
	}
}

func TestInjectedPredicateRendering(t *testing.T) {
	cases := []struct {
		decl *langparser.RowAuthzDecl
		want string
	}{
		{ownedTier("ownerUserId"), "ownerUserId==actor.userId"},
		{&langparser.RowAuthzDecl{Tier: langparser.RowAuthzClusterOwner}, "actor.isClusterOwner==true"},
		{&langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic}, ""},
		{&langparser.RowAuthzDecl{Tier: langparser.RowAuthzGranted, Spec: "groupMember"}, "groupMember"},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := InjectedPredicate(tc.decl); got != tc.want {
			t.Fatalf("InjectedPredicate(%+v) = %q, want %q", tc.decl, got, tc.want)
		}
	}
}
