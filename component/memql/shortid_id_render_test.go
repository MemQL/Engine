package memql

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// shortid_id_render_test.go covers shortId() as the normaliser for a hashed
// FK arg.
//
// A hashed FK arg must be NORMALISED before it is hashed, because the hash is
// byte-level -- two callers passing the same logical reference under
// different shapes ("user-abc" vs "_system:v1:identity:user:user-abc") hash
// to different strings and produce DUPLICATE rows with distinct ids.
//
// shortId() is the documented normaliser for exactly that: no concept
// argument, canonical-or-bare in and bare out, and a fixed point for the ids
// this tree mints -- though NOT idempotent in general. The residual class is
// closed at the argument boundary rather than by changing the primitive,
// which stays on the wire-egress path untouched; see
// shortid_fixpoint_test.go.
//
// The evaluator's half -- shortId renders in an id derivation, canonical and
// bare derive one id, it is a no-op for every in-tree producer, and the
// separator aliasing is live at the evaluator -- is pinned by
// TestMutationValuesV1ShortIdInAnIdDerivation, over the one evaluator
// mutation values have. What is here is the part that is not about an
// evaluator: what BareShortId strips, and the argument-boundary closure of
// the aliasing.

// TestShortId_DoesNotMakeAColonBearingArgSafe records what shortId() does NOT
// do: the separator aliasing is closed, but NOT here -- the two halves of that
// sentence are the point of this test.
//
// BareShortId strips only a RECOGNISABLE canonical id: "d:x" and "x:y:z" pass
// through unchanged. So shortId() closes the canonical-vs-bare duplication
// and contributes nothing to the separator aliasing: at the EVALUATOR level
// ("d:x","y") and ("d","x:y") hash identically, and always will.
//
// What closes it is that ("d","x:y") cannot BE evaluated. The aliasing is
// closed at the argument boundary by @pattern("^[^:]+$") on nodeType, not by
// normalisation, and the companion test below is where that is asserted.
// Keeping this one honest about the evaluator matters: a reader must not
// conclude that shortId() is colon-safe.
func TestShortId_DoesNotMakeAColonBearingArgSafe(t *testing.T) {
	for _, in := range []string{"d:x", "x:y:z", "deployment:abc123"} {
		if got := BareShortId(in); got != in {
			t.Errorf("BareShortId(%q) = %q -- if it now strips non-canonical colon forms, "+
				"shortId() may close the separator-aliasing hazard too, and the comments "+
				"saying it does not need updating.", in, got)
		}
	}
	// The aliasing at the evaluator level is live BY DESIGN -- it is closed
	// by rejecting the input, not by changing the derivation, precisely so
	// that no already-derived id moves.
	// TestMutationValuesV1ShortIdInAnIdDerivation asserts it over a rendered
	// id derivation.
}

// TestNodeTypePatternClosesTheSeparatorAliasing asserts that the separator
// aliasing is closed at the argument boundary.
//
// The hazard: id = hash(concat(shortId(deploymentId), ":", nodeType)), so
// ("d:x","y") and ("d","x:y") derive one id and two distinct (deployment,
// nodeType) pairs collapse onto a single timeline.
//
// The constraint is on the TRAILING part only. With nodeType colon-free the
// split at the last colon is unique, so equal concatenations force equal
// parts. deploymentId is deliberately left unconstrained -- the mutation
// accepts the canonical "v1:cluster:deployment:<short>" form on purpose, and
// @pattern validates the RAW arg before shortId() runs, so a colon ban there
// would reject the very shape shortId() is there to accept.
//
// Asserted through validateArgsField -- the function the mutation path
// actually reaches (executeMutationFunctionCall -> validateFunctionArgs) --
// rather than by re-deriving the hash, because the closure is a rejection and
// a hash comparison cannot observe it.
func TestNodeTypePatternClosesTheSeparatorAliasing(t *testing.T) {
	// The nodeType pattern, built through convertArgsField so the compilation
	// path is the real one: a @pattern that fails to compile is a load error,
	// not a silently-absent check.
	nodeType, err := convertArgsField(&languageParser.ArgsField{
		Name: "nodeType", Type: "string", Pattern: "^[^:]+$",
	})
	if err != nil {
		t.Fatalf("the @pattern on nodeType does not compile: %v", err)
	}
	if nodeType.patternRegex == nil {
		t.Fatal("convertArgsField did not compile the nodeType @pattern, so validateArgsField " +
			"would skip it silently and the aliasing would be closed in name only.")
	}

	// The witness pair. Exactly one of the two must be refused -- that is
	// what breaks the collision.
	admitted := func(node string) bool {
		return validateArgsField(map[string]any{"nodeType": node}, nodeType, "") == nil
	}
	if !admitted("y") {
		t.Error(`("d:x", "y") must still be ADMITTED -- it is a legitimate pair, and rejecting it ` +
			`would change behaviour for callers who did nothing wrong.`)
	}
	if admitted("x:y") {
		t.Error(`("d", "x:y") must be REJECTED: with a colon-bearing nodeType it derives the same ` +
			`id as ("d:x", "y") and the two pairs collapse onto one timeline.`)
	}

	// Ordinary node type names must survive the constraint. A pattern that
	// closes the hazard by rejecting real input is not a fix.
	for _, real := range []string{
		"api", "identity", "gateway", "scheduler", "web",
	} {
		if !admitted(real) {
			t.Errorf("node type %q is rejected by the nodeType @pattern -- the constraint must "+
				"forbid the separator and nothing else.", real)
		}
	}

	// And the constraint must be exactly "no colon", not a stricter shape that
	// would reject a node type nobody has invented yet.
	for _, plausible := range []string{"my-node", "node_2", "Node.v2", "a/b"} {
		if !admitted(plausible) {
			t.Errorf("node type %q is rejected, but it contains no %q. The rule is that the "+
				"trailing part of a hashed composite key must be free of the SEPARATOR -- "+
				"tightening it further is a different decision and not this one.", plausible, ":")
		}
	}
}
