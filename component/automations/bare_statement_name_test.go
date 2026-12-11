package automations

import (
	"testing"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"google.golang.org/protobuf/types/known/structpb"
)

// Regression for memql#580: a bare statement name read as its own text.
//
// A logic derived an owner id with:
//
//	getOwner := getActiveOwner ?? getFallbackOwner
//	... ownerId: getOwner.first().id ?? ""
//
// The string evaluator rendered a bare statement name as its OWN LITERAL
// STRING, so `getOwner` held the string "getActiveOwner" instead of the
// query's result, every downstream getOwner.first().id collapsed to nil, and
// the unevaluated text flowed into the mutation as the ownerId.
//
// These tests pin the edition-2026 truth: a name a query statement bound
// stands for its rows; a statement that did not run left its name absent, so
// `??` falls through; and a bare identifier that names nothing is refused as
// an unknown name -- never its own text.

func newOwnerResult(id, name string) *memqlengine.ExecuteResult {
	payload, err := structpb.NewStruct(map[string]any{"name": name})
	if err != nil {
		panic(err)
	}
	return &memqlengine.ExecuteResult{
		Bundle: &memqlv1.GraphBundle{
			Nodes: []*memqlv1.MemoryNode{{Id: id, Payload: payload}},
		},
	}
}

// The statement's rows, never the literal string "getActiveOwner".
func TestBareStatementNameIsItsRows(t *testing.T) {
	eval := NewEvaluator()
	eval.enterStatements()
	eval.Bind("getActiveOwner", functionStatementValue("query", newOwnerResult("v1:identity:user:owner-REAL", "Ada")))

	gotVal, err := evalV1Src(t, eval, "getActiveOwner")
	if err != nil {
		t.Fatalf("getActiveOwner: %v", err)
	}
	if _, isStr := gotVal.(string); isStr {
		t.Fatalf("getActiveOwner = %#v (a literal string) -- the memql#580 bare-name bug; want the statement's rows", gotVal)
	}
	if id, err := evalV1Src(t, eval, "getActiveOwner.first().id"); err != nil || id != "v1:identity:user:owner-REAL" {
		t.Fatalf("getActiveOwner.first().id = %#v (err %v), want the owner's id", id, err)
	}
	if id, err := evalV1Src(t, eval, `(getActiveOwner ?? getActiveOwner).first().id ?? ""`); err != nil || id != "v1:identity:user:owner-REAL" {
		t.Fatalf("the coalesced shape = %#v (err %v), want the owner's id", id, err)
	}
}

// A statement that did not run left its name absent, so `??` falls through to
// the next branch -- mirrors getFallbackOwner being skipped when the first
// query answered.
func TestSkippedStatementNameIsAbsent(t *testing.T) {
	eval := NewEvaluator()
	eval.enterStatements()
	eval.names.declare("getFallbackOwner")

	got, err := evalV1Src(t, eval, `getFallbackOwner ?? "fallback"`)
	if err != nil {
		t.Fatalf("getFallbackOwner ?? \"fallback\": %v", err)
	}
	if got != "fallback" {
		t.Fatalf("getFallbackOwner ?? \"fallback\" = %#v, want the fallback (a statement that did not run binds nothing)", got)
	}
}

// A bare identifier that names no statement is refused as an unknown name,
// never rendered as its own text.
func TestBareIdentifierNamingNothingIsRefused(t *testing.T) {
	eval := NewEvaluator()
	if got, err := evalV1(eval, "writer"); err == nil {
		t.Fatalf("writer = %#v, want an unknown-name refusal (never the literal)", got)
	}
}
