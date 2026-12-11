package automations

import (
	"testing"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"google.golang.org/protobuf/types/known/structpb"
)

// Regression for memql#1044: a guard over an empty query result.
//
// The owner was resolved as `getOwner := getActiveOwner ?? getFallbackOwner`.
// When there is NO owner, getActiveOwner is a skipped `if` and
// getFallbackOwner returns 0 rows, so getOwner is a NON-NIL but EMPTY (0-node)
// result. The original guard `!getOwner.empty()` could never gate that case in
// the string evaluator, which did not apply a leading `!` (memql#1096 later
// taught it to), so the join branch fired with no owner and the write was
// refused for a missing `ownerId`.
//
// Both guard spellings must decide correctly over a query statement's rows:
// the positive id-presence check and the `!`-negation.

func ownerResult(ids ...string) *memqlengine.ExecuteResult {
	var nodes []*memqlv1.MemoryNode
	for _, id := range ids {
		payload, err := structpb.NewStruct(map[string]any{"name": "Ada"})
		if err != nil {
			panic(err)
		}
		nodes = append(nodes, &memqlv1.MemoryNode{Id: id, Payload: payload})
	}
	return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: nodes}}
}

// The id-presence guard must be FALSE when there is no owner (empty
// getOwner) so the join branch cleanly no-ops, and TRUE when there is one so
// the owner joins.
func TestJoinGuard_NoOpsWithoutAnOwner(t *testing.T) {
	const guard = `getOwner.first().id != nil`

	cases := []struct {
		name     string
		getOwner *memqlengine.ExecuteResult
		wantJoin bool
	}{
		{
			name:     "no owner -> clean no-op",
			getOwner: ownerResult(), // 0 nodes: skipped active + empty fallback
			wantJoin: false,
		},
		{
			name:     "an owner -> join",
			getOwner: ownerResult("v1:identity:user:owner-REAL"),
			wantJoin: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eval := NewEvaluator()
			eval.enterStatements()
			eval.Bind("getOwner", functionStatementValue("query", tc.getOwner))

			got, err := evalV1Cond(t, eval, guard)
			if err != nil {
				t.Fatalf("%s: %v", guard, err)
			}
			if got != tc.wantJoin {
				t.Fatalf("join guard = %v, want %v (no owner must no-op, an owner must join)", got, tc.wantJoin)
			}
		})
	}
}

// The `!`-negation guard: `!getOwner.empty()` is FALSE on an empty result and
// TRUE on a non-empty one.
func TestBangEmptyGuard_HonoursNegation(t *testing.T) {
	const guard = "!getOwner.empty()"

	cases := []struct {
		name     string
		getOwner *memqlengine.ExecuteResult
		want     bool
	}{
		{
			name:     "empty getOwner -> Empty=true -> !Empty is false (guard no-ops)",
			getOwner: ownerResult(),
			want:     false,
		},
		{
			name:     "non-empty getOwner -> Empty=false -> !Empty is true (guard fires)",
			getOwner: ownerResult("v1:identity:user:owner-REAL"),
			want:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eval := NewEvaluator()
			eval.enterStatements()
			eval.Bind("getOwner", functionStatementValue("query", tc.getOwner))

			got, err := evalV1Cond(t, eval, guard)
			if err != nil {
				t.Fatalf("%s: %v", guard, err)
			}
			if got != tc.want {
				t.Fatalf("`%s` = %v, want %v", guard, got, tc.want)
			}
		})
	}
}
