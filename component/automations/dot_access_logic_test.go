package automations

import (
	"testing"

	"github.com/MemQL/Engine/component/memql"
)

// dot_access_logic_test.go pins #2542 item 4 END-TO-END through the
// LogicRunner: a logic whose statements pluck a scalar field off a query's
// rows via `.first().field` must load AND evaluate in process -- only the
// query is a call; the return never reaches the engine.

// TestReturnDotAccessAfterAccessor pins the return shapes directly,
// table-driven across the accessor + field shapes over a query statement's
// rows and over a caller-arg collection. An accessor over an empty collection
// reads no value; an unknown name is refused.
func TestReturnDotAccessAfterAccessor(t *testing.T) {
	newEval := func() *Evaluator {
		e := NewEvaluator()
		e.SetCustom("args", map[string]any{
			"members": []any{
				map[string]any{"id": "m1", "joinedAt": "2025-05-05T00:00:00Z", "payload": map[string]any{"name": "mia"}},
				map[string]any{"id": "m2", "joinedAt": "2025-06-06T00:00:00Z", "payload": map[string]any{"name": "moe"}},
			},
			"empty": []any{},
		})
		e.enterStatements()
		e.Bind("rows", functionStatementValue("query", rowsResult(
			map[string]any{"id": "a", "createdAt": "2026-01-01T00:00:00Z", "payload": map[string]any{"name": "alice"}},
			map[string]any{"id": "b", "createdAt": "2026-02-02T00:00:00Z", "payload": map[string]any{"name": "bob"}},
		)))
		e.Bind("none", functionStatementValue("query", rowsResult()))
		return e
	}

	cases := []struct {
		name string
		expr string
		want any // nil: no value (absent or nil)
	}{
		{"first then field", "rows.first().createdAt", "2026-01-01T00:00:00Z"},
		{"last then field", "rows.last().id", "b"},
		{"first then payload field", "rows.first().name", "alice"},
		{"empty result first then field", "none.first().createdAt", nil},
		{"args root first then field", "args.members.first().joinedAt", "2025-05-05T00:00:00Z"},
		{"args root last then field", "args.members.last().id", "m2"},
		{"args root first then nested field", "args.members.first().payload.name", "mia"},
		{"args root empty then field", "args.empty.first().joinedAt", nil},
		{"chain then field", `rows.where(r => r.id == "b").first().createdAt`, "2026-02-02T00:00:00Z"},
		{"?? over an accessor", `rows.first().id ?? "fallback"`, "a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			val, err := evalV1(newEval(), tc.expr)
			if err != nil {
				t.Fatalf("%s: %v", tc.expr, err)
			}
			if tc.want == nil {
				if val != nil && !memql.IsAbsent(val) {
					t.Errorf("%s = %#v, want no value", tc.expr, val)
				}
				return
			}
			if val != tc.want {
				t.Errorf("%s = %#v, want %#v", tc.expr, val, tc.want)
			}
		})
	}

	if val, err := evalV1(newEval(), "notAStatement.first().createdAt"); err == nil {
		t.Errorf("an unknown name read = %#v, want an unknown-name refusal", val)
	}
}
