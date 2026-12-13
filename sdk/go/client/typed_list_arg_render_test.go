package client

import "testing"

// A typed list arg reaches renderMemQLValue as the Go slice the generator
// declared for it (goType in sdk/gen): a `[]object` arg as []map[string]any, an
// `[]int` arg as []int, and so on. Each must go out as a MemQL list. Go's own
// %v text, `[map[resource:account verb:read]]`, is not MemQL, so the whole call
// failed at the engine, though the caller did nothing wrong.

func TestRenderMemQLValue_RendersEveryTypedList(t *testing.T) {
	for _, tc := range []struct {
		dsl   string
		value any
		want  string
	}{
		{"[]object", []map[string]any{{"verb": "read", "resource": "account"}}, `[{resource: "account", verb: "read"}]`},
		{"[]int", []int{1, 2}, `[1, 2]`},
		{"[]number", []float64{1.5, 2}, `[1.5, 2]`},
		{"[]bool", []bool{true, false}, `[true, false]`},
		{"[]array", [][]any{{1, "a"}}, `[[1, "a"]]`},
		{"[][]string", [][]string{{"a"}, {"b", "c"}}, `[["a"], ["b", "c"]]`},
		{"[][]object", [][]map[string]any{{{"item-1": 1}}}, `[[{"item-1": 1}]]`},
	} {
		t.Run(tc.dsl, func(t *testing.T) {
			got := renderMemQLValue(tc.value)
			if got != tc.want {
				t.Fatalf("renderMemQLValue(%#v) = %s, want %s", tc.value, got, tc.want)
			}
			mustParseCall(t, "builtin check(value: "+got+")")
		})
	}
}

// The engine's own `[]object` arg: a role's grants.
func TestGeneratedBuilder_SendsARolesGrants(t *testing.T) {
	call := RoleCreateBuild(RoleCreateArgs{Slug: "editor", Name: "Editor", Rank: 10, Grants: []map[string]any{
		{"verb": "read", "resource": "account"},
		{"verb": "update", "resource": "account"},
	}})
	want := `builtin roleCreate(slug: "editor", name: "Editor", rank: 10, grants: [{resource: "account", verb: "read"}, {resource: "account", verb: "update"}])`
	if call != want {
		t.Fatalf("call = %s\nwant   %s", call, want)
	}
	mustParseCall(t, call)
}
