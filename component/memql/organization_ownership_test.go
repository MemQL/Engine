package memql

import (
	"strings"
	"testing"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

func TestOrganizationDefaultNeverSelectsAnotherOrganization(t *testing.T) {
	for _, tc := range []struct {
		operator bool
		ids      []string
		want     string
		fail     bool
	}{
		{true, nil, "self", false}, {true, []string{"acme", "beta"}, "self", false},
		{false, []string{"acme"}, "acme", false},
		{false, []string{"v1:accounts:account:acme", "acme"}, "acme", false},
		{false, nil, "", true}, {false, []string{"acme", "beta"}, "", true},
	} {
		got, err := organizationDefaultAccount(tc.operator, accountScopeWith(tc.ids...))
		if got != tc.want || (err != nil) != tc.fail {
			t.Fatalf("default %v/%v = %q,%v", tc.operator, tc.ids, got, err)
		}
	}
}

func TestOrganizationPlanBoundaryCompilesAndMatches(t *testing.T) {
	ctx := accountCtx(t, "member", accountScopeWith("acme"))
	engine := &MemQLEngine{}
	for _, rowID := range []bool{false, true} {
		n := &AccountScopeExpression{Field: "accountId", Organization: true, RowID: rowID, AllowUntied: !rowID}
		lowered := engine.accountScopeComparison(ctx, n)
		compiled, ok := engine.tryCompileCombinedFilter(ctx, lowered, "")
		if !ok {
			t.Fatal("org boundary would post-filter after pagination")
		}
		if rowID && !strings.Contains(compiled.sql, "id = ANY") {
			t.Fatal(compiled.sql)
		}
		if !rowID && !strings.Contains(compiled.sql, "jsonb_exists_any") {
			t.Fatal(compiled.sql)
		}
		for _, id := range []string{"acme", "beta"} {
			node := memorynodes.MemoryNode{ID: "v1:accounts:account:" + id, Payload: rowPayload(t, map[string]any{"accountId": id})}
			got := accountScopeMatchesNode(node, lowered.(*accountScopeMatch), map[string]map[string]any{})
			if got != (id == "acme") {
				t.Fatalf("rowID=%v id=%s admitted=%v", rowID, id, got)
			}
		}
	}
}

func TestOrganizationReferencesRefuseMixedOrMissingOwnership(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{{"acme", "v1:accounts:account:acme", true}, {"acme", "beta", false}, {"acme", "", false}, {"", "acme", false}} {
		if organizationAccountsAgree(tc.a, tc.b) != tc.want {
			t.Fatalf("%q versus %q", tc.a, tc.b)
		}
	}
}
