package dslfs

import "testing"

func TestDomainFromFilePath(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"flat domain file", "orders/queries.memql", "orders"},
		{"flat concepts file", "identity/concepts.memql", "identity"},

		// Nested: the LAST directory segment.
		{"nested file", "inventory/bins/queries.memql", "bins"},
		{"nested, three deep", "alpha/beta/gamma/queries.memql", "gamma"},

		// v<digits> version directories are skipped.
		{"version directory between", "mutations/v1/orders/createOrder.memql", "orders"},
		{"version directory last", "orders/v1/queries.memql", "orders"},
		{"only a version dir", "v1/queries.memql", ""},

		// Loader origin decorations are stripped.
		{"unified origin", "unified:orders/queries.memql:someQuery", "orders"},
		{"unified origin nested", "unified:inventory/bins/queries.memql:q", "bins"},
		{"dryrun origin", "dryrun:identity/queries.memql:q", "identity"},

		// No directory means no domain.
		{"bare filename", "queries.memql", ""},
		{"empty", "", ""},
		{"leading slash", "/queries.memql", ""},
		{"dot segment skipped", "orders/./queries.memql", "orders"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DomainFromFilePath(tc.path); got != tc.want {
				t.Errorf("DomainFromFilePath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestNamespaceFromFilePath(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"flat", "orders/queries.memql", "orders"},
		{"nested", "inventory/bins/queries.memql", "inventory/bins"},
		{"version directory dropped", "orders/v1/queries.memql", "orders"},
		{"unified origin", "unified:inventory/bins/queries.memql:q", "inventory/bins"},
		{"dot and empty segments dropped", "./inventory//bins/queries.memql", "inventory/bins"},
		{"bare filename", "queries.memql", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NamespaceFromFilePath(tc.path); got != tc.want {
				t.Errorf("NamespaceFromFilePath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestRootDomainFromFilePath(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"flat domain file", "orders/queries.memql", "orders"},
		{"flat concepts file", "identity/concepts.memql", "identity"},

		// Nested: the FIRST directory segment.
		{"nested file", "inventory/bins/queries.memql", "inventory"},
		{"nested under a deeper tree", "deployment/anything/mutations.memql", "deployment"},

		// Loader origin decorations are stripped.
		{"unified origin", "unified:deployment/mutations.memql", "deployment"},
		{"unified origin, nested", "unified:inventory/bins/queries.memql", "inventory"},
		{"unified slice origin", "unified:deployment/mutations.memql:createDeployment", "deployment"},

		// v<digits> version directories are not domains.
		{"version directory first", "v1/orders/queries.memql", "orders"},
		{"version directory between", "mutations/v1/orders/createOrder.memql", "mutations"},

		// Dot and empty segments are skipped.
		{"leading dot", "./orders/queries.memql", "orders"},
		{"leading slash", "/orders/queries.memql", "orders"},
		{"double slash", "orders//queries.memql", "orders"},

		// No directory component: no domain.
		{"bare filename", "queries.memql", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RootDomainFromFilePath(tc.path); got != tc.want {
				t.Errorf("RootDomainFromFilePath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

// TestDomainAndRootDomainDifferWhereExpected pins the relationship between the
// two answers: they differ on a nested path and agree on a flat one.
func TestDomainAndRootDomainDifferWhereExpected(t *testing.T) {
	for _, tc := range []struct{ path, last, first string }{
		{"inventory/bins/queries.memql", "bins", "inventory"},
		{"deployment/anything/mutations.memql", "anything", "deployment"},
		{"orders/queries.memql", "orders", "orders"},
	} {
		if got := DomainFromFilePath(tc.path); got != tc.last {
			t.Errorf("DomainFromFilePath(%q) = %q, want %q", tc.path, got, tc.last)
		}
		if got := RootDomainFromFilePath(tc.path); got != tc.first {
			t.Errorf("RootDomainFromFilePath(%q) = %q, want %q", tc.path, got, tc.first)
		}
	}
}

func TestVersionFromFilePath(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"v1/createOrder.memql", "v1"},
		{"mutations/v1/createOrder.memql", "v1"},
		{"automations/v1/orders/restock/automation.memql", "v1"},
		{"v12/queries.memql", "v12"},
		{"orders/queries.memql", ""},
		// Must NOT match: `v` followed by a non-digit, or digits interrupted.
		{"vendors/queries.memql", ""},
		{"v1x/queries.memql", ""},
		{"", ""},
	} {
		if got := VersionFromFilePath(tc.path); got != tc.want {
			t.Errorf("VersionFromFilePath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}
