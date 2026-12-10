package dsl

import "testing"

// TestLoaderReadsConstruct pins the placement rule both the automation loader
// and the construct-misplaced gate read: an automation is read
// from its domain's automations.memql, at any namespace depth, and from
// nowhere else; every other kind is read from any file.
func TestLoaderReadsConstruct(t *testing.T) {
	for _, tc := range []struct {
		keyword, path string
		want          bool
	}{
		{"automation", "orders/automations.memql", true},
		{"automation", "beta/sub/automations.memql", true},
		// Anywhere else in the domain, it is never loaded.
		{"automation", "orders/sweeps.memql", false},
		{"automation", "orders/reminders.memql", false},
		// No domain claims a file at the root of a tree.
		{"automation", "automations.memql", false},
		// The walker skips soft-disabled and hidden directories.
		{"automation", "orders/_draft/automations.memql", false},
		{"automation", "orders/.wip/automations.memql", false},
		{"automation", "orders/automations.memql.bak", false},
		{"automation", "orders/my-automations.memql", false},
		// Every other kind is read from any .memql file of its domain.
		{"query", "orders/sweeps.memql", true},
		{"logic", "orders/reminders.memql", true},
		{"concept", "research/brief.memql", true},
	} {
		if got := LoaderReadsConstruct(tc.keyword, tc.path); got != tc.want {
			t.Errorf("LoaderReadsConstruct(%q, %q) = %v, want %v", tc.keyword, tc.path, got, tc.want)
		}
	}
}

// TestConstructHome pins where a misplaced construct belongs, which the
// refusal names as its fix.
func TestConstructHome(t *testing.T) {
	for _, tc := range []struct {
		keyword, path, want string
	}{
		{"automation", "orders/sweeps.memql", "orders/automations.memql"},
		{"automation", "beta/sub/brief.memql", "beta/sub/automations.memql"},
		{"automation", "orders/.wip/automations.memql", "orders/automations.memql"},
		{"automation", "orders/_draft/sweeps.memql", "orders/automations.memql"},
		{"automation", "sweeps.memql", ""},
		{"query", "orders/sweeps.memql", ""},
	} {
		if got := ConstructHome(tc.keyword, tc.path); got != tc.want {
			t.Errorf("ConstructHome(%q, %q) = %q, want %q", tc.keyword, tc.path, got, tc.want)
		}
	}
	if file, ok := ConstructFile("automation"); !ok || file != AutomationsFile {
		t.Errorf("ConstructFile(automation) = %q, %v; want %q, true", file, ok, AutomationsFile)
	}
	if _, ok := ConstructFile("query"); ok {
		t.Error("ConstructFile(query) reports a file of its own; a query is read from every file")
	}
}
