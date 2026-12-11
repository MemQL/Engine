package memql

import (
	"log/slog"
	"os"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestAmbiguousBareConceptQueriesBindConcept guards the rule end to end: a
// query declared `query <bareName> <queryName>` whose bare name is AMBIGUOUS
// across namespaces must bind through its own file -- the file's `use`
// import, or else the file's own domain.
//
// `account` is the ambiguity the tree carries: v1:accounts:account and
// v1:identity:account share the trailing segment, and each domain declares
// queries over its own.
//
// A regression leaves BoundConcept empty and every call fails the engine with
// `concept "" not found in registry`.
func TestAmbiguousBareConceptQueriesBindConcept(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := LoadUnifiedConcepts(logger); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}

	registry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(logger, registry, memoryNodes.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}

	for _, tc := range []struct{ name, want string }{
		{"clientAccountsAll", "v1:accounts:account"},
		{"clientAccountById", "v1:accounts:account"},
		{"accounts", "v1:identity:account"},
		{"accountById", "v1:identity:account"},
	} {
		fn, err := registry.Get(tc.name)
		if err != nil {
			t.Errorf("%s: not registered: %v", tc.name, err)
			continue
		}
		if fn.BoundConcept != tc.want {
			t.Errorf("%s: BoundConcept=%q, want %q", tc.name, fn.BoundConcept, tc.want)
		}
	}
}

// TestResolveBareConceptName_NamespaceHintDisambiguates is the unit-level
// guard for the disambiguation rule: a trailing segment shared across two
// namespaces resolves with a namespace hint and stays ambiguous without one.
func TestResolveBareConceptName_NamespaceHintDisambiguates(t *testing.T) {
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	resolver := NewConceptResolver(memoryNodes.DefaultRegistry())

	// `account` is the ambiguity the tree carries: v1:accounts:account and
	// v1:identity:account share the trailing segment.
	if _, err := resolver.resolveBareConceptName("account"); err == nil {
		t.Fatal("resolveBareConceptName(\"account\") with no hint: expected ambiguity error, got nil")
	}
	if id, err := resolver.resolveBareConceptNameWithNamespace("account", "accounts"); err != nil || id != "v1:accounts:account" {
		t.Fatalf("resolveBareConceptNameWithNamespace(\"account\", \"accounts\") = (%q, %v), want (v1:accounts:account, nil)", id, err)
	}
	if id, err := resolver.resolveBareConceptNameWithNamespace("account", "identity"); err != nil || id != "v1:identity:account" {
		t.Fatalf("resolveBareConceptNameWithNamespace(\"account\", \"identity\") = (%q, %v), want (v1:identity:account, nil)", id, err)
	}
	// An unhelpful hint (matches neither) stays ambiguous.
	if _, err := resolver.resolveBareConceptNameWithNamespace("account", "nope"); err == nil {
		t.Fatal("resolveBareConceptNameWithNamespace(\"account\", \"nope\"): expected ambiguity error, got nil")
	}
}
