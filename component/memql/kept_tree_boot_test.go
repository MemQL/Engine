package memql

import (
	"io"
	"io/fs"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// keptDomains are the domains the engine compiles in. Every other domain of
// the language belongs to an app, or is not brought at all.
var keptDomains = []string{"accounts", "cluster", "common", "identity", "platform", "rbac"}

// TestTheEmbeddedTreeHoldsExactlyTheKeptDomains: no other domain is compiled
// in, so every domain left out is left out of the start below.
func TestTheEmbeddedTreeHoldsExactlyTheKeptDomains(t *testing.T) {
	entries, err := fs.ReadDir(memqldsl.Tree(), ".")
	require.NoError(t, err)
	var domains []string
	for _, e := range entries {
		if e.IsDir() {
			domains = append(domains, e.Name())
		}
	}
	require.Equal(t, keptDomains, domains)
	for _, d := range keptDomains {
		require.True(t, memqldsl.IsCoreDomain(d), d)
	}
}

// TestTheEngineStartsOverTheKeptDomainsWithTheStrictChecks: every construct of
// the kept domains loads, and the start refuses nothing, with the break-glass
// off.
func TestTheEngineStartsOverTheKeptDomainsWithTheStrictChecks(t *testing.T) {
	t.Setenv(AllowSkipsEnvVar, "")
	concept.ReplaceAll(nil)
	t.Cleanup(func() {
		concept.ReplaceAll(nil)
		_, _ = LoadUnifiedConcepts(nil)
	})
	n, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips, ConceptSkipsHeading(skips))
	require.Positive(t, n)

	eng, err := New(nil)
	require.NoError(t, err)
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	require.NoError(t, eng.Init(concept.DefaultRegistry()))
	require.False(t, eng.loadReport.HasProblems(), eng.loadReport.Detail())
}
