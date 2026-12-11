package memql

import (
	"context"
	"fmt"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

func allowAll(context.Context, *GuardedWrite) error { return nil }

func TestRegisterWriteGuardRefusesAProgrammingError(t *testing.T) {
	for _, name := range []string{"", "item", "v1:item", "v2:ledger:entry", "v1::item", "v1:ledger:", "v1:ledger:entry:extra", "v1: ledger:entry"} {
		require.Error(t, registerWriteGuard(name, allowAll), "%q is not a concept name", name)
	}
	for _, name := range []string{"v1:identity:user", "v1:accounts:account", "v1:rbac:role"} {
		err := registerWriteGuard(name, allowAll)
		require.Error(t, err, "%s is the engine's own concept", name)
		require.Contains(t, err.Error(), "engine's own domain")
	}
	require.Error(t, registerWriteGuard("v1:ledger:entry", nil), "a nil guard")

	require.NoError(t, registerWriteGuard("v1:ledger:entry", allowAll))
	t.Cleanup(func() { UnregisterWriteGuard("v1:ledger:entry") })
	err := registerWriteGuard("v1:ledger:entry", allowAll)
	require.Error(t, err, "a concept has one guard")
	require.Contains(t, err.Error(), "already has a write guard")

	require.PanicsWithValue(t, "memql.RegisterWriteGuard: v1:ledger:entry already has a write guard",
		func() { RegisterWriteGuard("v1:ledger:entry", allowAll) }, "the exported registration panics, as RegisterPlugin does")
}

// guardTestRegistry is a concept registry holding the named concepts.
type guardTestRegistry map[string]*memorynodes.Concept

func (r guardTestRegistry) Get(name string) (*memorynodes.Concept, error) {
	if c, ok := r[name]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("concept %q not found", name)
}

func (r guardTestRegistry) List() []*memorynodes.Concept {
	out := make([]*memorynodes.Concept, 0, len(r))
	for _, c := range r {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func TestCheckWriteGuardsNamesAGuardWhoseConceptIsNotLoaded(t *testing.T) {
	require.NoError(t, registerWriteGuard("v1:ledger:entry", allowAll))
	require.NoError(t, registerWriteGuard("v1:ledger:book", allowAll))
	t.Cleanup(func() {
		UnregisterWriteGuard("v1:ledger:entry")
		UnregisterWriteGuard("v1:ledger:book")
	})
	entry := &memorynodes.Concept{}
	entry.Name = "v1:ledger:entry"

	err := CheckWriteGuards(guardTestRegistry{"v1:ledger:entry": entry})
	require.Error(t, err, "a guard nothing loads would never run")
	require.Contains(t, err.Error(), "v1:ledger:book")
	require.NotContains(t, err.Error(), "v1:ledger:entry")

	book := &memorynodes.Concept{}
	book.Name = "v1:ledger:book"
	require.NoError(t, CheckWriteGuards(guardTestRegistry{"v1:ledger:entry": entry, "v1:ledger:book": book}))

	// A disabled pack loads none of its concepts, so its guards have nothing
	// to guard.
	memqldsl.SetDisabledPackDomains([]string{"ledger"})
	t.Cleanup(func() { memqldsl.SetDisabledPackDomains(nil) })
	require.NoError(t, CheckWriteGuards(guardTestRegistry{}))
}

func TestTheEngineOwnedFieldsAreTheOwnerTheAccountsAndTheReferences(t *testing.T) {
	const name = "v1:ledger:line"
	c := &memorynodes.Concept{}
	c.Name = name
	c.BelongsTo = &langparser.BelongsToDecl{Scope: langparser.BelongsToAccount, Via: "bookId"}
	c.RowAuthz = &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "ownerUserId"}
	c.Relationships = []memorynodes.RelationshipDefinition{
		{Type: "parent", Field: "bookId", TargetConcept: "v1:ledger:book", Direction: "outgoing"},
		{Type: "references", Field: "categoryId", TargetConcept: "v1:ledger:category", Direction: "outgoing"},
	}
	before := memorynodes.All()
	registered := memorynodes.All()
	registered[name] = c
	memorynodes.ReplaceAll(registered)
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })

	locked := engineOwnedFields(c)
	var names []string
	for field := range locked {
		names = append(names, field)
	}
	sort.Strings(names)
	require.Equal(t, []string{"accountId", "accountIds", "bookId", "categoryId", "ownerUserId"}, names)

	w := &GuardedWrite{Concept: name, row: map[string]any{"quantity": 1.0}, locked: locked}
	for _, field := range append(names, "id", "concept", "createdAt", " ") {
		require.Error(t, w.Set(field, "changed"), "%q is the engine's to set", field)
	}
	require.NoError(t, w.Set("quantity", 2.0))
	require.Equal(t, map[string]any{"quantity": 2.0}, w.Row())

	// What Row returns is a copy: changing it changes nothing stored.
	w.Row()["quantity"] = 9.0
	require.Equal(t, 2.0, w.Row()["quantity"])

	// A concept that is neither owned nor placed in an account keeps only its
	// references for the engine.
	plain := &memorynodes.Concept{}
	plain.Name = "v1:ledger:note"
	require.Empty(t, engineOwnedFields(plain))
}
