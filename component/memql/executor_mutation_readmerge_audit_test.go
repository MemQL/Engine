package memql

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/language/ast"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// executor_mutation_readmerge_audit_test.go is the generic, registry-driven
// half of the read-merge guarantee: every mutation has create-vs-update
// semantics, and omitted fields are preserved on the update path.
//
// The behavioural per-family proofs live in
// executor_mutation_readmerge_db_test.go (Postgres-gated). This file is the
// static, no-DB invariant that holds for EVERY mutation in the shipped DSL
// tree, because the read-merge lives in ONE engine chokepoint
// (executeWrite, reached by both executeInsert and executeUpdate):
//
//   - update-kind mutations always read-merge (the update{} contract).
//   - insert-kind mutations read-merge whenever their target id already
//     names a stored row. A genuinely new id (or an auto-generated id) is a
//     plain create, validated in full.
//
// So the "non-create" class -- update / delete / revoke / transition -- is
// exactly {update-kind} ∪ {insert-kind that targets an explicit id and hits
// an existing row}, and BOTH branches preserve omitted fields without the
// mutation having to re-state every required field. The audit asserts the
// structural precondition for that guarantee across the whole tree: every
// mutation is either insert- or update-kind (no third path that could bypass
// executeWrite), and it enumerates the classification so a change to it (e.g.
// a new mutation kind) is caught.

func loadAllMutationTemplates(t *testing.T) map[string]*FunctionMutationTemplate {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	conceptRegistry := concept.DefaultRegistry()
	require.NotNil(t, conceptRegistry)

	fnRegistry := newFunctionRegistry()
	_, _, err := LoadUnifiedFunctions(nil, fnRegistry, conceptRegistry)
	require.NoError(t, err)

	out := make(map[string]*FunctionMutationTemplate)
	for _, fn := range fnRegistry.List() {
		if fn == nil || fn.MutationTemplate == nil {
			continue
		}
		out[fn.Name] = fn.MutationTemplate
	}
	require.NotEmpty(t, out, "expected the unified tree to register mutation templates")
	return out
}

// hasExplicitID reports whether a mutation template pins an explicit id
// (i.e. targets a specific, known row) rather than letting Create
// auto-generate one. An auto-id mutation is structurally always a create.
func hasExplicitID(tmpl *FunctionMutationTemplate) bool {
	switch v := tmpl.IDTemplate.(type) {
	case nil:
		return false
	case string:
		return v != ""
	default:
		return true
	}
}

// TestReadMergeAudit_EveryMutationRoutesThroughReadMergePath is the
// tree-wide invariant: every shipped mutation is insert- or update-kind, so
// every mutation write reaches the single executeWrite chokepoint where the
// engine-level read-merge lives. A mutation of any other kind would silently
// bypass read-merge -- this fails closed if one ever appears.
func TestReadMergeAudit_EveryMutationRoutesThroughReadMergePath(t *testing.T) {
	templates := loadAllMutationTemplates(t)

	var (
		updateKind   []string // always read-merge (update{} contract)
		insertWithID []string // create-or-upsert: read-merge when the row exists
		insertAutoID []string // pure create: fresh id every call
		unknownKind  []string // MUST stay empty -- would bypass executeWrite
	)

	for name, tmpl := range templates {
		switch tmpl.Kind {
		case ast.MutationKindUpdate:
			updateKind = append(updateKind, name)
		case ast.MutationKindInsert, "":
			if hasExplicitID(tmpl) {
				insertWithID = append(insertWithID, name)
			} else {
				insertAutoID = append(insertAutoID, name)
			}
		default:
			unknownKind = append(unknownKind, name+" (kind="+string(tmpl.Kind)+")")
		}
	}
	for _, s := range [][]string{updateKind, insertWithID, insertAutoID, unknownKind} {
		sort.Strings(s)
	}

	require.Empty(t, unknownKind,
		"every mutation must be insert- or update-kind so it routes through executeWrite's "+
			"engine-level read-merge; these bypass it: %v", unknownKind)

	// The "non-create" class (update / delete / revoke / transition) is
	// {update-kind} ∪ {insert-kind onto an existing explicit id}.
	// Both branches read-merge; assert both are non-empty so the audit is
	// actually exercising the tree, and log the full classification.
	nonCreateCount := len(updateKind) + len(insertWithID)
	require.NotZero(t, len(updateKind), "expected update-kind mutations in the tree")
	require.NotZero(t, len(insertWithID), "expected insert-with-explicit-id mutations in the tree")

	t.Logf("mutation read-merge audit: %d total mutations", len(templates))
	t.Logf("  update-kind (always read-merge):            %d", len(updateKind))
	t.Logf("  insert-kind w/ explicit id (upsert merge):  %d", len(insertWithID))
	t.Logf("  insert-kind auto-id (pure create):          %d", len(insertAutoID))
	t.Logf("  non-create class covered by read-merge:     %d", nonCreateCount)
	t.Logf("  update-kind mutations: %v", updateKind)
}
