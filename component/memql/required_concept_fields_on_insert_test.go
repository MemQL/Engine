package memql

import (
	"sort"
	"strings"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	"github.com/stretchr/testify/require"
)

// required_concept_fields_on_insert_test.go -- every insert writes every
// required field of its concept, as a gate.
//
// A concept field declared `@required @default("x")` reads exactly like one
// whose default is applied. It is not: a concept @default is never applied on
// insert, so the pair means "must be present" AND "here is a value nobody will
// write". A mutation that leaves such a field to its default fails schema
// validation on every call, and a caller that logs the failure as best-effort
// never notices that nothing was written.
//
// # Why not resolve the pairing itself
//
// There are two ways to resolve the pairing, and this gate takes neither:
//
//   - APPLY concept defaults on insert. That changes the meaning of every
//     insert in the tree at once: every field that carries the pair becomes
//     newly populated on rows that omit it. It needs its own measurement of
//     what it touches, not a ride-along in a mutation-write-path check.
//   - REFUSE @default on a @required field at load. Every such field would
//     need an author decision (drop @required, drop @default, or write the
//     value), and so would every mutation that inserts into them. It also
//     DELETES information: the @default is the documented intent, and the
//     mutations that do the right thing express it as `args.x ?? <that value>`.
//
// What the gate does is make the trap visible at the point where it bites:
// for every insert-kind mutation, every @required field of its bound concept
// must be written by the template. A default does not count, because a
// default is not applied.
func TestInsertMutationsSupplyEveryRequiredConceptField(t *testing.T) {
	reg := loadTreeFunctions(t)
	registry := concept.DefaultRegistry()

	var offenders []string
	examined := 0
	for _, fn := range reg.List() {
		if fn == nil || fn.MutationTemplate == nil {
			continue
		}
		kind := fn.MutationTemplate.Kind
		if kind != "" && kind != ast.MutationKindInsert {
			continue
		}
		examined++
		if missing := unwrittenRequiredFields(fn, registry); len(missing) > 0 {
			offenders = append(offenders, fn.Name+": "+strings.Join(missing, ", "))
		}
	}
	sort.Strings(offenders)

	// Coverage guard. The assertion below is an emptiness check, so a change
	// that made the walk examine nothing -- a renamed Kind constant, a
	// template shape the static reader stops understanding -- would turn this
	// test green while checking nothing at all.
	require.Greater(t, examined, 32,
		"the sweep examined only %d insert-kind mutations; it is no longer reading the tree",
		examined)

	require.Emptyf(t, offenders,
		"insert-kind mutation(s) leave @required concept field(s) unwritten:\n"+
			"  %s\n\nEvery call fails JSON-schema validation. A concept @default does NOT fill "+
			"them -- it is never applied on insert -- so the body has to supply "+
			"the value with `??`, which is what the mutations that do this correctly already do.",
		strings.Join(offenders, "\n  "))
}

// unwrittenRequiredFields returns the bound concept's @required fields that a
// mutation template never writes. Statically derived: a field is written when
// the payload template, its overlay, or the row-intrinsic slots name it.
func unwrittenRequiredFields(fn *Function, registry concept.Registry) []string {
	conceptName := strings.TrimSpace(fn.MutationTemplate.Concept)
	if conceptName == "" {
		return nil
	}
	bound, err := registry.Get(conceptName)
	if err != nil || bound == nil {
		return nil
	}

	written := map[string]struct{}{}
	if payload, ok := fn.MutationTemplate.PayloadTemplate.(map[string]any); ok {
		for k := range payload {
			written[k] = struct{}{}
		}
	} else if fn.MutationTemplate.PayloadTemplate != nil {
		// A splat (`insert { args.payload }`) hands the whole object over,
		// so the template cannot say which fields it carries. Nothing to
		// assert; the schema check at write time is the gate there.
		return nil
	}
	for k := range fn.MutationTemplate.PayloadOverlayTemplate {
		written[k] = struct{}{}
	}
	if fn.MutationTemplate.IDTemplate != nil {
		written["id"] = struct{}{}
	}
	if fn.MutationTemplate.CreatedAtTemplate != nil {
		written["createdAt"] = struct{}{}
	}

	var missing []string
	for _, field := range bound.RequiredFields() {
		if _, ok := written[field]; !ok {
			missing = append(missing, field)
		}
	}
	sort.Strings(missing)
	return missing
}
