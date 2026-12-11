package memql

import (
	"errors"
	"testing"
)

// query_sort_check_test.go -- an authored query's sort clause names a
// declared field or a sortable row intrinsic, in a direction written "asc" or
// "desc", or the load refuses it.
//
// A sort key is a string literal, so the grammar can only say that it is one.
// Unchecked, `sort "row.nope"` and `sort "nope"` would load and order on a
// JSONB path no stored row carries -- a silent no-op ordering -- and
// `sort "priority", "sideways"` would load as two keys, since a string after a
// key that is not a direction starts the next key.
//
// A direction in another case ("ASC", "Desc") loads: the grammar reads one in
// any case and it orders as written, as it does at run time.

// With no bound concept -- a load with no registry -- a payload key has no
// declaration to be held to, and loads; the concept-independent rules still
// refuse.
func TestSortClauseWithoutAConceptChecksOnlyWhatNeedsNone(t *testing.T) {
	c, err := newSortChecker(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.checkKey("anything.at.all", false); err != nil {
		t.Errorf("a payload key with no bound concept was refused: %v", err)
	}
	for _, key := range []string{"row.nope", "row", "provenance", "actor.userId", "row.provenance"} {
		if err := c.checkKey(key, false); err == nil {
			t.Errorf("sort key %q loaded with no bound concept; it names nothing whatever the concept", key)
		}
	}
}

// TestSortCheckAgreesWithTheRuntimeCompiler holds the load check to the
// run-time compiler (compileSortField) on every key whose answer needs no
// concept: what the load refuses the runtime would refuse on every call, and
// what the load accepts the runtime compiles. Two classifiers of one key that
// disagreed would refuse a query that runs, or load one that fails.
func TestSortCheckAgreesWithTheRuntimeCompiler(t *testing.T) {
	c, err := newSortChecker(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"row.id", "row.concept", "row.type", "row.createdAt", "row.createdBy", "ROW.createdAt",
		"row.nope", "row", "row.", "row.provenance", "row.provenance.kind", "row.partition", "row.schema",
		"row.actor", "row.row", "provenance", "provenance.kind", "actor.userId", "now", "config.x",
		"meta", "schema", "partition", "trace", "args.x", "payload", "payload.title", "payload.a.b",
		"title", "a.b.c",
	} {
		loadErr := c.checkKey(key, false)
		_, runErr := compileSortField(SortField{Field: key, Direction: SortDirectionDesc})
		if (loadErr == nil) != (runErr == nil) {
			t.Errorf("sort key %q: load says %v, runtime says %v -- the two classifiers disagree", key, loadErr, runErr)
		}
		var sk *SortKeyError
		if loadErr != nil && !errors.As(loadErr, &sk) {
			t.Errorf("sort key %q: the refusal is a %T, not a coded SortKeyError", key, loadErr)
		}
	}
}
