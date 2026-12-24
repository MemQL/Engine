package memql

// WHAT A ROW HOLDS AND ITS CONCEPT DOES NOT DECLARE IS LEFT ALONE.
//
// A row outlives the declaration it was stored under. The next version of a program may
// no longer declare a field, or a mounted folder's declaration that had it is left out
// (one_declaration.go). Every write stores a whole version of the row, the field with
// it, and the concept knows no such field.
//
// A write answers for what it names. What it does not name and the concept does not
// declare is stored again as it is, and is not judged (Concept.Create). So the row can
// still be written, nothing goes that no write mentioned, and whoever goes back to the
// declaration that has the field finds its value. A write that names such a field is
// refused, whatever the row holds, so none comes new.
//
// It is the same within a block. A write that merges into one (@mergeFields) names the
// fields it brings there, at every depth to which the merge goes, and leaves alone what
// else the block holds. One that adds to a list or takes out of it (@appendFields,
// @addToSet, @removeFromSet) names the elements it brings, and not those that were there.
// A block or a list that a write puts in the place of the one before is judged whole.
//
// An erasure (@scrubPii) writes a version without the fields that are not declared,
// wherever in the row they are. It clears what the concept marks @pii, and a field that is
// not declared has no mark, so nothing says that it is not personal. What a declaration
// leaves open, a block that is @open or an object without fields, is declared, and its
// marks decide. The versions before stay what they were.

import (
	"reflect"
	"slices"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// unnamedFields is a copy of what a row holds and a write does not name. written is what
// the write names, where a list that it adds to or takes out of is the one that will be
// stored (appendPayloadFields, setMembershipFields).
func unnamedFields(stored, written map[string]any, mutation MutationNode) map[string]any {
	out := besideNamed(stored, written, func(field string) bool { return slices.Contains(mutation.MergeFields, field) })
	for _, field := range slices.Concat(mutation.AppendFields, mutation.AddToSet, mutation.RemoveFromSet) {
		if list, named := written[field].([]any); named {
			out[field] = memorynodes.StoredPart{Of: cloneValue(wereThere(toAppendSlice(stored[field]), list))}
		}
	}
	return out
}

// besideNamed is a copy of what a block holds and a write does not name. It goes into the
// blocks into which the merge goes (mergePayloadFields, deepMergeObjects).
func besideNamed(stored, written map[string]any, merges func(field string) bool) map[string]any {
	out := make(map[string]any, len(stored))
	for name, value := range stored {
		now, named := written[name]
		if !named {
			out[name] = cloneValue(value)
			continue
		}
		block, isBlock := value.(map[string]any)
		brought, isBrought := now.(map[string]any)
		if isBlock && isBrought && merges(name) {
			out[name] = memorynodes.StoredPart{Of: besideNamed(block, brought, func(string) bool { return true })}
		}
	}
	return out
}

// wereThere is the elements of a list that were in the one it is made of. A write that
// adds to a list or takes out of it keeps the order and puts what it brings at the end, so
// the list begins with them.
func wereThere(stored, list []any) []any {
	n := 0
	for _, element := range stored {
		if n < len(list) && reflect.DeepEqual(element, list[n]) {
			n++
		}
	}
	return list[:n]
}
