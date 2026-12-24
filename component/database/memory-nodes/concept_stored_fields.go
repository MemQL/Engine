package memoryNodes

// What a row holds and its concept does not declare, in the row and in a block of it: which
// of it a write leaves alone (CreateParams.Stored), and a row without it.
//
// The schema decides. A field is not declared where the row, or the block it is in, has no
// place for it. A block that is @open has one for any field, and so has an object without
// fields of its own: what these hold is declared.

import (
	"maps"
	"reflect"
	"slices"
)

// StoredPart stands in CreateParams.Stored for a block or a list that the write names and
// changes in part. Of is what was in it and the write does not name: a map[string]any of
// the fields beside those it brings, or a []any of the elements that the list begins with.
type StoredPart struct{ Of any }

// WithoutUndeclared is a copy of a row's payload without the fields that c does not declare,
// wherever in the row they are.
func (c *Concept) WithoutUndeclared(payload map[string]any) map[string]any {
	return c.withoutStored(payload, payload)
}

// withoutStored is a copy of a payload without the fields that c does not declare and stored
// holds in the same place with the same value.
func (c *Concept) withoutStored(payload, stored map[string]any) map[string]any {
	out, _ := leaveOut(payload, stored, []map[string]any{c.definitionSchemaObject()}).(map[string]any)
	return out
}

// leaveOut is withoutStored for a value within a row, which schemas judge. It takes out of
// copies alone: the value itself is what the row is stored with.
func leaveOut(value, stored any, schemas []map[string]any) any {
	if part, ok := stored.(StoredPart); ok {
		stored = part.Of
	}
	switch value := value.(type) {
	case map[string]any:
		held, _ := stored.(map[string]any)
		out := maps.Clone(value)
		for name, was := range held {
			now, there := value[name]
			if !there {
				continue
			}
			if of := fieldSchemas(schemas, value, held, name); of != nil {
				out[name] = leaveOut(now, was, of)
			} else if reflect.DeepEqual(was, now) { // a StoredPart equals no value: the write names the field
				delete(out, name)
			}
		}
		return out
	case []any:
		held, _ := stored.([]any)
		out := slices.Clone(value)
		for i := range min(len(value), len(held)) {
			out[i] = leaveOut(value[i], held[i], elementSchemas(schemas))
		}
		return out
	}
	return value
}

// fieldSchemas is the schemas that judge a field of a block, and nil where the block has no
// place for it. An empty schema takes any value.
func fieldSchemas(schemas []map[string]any, block, held map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, schema := range schemas {
		declared, _ := schema["properties"].(map[string]any)
		if field, ok := declared[name].(map[string]any); ok {
			out = append(out, branchSchemas(field, block, held)...)
		} else if values, ok := schema["additionalProperties"].(map[string]any); ok { // map[string]T
			out = append(out, branchSchemas(values, nil, nil)...)
		} else if schema["additionalProperties"] != false {
			out = append(out, nil)
		}
	}
	return out
}

// elementSchemas is the schemas that judge an element of a list.
func elementSchemas(schemas []map[string]any) []map[string]any {
	var out []map[string]any
	for _, schema := range schemas {
		items, _ := schema["items"].(map[string]any)
		out = append(out, branchSchemas(items, nil, nil)...)
	}
	return out
}

// branchSchemas is a field's own schema, or for a union those of its branches. Where the
// block around the field names the branch, that one alone judges the field. Not so where
// this write brings the name: the fields of the branch before it are declared ones, and a
// stored block that does not fit the new branch is refused for them.
func branchSchemas(field, block, held map[string]any) []map[string]any {
	union, ok := field["oneOf"].([]any)
	if !ok {
		return []map[string]any{field}
	}
	discriminator, _ := field["x-discriminator"].(string)
	out := make([]map[string]any, 0, len(union))
	for _, one := range union {
		branch, _ := one.(map[string]any)
		if title, ok := branch["title"].(string); ok && title == block[discriminator] && title == held[discriminator] {
			return []map[string]any{branch}
		}
		out = append(out, branch)
	}
	return out
}
