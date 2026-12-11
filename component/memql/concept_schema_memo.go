package memql

// concept_schema_memo.go -- a concept's definition schema, decoded once per
// process per distinct document.
//
// Every construct the load checks asks two questions of its bound concept's
// schema -- which fields it declares (flattenConceptFields) and which object
// paths it closes (closedObjectPaths) -- and the lowerer, the condition and
// type checks, the sort check and the write-shaping check all ask them.
// Decoding the whole JSON document for each would decode one document many
// times over in a single boot.
//
// The key is the DOCUMENT, not the concept's name: a mounted bundle or a
// re-registered fixture that changes a schema is a new key and is decoded
// anew, so the memo cannot answer for a schema it has not read. The bound and
// the clear-on-overflow policy are sourceMemo's.
//
// Each caller gets its own copy of what was decoded, so nothing a caller does
// with its map can reach the memo or another caller.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// conceptSchemaMemoMaxBytes bounds the memo by the bytes of the distinct
// schema documents it holds.
const conceptSchemaMemoMaxBytes = 16 << 20

// conceptSchemaDecodes counts document decodes, so the sharing is asserted
// as a count (TestConceptSchemaDecodesOncePerDocument) rather than inferred
// from wall time.
var conceptSchemaDecodes atomic.Int64

var conceptSchemaMemo struct {
	mu         sync.Mutex
	byDocument map[string]*decodedConceptSchema
	bytes      int
}

// decodedConceptSchema is what the load reads off one schema document.
type decodedConceptSchema struct {
	once   sync.Once
	raw    []byte
	fields map[string]conceptFieldShape
	closed map[string]bool
	err    error
}

func (d *decodedConceptSchema) decode() *decodedConceptSchema {
	d.once.Do(func() {
		conceptSchemaDecodes.Add(1)
		var doc map[string]any
		err := json.Unmarshal(d.raw, &doc)
		d.raw = nil // the key holds the document; this copy was for the decode
		if err != nil {
			d.err = err
			return
		}
		d.fields = map[string]conceptFieldShape{}
		collectConceptSchemaFields("", doc, d.fields)
		d.closed = map[string]bool{}
		collectClosedObjectPaths("", doc, d.closed)
	})
	return d
}

// decodedSchemaOf is c's definition schema, decoded.
func decodedSchemaOf(c *memorynodes.Concept) (*decodedConceptSchema, error) {
	raw, err := c.DefinitionSchema()
	if err != nil {
		return nil, err
	}
	m := &conceptSchemaMemo
	m.mu.Lock()
	d := m.byDocument[string(raw)]
	if d == nil {
		// A copy: the concept's own buffer is not the memo's to hold.
		d = &decodedConceptSchema{raw: append([]byte(nil), raw...)}
		if len(raw) <= conceptSchemaMemoMaxBytes {
			if m.byDocument == nil || m.bytes+len(raw) > conceptSchemaMemoMaxBytes {
				m.byDocument = map[string]*decodedConceptSchema{}
				m.bytes = 0
			}
			m.byDocument[string(raw)] = d
			m.bytes += len(raw)
		}
	}
	m.mu.Unlock()
	return d.decode(), nil
}

// copyFieldShapes is fields as the caller's own map, enum lists included.
func copyFieldShapes(fields map[string]conceptFieldShape) map[string]conceptFieldShape {
	out := make(map[string]conceptFieldShape, len(fields))
	for path, shape := range fields {
		if shape.Enum != nil {
			shape.Enum = append([]string(nil), shape.Enum...)
		}
		out[path] = shape
	}
	return out
}

// copyClosedPaths is closed as the caller's own map.
func copyClosedPaths(closed map[string]bool) map[string]bool {
	out := make(map[string]bool, len(closed))
	for path, v := range closed {
		out[path] = v
	}
	return out
}

// conceptFieldShape is one declared payload field, in the concept's own
// vocabulary rather than JSON Schema's.
type conceptFieldShape struct {
	Type        string
	Required    bool
	Enum        []string
	Description string
}

// flattenConceptFields walks a compiled concept's DEFINITION schema into a map
// of dotted field path -> shape.
//
// It walks `properties` and recurses into a nested block's own `properties`, so
// the same four rules apply one level down -- a nested field removal is a
// removal, a nested `!` added is a new required field. Both are enforced at
// insert, so both are real.
//
// It deliberately does NOT walk `oneOf` branches (a `@variant` property's
// discriminated union) or `allOf` (the discriminator constraints emitted
// alongside them). `allOf` is a constraint restatement, not a field set, so
// walking it would double-count. `oneOf` IS a field set, and not walking it is a
// stated limitation: a change confined to one variant BRANCH is reported as no
// change. What is caught is the property gaining or losing its variant-ness,
// because that lands in the type string below.
func flattenConceptFields(c *memorynodes.Concept) (map[string]conceptFieldShape, error) {
	if c == nil {
		return map[string]conceptFieldShape{}, nil
	}
	// Decoded once per distinct schema document (concept_schema_memo.go); the
	// caller gets its own copy.
	d, err := decodedSchemaOf(c)
	if err != nil {
		return nil, err
	}
	if d.err != nil {
		return nil, d.err
	}
	return copyFieldShapes(d.fields), nil
}

func collectConceptSchemaFields(prefix string, doc map[string]any, out map[string]conceptFieldShape) {
	props, ok := doc["properties"].(map[string]any)
	if !ok {
		return
	}
	required := map[string]bool{}
	if list, ok := doc["required"].([]any); ok {
		for _, item := range list {
			if name, ok := item.(string); ok {
				required[name] = true
			}
		}
	}
	for name, value := range props {
		sub, ok := value.(map[string]any)
		if !ok {
			// A non-object property schema (`true` / `false`) constrains
			// nothing. Record it as free-form rather than dropping it, so its
			// disappearance still reads as a removed field.
			out[joinFieldPath(prefix, name)] = conceptFieldShape{Type: "any", Required: required[name]}
			continue
		}
		path := joinFieldPath(prefix, name)
		out[path] = conceptFieldShape{
			Type:        conceptFieldType(sub),
			Required:    required[name],
			Enum:        conceptFieldEnum(sub),
			Description: stringField(sub, "description"),
		}
		collectConceptSchemaFields(path, sub, out)
	}
}

// conceptFieldType inverts propertyToJSONSchema back to the authored type name,
// so a diff reads in the vocabulary the author wrote rather than in JSON
// Schema's.
//
// The datetime case is the one that has to be right. An author's `datetime`
// emits TWO different schemas depending on whether it is required -- `type:
// string, format: date-time` when it is, and a three-member `oneOf` sentinel
// (date-time OR empty string OR null) when it is not. Reading the
// emitted shape naively would make flipping a datetime to required look like a
// TYPE change on top of the required change, and the type half would be a lie.
// Both forms map to "datetime" here, so only the required change is reported.
func conceptFieldType(sub map[string]any) string {
	if len(conceptFieldEnum(sub)) > 0 {
		return "enum"
	}
	switch stringField(sub, "type") {
	case "string":
		if stringField(sub, "format") == "date-time" {
			return "datetime"
		}
		return "string"
	case "boolean":
		return "bool"
	case "integer":
		return "int"
	case "number":
		return "float"
	case "array":
		if items, ok := sub["items"].(map[string]any); ok {
			return "[]" + conceptFieldType(items)
		}
		return "[]"
	case "object":
		// A map declares its VALUE type through additionalProperties; a closed
		// block sets the same key to the boolean `false`, which is not a value
		// type and must not be read as one.
		if values, ok := sub["additionalProperties"].(map[string]any); ok {
			return "map[string]" + conceptFieldType(values)
		}
		if _, variant := sub["oneOf"]; variant {
			return "variant"
		}
		return "object"
	}
	// No `type` at all. The optional-datetime sentinel is the case that matters
	// and is recognised by its date-time member; anything else with a oneOf is
	// a union whose branches this walk does not descend into.
	if members, ok := sub["oneOf"].([]any); ok {
		for _, member := range members {
			m, ok := member.(map[string]any)
			if ok && stringField(m, "format") == "date-time" {
				return "datetime"
			}
		}
		return "variant"
	}
	return "any"
}

func conceptFieldEnum(sub map[string]any) []string {
	list, ok := sub["enum"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		switch v := item.(type) {
		case string:
			out = append(out, v)
		default:
			out = append(out, fmt.Sprint(v))
		}
	}
	sort.Strings(out)
	return out
}

func stringField(doc map[string]any, key string) string {
	if v, ok := doc[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func joinFieldPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}
