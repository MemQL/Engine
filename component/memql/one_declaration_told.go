package memql

// What the node's log says of the declarations of mounted folders that were left out,
// because their id has one already (one_declaration.go).
//
// Whoever mounted the folder wrote it for its own declaration, and a row may have been
// stored by it. So the line does not stop at the ids. It names what only a declaration
// that was left out says, and what follows from its not being the one that counts.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// warnLeftOut names the declarations that were left out, on one line. standing is the
// declaration of each id that counts, and concepts are those that were loaded.
func warnLeftOut(logger *slog.Logger, leftOut []*memorynodes.Concept, standing map[string]conceptDeclaration, concepts map[string]*memorynodes.Concept) {
	if logger == nil || len(leftOut) == 0 {
		return
	}
	var names, fields, inBlocks, branches, notHidden, relationships []string
	for _, left := range leftOut {
		where := left.Name + " in " + left.DeclaredIn
		names = append(names, fmt.Sprintf("%s (%s stands)", where, standing[left.Name].file))
		stands := concepts[left.Name]
		if stands == nil {
			continue // it is not loaded, and the node says why elsewhere
		}
		tell := func(all *[]string, own []string) {
			if len(own) > 0 {
				*all = append(*all, strings.Join(own, ", ")+" of "+where)
			}
		}
		own := ownFields{}
		own.collect(schemaOf(left), schemaOf(stands), nil, "")
		tell(&fields, own.fields)
		tell(&inBlocks, own.inBlocks)
		tell(&branches, own.branches)
		tell(&notHidden, own.notHidden)
		tell(&relationships, ownRelationships(left, stands))
	}

	attrs := []any{"component", "memql.unifiedLoader", "count", len(leftOut), "concepts", strings.Join(names, ", ")}
	hint := "an id has one declaration. What the program brings stands before a folder of MEMQL_DSL_PATH, and of two folders the first by name: " +
		"its fields are the ones a row has, and its rule says who reads and who writes. "
	for _, only := range []struct {
		attr    string
		names   []string
		follows string
	}{
		{"fields", fields, "A row that was stored with one of the fields named here keeps it, and an update leaves it alone. " +
			"A write that names one is refused, and a shape with an empty body does not show it. "},
		{"fieldsInBlocks", inBlocks, "A row keeps the fieldsInBlocks as well, and an update that does not name the block, or merges into it (@mergeFields), leaves them alone. " +
			"One that puts another block in its place writes it without them, and one that names them is refused. "},
		{"branches", branches, "A row that was stored with one of the @variant branches named here can be neither changed nor erased, " +
			"except by a write after which it fits exactly one of those that stand. "},
		{"notHidden", notHidden, "The declaration that stands does not hide the fields of notHidden. "},
		{"relationships", relationships, "A query along one of the relationships by its label finds nothing, one that gives no label does not take it, " +
			"and a short id in its field is not made a full one. "},
	} {
		if len(only.names) > 0 {
			attrs = append(attrs, only.attr, strings.Join(only.names, "; "))
			hint += only.follows
		}
	}
	logger.Warn("unified loader: concepts of a mounted bundle declare an id that is declared already, and are left out",
		append(attrs, "hint", hint+"Give the concept a name of its own, or take it out of the folder and import the one that stands")...)
}

// fieldSchema is what a declaration's schema says of a field, and of the row itself: what
// hides it, the values it takes where it has an enum, the fields within it, and whether it
// takes others. A list has its elements, a map its values (Others), and a union its
// branches, of which the field NamedBy beside it names the one that a row is of.
type fieldSchema struct {
	Title    string                  `json:"title"` // of a branch
	Secret   bool                    `json:"x-secret"`
	PII      bool                    `json:"x-pii"`
	Internal bool                    `json:"x-internal"`
	Values   []string                `json:"enum"`
	Within   map[string]*fieldSchema `json:"properties"`
	Others   otherFields             `json:"additionalProperties"`
	Elements *fieldSchema            `json:"items"`
	Branches []*fieldSchema          `json:"oneOf"`
	NamedBy  string                  `json:"x-discriminator"`
}

// otherFields is whether a block takes fields it does not name, and what each of them is.
type otherFields struct {
	none bool
	each *fieldSchema
}

func (o *otherFields) UnmarshalJSON(raw []byte) error {
	var takes bool
	if json.Unmarshal(raw, &takes) == nil {
		o.none = !takes
		return nil
	}
	return json.Unmarshal(raw, &o.each)
}

// schemaOf is the schema of a concept's rows.
func schemaOf(c *memorynodes.Concept) *fieldSchema {
	schema := &fieldSchema{}
	if raw, err := c.DefinitionSchema(); err != nil || json.Unmarshal(raw, schema) != nil {
		return &fieldSchema{}
	}
	return schema
}

// block is the schema of a field's block, which for a list is that of its elements and for
// a map that of its values. What hides the field hides what is in it.
func (s *fieldSchema) block() *fieldSchema {
	within := cmp.Or(s.Elements, s.Others.each)
	if within == nil {
		return s
	}
	within.Secret = within.Secret || s.Secret
	return within.block()
}

// branch is a union's branch by its name, or where it has none of that name what all of
// them have. A block that is no union is the same for each name.
func (s *fieldSchema) branch(name string) *fieldSchema {
	if len(s.Branches) == 0 {
		return s
	}
	all := &fieldSchema{Secret: s.Secret, Within: map[string]*fieldSchema{}, Others: otherFields{none: true}}
	for _, b := range s.Branches {
		if b.Title == name {
			b.Secret = b.Secret || s.Secret
			return b
		}
		for field, schema := range b.Within {
			if has := all.Within[field]; has == nil || !has.Secret { // what one of them hides is hidden
				all.Within[field] = schema
			}
		}
	}
	return all
}

// has is whether a union has a branch of that name. A block that is no union takes any.
func (s *fieldSchema) has(name string) bool {
	return len(s.Branches) == 0 || slices.ContainsFunc(s.Branches, func(b *fieldSchema) bool { return b.Title == name })
}

// ownFields is what a declaration says of fields and the one that stands does not: those
// that one has no place for, in the row and in a block of it, the branches of a union that
// it does not take, and the fields it does not hide.
type ownFields struct{ fields, inBlocks, branches, notHidden []string }

// collect goes through a field, or the row itself. A union's branch is named by a field
// beside it: names is the values which that one takes where the declaration that stands
// gives it an enum, and nil where it takes any.
func (o *ownFields) collect(left, stands *fieldSchema, names []string, path string) {
	left, stands = left.block(), stands.block()
	for _, b := range left.Branches {
		if b.Title == "" {
			continue // of a date, which may be left empty
		}
		before := *o
		o.collect(b, stands.branch(b.Title), nil, path+b.Title+".")
		if !stands.has(b.Title) || (names != nil && !slices.Contains(names, b.Title)) {
			// The branch is told of, and not each field in it.
			o.branches, o.inBlocks = append(before.branches, path+b.Title), before.inBlocks
		}
	}
	stands = stands.branch("")
	for _, name := range slices.Sorted(maps.Keys(left.Within)) {
		own, other := left.Within[name], stands.Within[name]
		if other == nil {
			if stands.Others.none {
				if path == "" {
					o.fields = append(o.fields, name)
				} else {
					o.inBlocks = append(o.inBlocks, path+name)
				}
			}
			other = &fieldSchema{} // what is in it goes without saying
		}
		other.Secret = other.Secret || stands.Secret // a secret block hides what is in it
		var hidden []string
		if own.Secret && !other.Secret {
			hidden = append(hidden, "@secret")
		}
		if own.PII && !other.PII && path == "" { // these two mark a field of the row
			hidden = append(hidden, "@pii")
		}
		if own.Internal && !other.Internal && path == "" {
			hidden = append(hidden, "@internal")
		}
		if hidden != nil {
			o.notHidden = append(o.notHidden, path+name+" ("+strings.Join(hidden, ", ")+")")
		}
		var values []string
		if beside := stands.Within[own.NamedBy]; beside != nil {
			values = beside.Values
		}
		o.collect(own, other, values, path+name+".")
	}
}

// ownRelationships is the relationships of a declaration that the one that stands does
// not have, by the label a query names and the field they go by.
func ownRelationships(left, stands *memorynodes.Concept) []string {
	normalized := func(def RelationshipDefinition) RelationshipDefinition {
		if out, err := normalizeRelationshipDefinition(def); err == nil {
			return out
		}
		return def
	}
	var out []string
	for _, def := range left.Relationships {
		def = normalized(def)
		if !slices.ContainsFunc(stands.Relationships, func(other RelationshipDefinition) bool { return normalized(other) == def }) {
			out = append(out, cmp.Or(def.As, def.Type)+" by "+def.Field)
		}
	}
	slices.Sort(out)
	return out
}
