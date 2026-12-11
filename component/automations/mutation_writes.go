package automations

import (
	"maps"
	"slices"
	"sort"
)

const (
	ConstructQuery    = "query"
	ConstructMutation = "mutation"
	ConstructLogic    = "logic"
	ConstructBuiltin  = "builtin"
)

// Target describes the portion of a loaded function that can feed an event.
type Target struct {
	ConstructKind string
	Calls         []string
	Concept       string
	Write         *WriteSpec
}

// Registry indexes the functions the loop check can resolve by name.
type Registry map[string]Target

// FieldValue is what a mutation template writes into one field, as far as
// its source says at load.
type FieldValue struct {
	Literal    any    `json:"literal,omitempty"`
	HasLiteral bool   `json:"hasLiteral,omitempty"`
	Arg        string `json:"arg,omitempty"` // the value is exactly args.<Arg>
}

// WriteSpec is one mutation's write.
//
// Kind determines the event topics. Fields describe the values available
// to the trigger filter. An absent field is omitted by the template. A
// present field with neither a literal nor an argument is known only at run time.
type WriteSpec struct {
	Kind string `json:"kind"` // insert | update
	// NewRow reports that the write creates the row with exactly the fields
	// Fields names: an insert whose template names no id and spells its
	// payload out field by field. Such a write is the row's first version,
	// and a field it does not set is absent. (A `payload:` splat can write
	// any field, so a splatting insert is not one.)
	NewRow bool                  `json:"newRow,omitempty"`
	Fields map[string]FieldValue `json:"fields,omitempty"`
}

// clone copies the spec, so a caller refining one Write's fields does not
// rewrite the registry the walk read it from.
func (s WriteSpec) clone() WriteSpec {
	s.Fields = maps.Clone(s.Fields)
	return s
}

// Write is one mutation a set of names reaches, with the path that reaches it.
type Write struct {
	Concept  string
	Mutation string
	// Path is the call path from the name the walk started at to the
	// mutation, both included: [m] for a mutation named directly, [l, m] for
	// one a logic l calls.
	Path []string
	Spec WriteSpec
}

// UnionWrites lists the mutations reachable from each root in stable order.
// Each root keeps its first path to a mutation. Only a direct call passes
// the root's arguments to that mutation. Tracking visits per root also
// terminates mutually recursive calls.
func UnionWrites(names []string, reg Registry) []Write {
	var out []Write
	for _, root := range names {
		seen := map[string]bool{}
		var walk func(n string, path []string)
		walk = func(n string, path []string) {
			if seen[n] {
				return
			}
			seen[n] = true
			t, ok := reg[n]
			if !ok {
				return
			}
			here := append(slices.Clone(path), n)
			if t.ConstructKind == ConstructMutation && t.Concept != "" {
				w := Write{Concept: t.Concept, Mutation: n, Path: here}
				if t.Write != nil {
					w.Spec = t.Write.clone()
				}
				out = append(out, w)
			}
			for _, c := range t.Calls {
				walk(c, here)
			}
		}
		walk(root, nil)
	}
	sort.SliceStable(out, func(i, j int) bool { return writeLess(out[i], out[j]) })
	deduped := out[:0]
	for i, w := range out {
		if i > 0 && !writeLess(out[i-1], w) {
			continue // the same mutation by the same path, from a repeated name
		}
		deduped = append(deduped, w)
	}
	if len(deduped) == 0 {
		return nil
	}
	return deduped
}

// writeLess orders writes by concept, then mutation, then path element by
// element (a path that is a prefix of another sorts first).
func writeLess(a, b Write) bool {
	if a.Concept != b.Concept {
		return a.Concept < b.Concept
	}
	if a.Mutation != b.Mutation {
		return a.Mutation < b.Mutation
	}
	return slices.Compare(a.Path, b.Path) < 0
}
