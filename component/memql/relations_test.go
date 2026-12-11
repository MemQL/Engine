package memql

import "testing"

// canonicalRelationshipType gates which @relationship types a concept may
// declare. This pins the accepted set and a clear rejection for everything
// else, including the three retired spellings: `dependsOn` and `formedFrom`,
// which are `as` labels, and `interactsWith`, which is `references`.
//
// The rejections matter as much as the acceptances. Re-admitting a retired
// spelling silently -- as an alias or a normalization -- would leave two
// spellings for a single concept.
func TestCanonicalRelationshipType(t *testing.T) {
	valid := map[string]string{
		"parent":     relationshipTypeParent,
		"alias":      relationshipTypeAlias,
		"equals":     relationshipTypeEquals,
		"references": relationshipTypeReferences,
		"contains":   relationshipTypeContains,
		"owns":       relationshipTypeOwns,
		"createdBy":  relationshipTypeCreatedBy,
		// case / underscore insensitivity (normalized lower + strip "_").
		"CREATED_BY": relationshipTypeCreatedBy,
		"createdby":  relationshipTypeCreatedBy,
		"REFERENCES": relationshipTypeReferences,
	}
	for input, want := range valid {
		got, ok := canonicalRelationshipType(input)
		if !ok {
			t.Errorf("canonicalRelationshipType(%q): ok=false, want valid", input)
			continue
		}
		if got != want {
			t.Errorf("canonicalRelationshipType(%q) = %q, want %q", input, got, want)
		}
	}

	// `dependsOn` / `formedFrom` are not structural types; they live on the
	// `as` label axis. `interactsWith` is spelled `references` -- it is
	// rejected outright rather than normalized, because a silent alias would
	// leave two spellings for one concept. All belong here.
	for _, input := range []string{"", "bogus", "depends", "dependsOn", "formedFrom", "DEPENDS_ON", "formed_from", "interactsWith", "interacts_with"} {
		if got, ok := canonicalRelationshipType(input); ok {
			t.Errorf("canonicalRelationshipType(%q) = (%q, true), want invalid", input, got)
		}
	}
}
