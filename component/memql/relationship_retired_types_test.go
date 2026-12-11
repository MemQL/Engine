package memql

import (
	"strings"
	"testing"
)

// TestRetiredStructuralTypesAreRejected pins that `dependsOn` and
// `formedFrom` are not structural relationship types.
//
// The engine does nothing structural with either: they are domain words, and
// a domain word is exactly what an `as` label is for.
func TestRetiredStructuralTypesAreRejected(t *testing.T) {
	for _, retired := range []string{"dependsOn", "formedFrom", "depends_on", "FORMED_FROM"} {
		t.Run(retired, func(t *testing.T) {
			if got, ok := canonicalRelationshipType(retired); ok {
				t.Errorf("canonicalRelationshipType(%q) = (%q, true), want rejected", retired, got)
			}
		})
	}
}

// TestRetiredStructuralTypeErrorPointsAtTheLabel pins that an author who writes
// the retired spelling is told where it belongs, rather than only that it is
// invalid: the error carries the fix.
func TestRetiredStructuralTypeErrorPointsAtTheLabel(t *testing.T) {
	def := validAsLabelDef("")
	def.Type = "dependsOn"

	_, err := normalizeRelationshipDefinition(def)
	if err == nil {
		t.Fatal("dependsOn was accepted as a structural type, want a load error")
	}
	for _, want := range []string{"dependsOn", `as="dependsOn"`, "references"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
}

// TestRetiredTypesSurviveAsLabels pins that the words work as labels, the axis
// that is right for them.
func TestRetiredTypesSurviveAsLabels(t *testing.T) {
	for _, label := range []string{"dependsOn", "formedFrom"} {
		t.Run(label, func(t *testing.T) {
			got, err := normalizeRelationshipDefinition(validAsLabelDef(label))
			if err != nil {
				t.Fatalf("as=%q was rejected: %v", label, err)
			}
			if got.As != label {
				t.Errorf("As = %q, want %q", got.As, label)
			}
		})
	}
}
