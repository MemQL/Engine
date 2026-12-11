package memql

import (
	"strings"
	"testing"
)

// directionDef returns a definition that differs from a known-good one only in
// its direction, so a failure can only be attributable to the direction.
func directionDef(direction string) RelationshipDefinition {
	return RelationshipDefinition{
		Type:          "references",
		Field:         "assigneeId",
		TargetConcept: "v1:test:record",
		Direction:     direction,
	}
}

// TestBidirectionalDirectionIsRejected pins that `bidirectional` is not a
// relationship direction.
//
// It is a category error rather than an unimplemented feature. `direction`
// says which side of the edge carries the pointer field -- outgoing means my
// field holds their id, incoming means their field holds mine. "Both sides
// carry it" is not a third direction, it is two relationships.
//
// Case variants are included because normalizeRelationshipDefinition lowercases
// before matching, so a rejection that only covered the lowercase spelling
// would leave the others accepted.
func TestBidirectionalDirectionIsRejected(t *testing.T) {
	for _, spelling := range []string{"bidirectional", "Bidirectional", "BIDIRECTIONAL", " bidirectional "} {
		t.Run(strings.TrimSpace(spelling), func(t *testing.T) {
			if _, err := normalizeRelationshipDefinition(directionDef(spelling)); err == nil {
				t.Errorf("direction %q was accepted, want a load error", spelling)
			}
		})
	}
}

// TestBidirectionalRejectionNamesTheValidDirections pins that an author who
// writes `bidirectional` is told what to write instead, rather than only that
// what they wrote is wrong: the error carries the fix.
func TestBidirectionalRejectionNamesTheValidDirections(t *testing.T) {
	_, err := normalizeRelationshipDefinition(directionDef("bidirectional"))
	if err == nil {
		t.Fatal("bidirectional was accepted, want a load error")
	}
	for _, want := range []string{"outgoing", "incoming"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name the valid direction %q", err.Error(), want)
		}
	}
}

// TestValidDirectionsStillLoad is the POSITIVE CONTROL for the rejection above.
// "bidirectional is refused" is equally satisfied by an implementation that
// refuses every direction, so the two valid values have to be asserted
// alongside it or the gate proves nothing.
func TestValidDirectionsStillLoad(t *testing.T) {
	for _, direction := range []string{"outgoing", "incoming", "Outgoing", "INCOMING"} {
		t.Run(direction, func(t *testing.T) {
			got, err := normalizeRelationshipDefinition(directionDef(direction))
			if err != nil {
				t.Fatalf("direction %q was rejected: %v", direction, err)
			}
			if want := strings.ToLower(direction); got.Direction != want {
				t.Errorf("Direction = %q, want %q", got.Direction, want)
			}
		})
	}
}

// TestContainsDirectionErrorDoesNotOfferBidirectional pins that the error for
// an incoming `contains` does not name bidirectional as the alternative: that
// would instruct the author to write a value guaranteed to refuse boot. An
// error that hands out a dead value is worse than no suggestion at all.
func TestContainsDirectionErrorDoesNotOfferBidirectional(t *testing.T) {
	def := directionDef("incoming")
	def.Type = "contains"

	_, err := normalizeRelationshipDefinition(def)
	if err == nil {
		t.Fatal("contains accepted an incoming direction, want a load error")
	}
	if strings.Contains(strings.ToLower(err.Error()), "bidirectional") {
		t.Errorf("error %q offers bidirectional, which does not load", err.Error())
	}
	if !strings.Contains(err.Error(), "outgoing") {
		t.Errorf("error %q does not name the direction contains does accept", err.Error())
	}
}

// TestReverseDirectionCheckFiresOnMatchingDirections pins
// relationshipDirectionsCompatible, the gate behind
// checkRelationshipDirection's reverse-consistency check: an outgoing side and
// an incoming side are compatible, and two matching directions are not. No
// declaration switches the check off.
func TestReverseDirectionCheckFiresOnMatchingDirections(t *testing.T) {
	compatible := map[[2]string]bool{
		{relationshipDirectionOutgoing, relationshipDirectionIncoming}: true,
		{relationshipDirectionIncoming, relationshipDirectionOutgoing}: true,
		{relationshipDirectionOutgoing, relationshipDirectionOutgoing}: false,
		{relationshipDirectionIncoming, relationshipDirectionIncoming}: false,
	}

	for pair, want := range compatible {
		if got := relationshipDirectionsCompatible(pair[0], pair[1]); got != want {
			t.Errorf("relationshipDirectionsCompatible(%q, %q) = %v, want %v",
				pair[0], pair[1], got, want)
		}
	}
}
