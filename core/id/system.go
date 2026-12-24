package id

import "strings"

// ValidateShortId enforces the two legitimate shapes for a node's
// shortId at mint/insert time. It is the single source of truth for
// the rule that the storage gate (memory-nodes Concept.validateShortId)
// and every id generator must agree on.
//
// A colon-bearing compound string used as a "shortId" is the bug this
// guards against: it breaks the canonical {concept}:{shortId} round-trip
// through ParseNodeId and produces ids no reader can compare reliably.
//
// Two legitimate shapes (conceptName may be "" to validate a bare id
// with no concept context):
//
//  1. Bare shortId with no colons -- the engine prepends {concept}:.
//  2. Concept-qualified: starts with conceptName+":", and the remainder
//     after that prefix is itself a bare (colon-free) shortId. A
//     colon-bearing remainder (e.g. "v1:tasks:task:<short>:retry:<ts>")
//     is the compound-id bug class this guard exists for (#2439).
//
// Whoever compares an id leaves out the blanks around it, and so does
// whoever stores one (BuildNodeId). Nobody takes one away between the
// prefix and the remainder, so the remainder has none in front of it.
//
// Anything else is a caller bug. An empty (or whitespace-only) shortId
// is treated as valid here -- it is handled downstream.
func ValidateShortId(conceptName, shortId string) error {
	trimmed := strings.TrimSpace(shortId)
	if trimmed == "" {
		return nil // empty handled downstream
	}
	// Shape (1): bare, no colons -> ok.
	if !strings.ContainsRune(trimmed, ':') {
		return nil
	}
	// Shape (2): concept-qualified with a bare remainder.
	if conceptName != "" && strings.HasPrefix(trimmed, conceptName+":") {
		rest := strings.TrimPrefix(trimmed, conceptName+":")
		if rest != "" && rest == strings.TrimSpace(rest) && !strings.ContainsRune(rest, ':') {
			return nil
		}
	}
	return &InvalidShortIdError{ConceptName: conceptName, ShortId: trimmed}
}

// InvalidShortIdError is returned by ValidateShortId for a shortId that
// is neither a bare slug/UUID nor the concept-prefixed form.
type InvalidShortIdError struct {
	ConceptName string
	ShortId     string
}

func (e *InvalidShortIdError) Error() string {
	qualified := "<concept>:<short>"
	if e.ConceptName != "" {
		qualified = e.ConceptName + ":<short>"
	}
	return "shortId " + quote(e.ShortId) +
		" must be a bare slug/UUID (no colons) or the concept-prefixed form (" +
		quote(qualified) + ", with no blank after the prefix); got something else"
}

func quote(s string) string { return "\"" + s + "\"" }

// IsValidShortId reports whether shortId satisfies ValidateShortId for
// the given concept (conceptName may be "" for a bare-id check).
func IsValidShortId(conceptName, shortId string) bool {
	return ValidateShortId(conceptName, shortId) == nil
}
