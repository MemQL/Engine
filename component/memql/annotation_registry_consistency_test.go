package memql

import (
	"errors"
	"strings"
	"testing/fstest"

	"github.com/MemQL/Engine/component/language/annotations"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// The registry (component/language/annotations) is the gate for every
// receiver only if every receiver's REAL gate reads it. Comparing two views of
// the same registry proves nothing about a gate: both sides alias one map.
//
// This file drives the gates themselves. For every placement of every receiver
// it builds the smallest construct that carries the placement's example and
// requires the real path to accept it -- the struct-form rewriter and the
// parser for a construct or a field list, and additionally the concept
// translator (memoryNodes.BuildConceptFromDecl) for a concept, its body and
// its fields. It then requires a wrong-form variant and an unknown name to be
// refused by that same path with the registry's code. A receiver whose gate
// stopped reading the registry fails here by name.

// isConceptReceiver reports whether r is gated by the concept translator.
func isConceptReceiver(r annotations.Receiver) bool {
	return r == annotations.Concept || r == annotations.ConceptBody || r == annotations.ConceptField
}

// runReceiverGate drives src through the receiver's real path: the rewriter
// and the parser, then -- for a concept receiver -- the concept translator.
func runReceiverGate(r annotations.Receiver, src string) error {
	normalised, err := languageParser.NormaliseAll(src)
	if err != nil {
		return err
	}
	file, err := languageParser.ParseFile(normalised)
	if err != nil {
		return err
	}
	if !isConceptReceiver(r) {
		return nil
	}
	declared := false
	for _, def := range file.Definitions {
		if _, ok := def.(*languageParser.ConceptDecl); ok {
			declared = true
		}
	}
	if !declared {
		return errors.New("fixture declared no concept")
	}
	// The PRODUCTION concept path, not a fixed id: BuildUnifiedConcepts reads
	// @version and @namespace to assemble the id before it builds the
	// concept, so an annotation it reads first must still be answered by the
	// registry.
	tree := fstest.MapFS{
		"catalog/concepts.memql": {Data: []byte(src)},
		"catalog/memql.toml":     languageLineFile(),
	}
	_, skips, err := BuildUnifiedConcepts(nil, tree)
	if err != nil {
		return err
	}
	if len(skips) > 0 {
		return skips[0].Err
	}
	return nil
}

// refusalCode returns the registry code an error carries, or "" when it
// carries none. The code must be both reachable as a *Refusal and the last
// bracketed word of the message, so neither a wrapper that drops the cause nor
// one that appends after the code passes.
func refusalCode(err error) string {
	var ref *annotations.Refusal
	if err == nil || !errors.As(err, &ref) {
		return ""
	}
	if !strings.HasSuffix(err.Error(), "["+ref.Code+"]") {
		return ""
	}
	return ref.Code
}
