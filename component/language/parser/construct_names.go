package parser

import (
	"fmt"
	"strings"
)

// ConstructNames reads the value of an annotation key that lists constructs of
// the declaring concept's own domain: one or more bare names, separated by
// commas, each written once.
//
// Form only. Whether a construct of that name is loaded, and is of the right
// kind, is asked once every construct is in hand, by whoever acts on the list.
func ConstructNames(annotation, key, written string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for name := range strings.SplitSeq(written, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			return nil, fmt.Errorf("@%s: %s=%q names no construct in one of its places -- write one or more bare names separated by commas", annotation, key, written)
		case !isBareName(name):
			return nil, fmt.Errorf("@%s: %s=%q lists %q, which is not a bare construct name -- it names constructs of the concept's own domain, without a path or a call", annotation, key, written, name)
		case seen[name]:
			return nil, fmt.Errorf("@%s: %s=%q lists %q twice", annotation, key, written, name)
		}
		seen[name] = true
		names = append(names, name)
	}
	return names, nil
}

func isBareName(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}
