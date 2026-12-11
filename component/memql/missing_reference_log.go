package memql

import (
	"log/slog"
	"sort"
	"strings"
	"sync"
)

// missing_reference_log.go -- how loudly fetchNodesByIds reports a referenced
// id that resolves to no row.
//
// ONCE PER KIND OF REFERENCE, NOT ONCE PER MISSING ID. A traversal
// follows a relationship field to the ids it names and skips the ones no row
// answers. That is normal on its own -- a row deleted since, or a reference to
// something that was never written -- and a WARN per id would be noise. But
// the line finds real defects: a field declared as a reference to a concept
// that only ever holds a blob:// object reference makes every traversal over
// it look up an id no row could have.
// So the first missing id of each referenced concept this process meets is
// INFO, naming it, and later ones of the same concept are DEBUG: a declaration
// that never resolves still gets named, and a stray deleted row costs no line.
// A restart names each concept again. Test: missing_reference_log_test.go.

// missingReferenceKindsMax bounds how many referenced concepts the process
// remembers having named; past it the memory starts over.
const missingReferenceKindsMax = 256

var missingReferenceKinds = struct {
	sync.Mutex
	seen map[string]bool
}{seen: map[string]bool{}}

// missingReferenceKind names what a missing id was expected to be: the
// relationship's target concepts when the traversal said, else the concept
// prefix of a canonical id, else the id's scheme (blob://, https://).
func missingReferenceKind(id string, allowed map[string]struct{}) string {
	if len(allowed) > 0 {
		kinds := make([]string, 0, len(allowed))
		for k := range allowed {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		return strings.Join(kinds, ",")
	}
	if scheme, _, ok := strings.Cut(id, "://"); ok {
		return scheme + "://"
	}
	if parts := strings.SplitN(id, ":", 4); len(parts) == 4 {
		return strings.Join(parts[:3], ":")
	}
	return ""
}

// missingReferenceLevel is INFO the first time this process meets a missing
// reference of kind, and DEBUG after.
func missingReferenceLevel(kind string) slog.Level {
	missingReferenceKinds.Lock()
	defer missingReferenceKinds.Unlock()
	if missingReferenceKinds.seen[kind] {
		return slog.LevelDebug
	}
	if len(missingReferenceKinds.seen) >= missingReferenceKindsMax {
		missingReferenceKinds.seen = map[string]bool{}
	}
	missingReferenceKinds.seen[kind] = true
	return slog.LevelInfo
}
