package memql

// A CONCEPT STAMPED AT BIRTH KEEPS ITS ROWS' OWNER THROUGH A TRANSFER.
//
// An app's concept can keep the owner each of its rows was created with,
// because the owner is part of what the row is: a row that holds one person's
// access acts as that person, and handed to anybody else it would let them act
// as the person who made it. A transfer of one person's rows to another (the
// identity integration's transferRowOwnership) moves none of such a concept's
// rows, even when it names the concept: its answer is that nothing moved.
//
// The engine names no app, so an app registers its own concepts here, from Go,
// in the init() that registers its DSL tree, as it registers their write
// guards. A write guard can refuse an owner change as well, but a transfer
// stops at the first row whose write is refused. A concept registered here is
// not written at all, and the transfer goes on.

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

var (
	ownersStampedAtBirthMu sync.RWMutex
	ownersStampedAtBirth   = map[string]string{}
)

// RegisterOwnerStampedAtBirth registers an app's concept, named as
// "v1:<domain>:<name>", whose rows keep the owner they were created with, and
// reason, a sentence saying why. Call it from the init() that registers the
// app's DSL tree. The engine's own concepts are not registered: the engine
// keeps their rules itself.
//
// It panics on a programming error, as RegisterWriteGuard does: a malformed
// name, a concept of the engine's own domains, an empty reason, or a concept
// registered twice.
func RegisterOwnerStampedAtBirth(concept, reason string) {
	if err := registerOwnerStampedAtBirth(concept, reason); err != nil {
		panic("memql.RegisterOwnerStampedAtBirth: " + err.Error())
	}
}

func registerOwnerStampedAtBirth(concept, reason string) error {
	name := strings.TrimSpace(concept)
	domain, ok := guardedConceptDomain(name)
	if !ok {
		return fmt.Errorf("%q is not a concept name of the form v1:<domain>:<name>", concept)
	}
	if memqldsl.IsCoreDomain(domain) {
		return fmt.Errorf("%s belongs to the engine's own domain %q; only an app's concepts are registered", name, domain)
	}
	why := strings.TrimSpace(reason)
	if why == "" {
		return fmt.Errorf("%s is registered with no reason", name)
	}
	ownersStampedAtBirthMu.Lock()
	defer ownersStampedAtBirthMu.Unlock()
	if _, taken := ownersStampedAtBirth[name]; taken {
		return fmt.Errorf("%s is already registered", name)
	}
	ownersStampedAtBirth[name] = why
	return nil
}

// UnregisterOwnerStampedAtBirth removes a concept's registration. Programs
// register once and keep it; this exists for tests, as UnregisterWriteGuard
// does.
func UnregisterOwnerStampedAtBirth(concept string) {
	ownersStampedAtBirthMu.Lock()
	defer ownersStampedAtBirthMu.Unlock()
	delete(ownersStampedAtBirth, strings.TrimSpace(concept))
}

// OwnerStampedAtBirth reports whether the rows of concept keep the owner they
// were created with, and the reason it was registered with.
func OwnerStampedAtBirth(concept string) (reason string, ok bool) {
	ownersStampedAtBirthMu.RLock()
	defer ownersStampedAtBirthMu.RUnlock()
	reason, ok = ownersStampedAtBirth[strings.TrimSpace(concept)]
	return reason, ok
}

// CheckOwnersStampedAtBirth reports every registered concept the registry did
// not load, as CheckWriteGuards does for guards: a misspelt registration keeps
// nothing, and a transfer would move the rows it was written to keep. A
// concept of a disabled pack is not loaded and has no rows to move.
func CheckOwnersStampedAtBirth(registry memorynodes.Registry) error {
	ownersStampedAtBirthMu.RLock()
	names := make([]string, 0, len(ownersStampedAtBirth))
	for name := range ownersStampedAtBirth {
		names = append(names, name)
	}
	ownersStampedAtBirthMu.RUnlock()
	sort.Strings(names)
	var missing []string
	for _, name := range names {
		domain, _ := guardedConceptDomain(name)
		if memqldsl.PackDomainDisabled(domain) {
			continue
		}
		if registry == nil {
			missing = append(missing, name)
			continue
		}
		if c, err := registry.Get(name); err != nil || c == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("concepts registered as keeping their rows' owner are not loaded: %s", strings.Join(missing, ", "))
	}
	return nil
}
