package dsl

import (
	"sort"
	"strings"
	"sync"
)

// The disabled-pack set: the registered domains whose behaviour this process
// does not load. It is handed to this package once at boot, before the DSL
// loaders run (and by tests), so a change takes effect as each node restarts.
//
// A DISABLED PACK IS MOUNTED-INERT, NOT UNMOUNTED:
//
//   - Its tree stays registered (RegisterTree is init()-time and
//     unconditional), so the namespace stays owned and a colliding second
//     registration is refused exactly as when enabled. Disablement never
//     frees a namespace.
//   - Its CONCEPTS still load. Schemas are declarative and inert; keeping
//     them keeps cross-domain `use <pack>.concepts.{...}` imports and
//     @relationship targets resolving, and keeps rows written before the
//     flip browsable. That is why SkipsBehavioralLoad carves concepts.memql
//     out of the skip.
//   - Every BEHAVIORAL construct -- queries, mutations, builtins, logic,
//     automations, specs, shapes, seeds -- is skipped at load, so it is
//     absent from the registries rather than present and refusing.
//
// The skip is applied where behavioral loads read the tree: baseloader.ReadAll
// and the automations walker. Keeping the predicate here, next to Tree(), is
// what lets both agree without a dependency on the runtime package.

var (
	disabledPacksMu sync.RWMutex
	disabledPacks   = map[string]struct{}{}
)

// SetDisabledPackDomains replaces the process's disabled-pack set. Called
// at boot before the DSL loaders run, and by tests. Nil or empty means
// every pack is enabled, which is the default.
func SetDisabledPackDomains(domains []string) {
	next := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			continue
		}
		next[trimmed] = struct{}{}
	}
	disabledPacksMu.Lock()
	disabledPacks = next
	disabledPacksMu.Unlock()
}

// DisabledPackDomains returns the disabled-pack set, sorted, for
// reporting. Empty in the default all-enabled state.
func DisabledPackDomains() []string {
	disabledPacksMu.RLock()
	defer disabledPacksMu.RUnlock()
	out := make([]string, 0, len(disabledPacks))
	for d := range disabledPacks {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// PackDomainDisabled reports whether the domain is in the disabled set.
func PackDomainDisabled(domain string) bool {
	disabledPacksMu.RLock()
	defer disabledPacksMu.RUnlock()
	_, ok := disabledPacks[strings.TrimSpace(domain)]
	return ok
}

// SkipsBehavioralLoad reports whether a tree path belongs to a disabled
// pack's BEHAVIORAL surface and must therefore be invisible to the
// loaders. True for every file under a disabled domain EXCEPT its
// concepts.memql -- see the mounted-inert rationale in the file comment.
//
// The path is a merged-tree path ("mypack/mutations.memql"); the first
// segment is the domain. A concept declared outside concepts.memql in a
// disabled pack would be skipped with the rest of its file -- the
// per-construct layout makes that shape convention-violating already, and
// the loader convention (one construct kind per <kind>s.memql) is what
// this predicate keys on.
func SkipsBehavioralLoad(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}
	domain := trimmed
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		domain = trimmed[:idx]
	}
	if !PackDomainDisabled(domain) {
		return false
	}
	base := trimmed
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		base = trimmed[idx+1:]
	}
	return base != "concepts.memql"
}
