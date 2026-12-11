package memql

// Namespacing the FLAT construct kinds.
//
// A `concept` is namespaced by its identity, `v1:<ns>:<name>`, so two
// namespaces may declare an `item` and each resolves to its own. The flat
// kinds -- query, mutation, logic, spec, trait, shape, builtin, policy, seed --
// are namespaced too, by the file they are declared in.
//
// WHAT THAT BUYS, CONCRETELY. A product DSL bundle mounted at MEMQL_DSL_PATH
// may declare a flat-kind construct whose name a core construct already uses.
// Were it to share one namespace with the engine, the collision would be a
// load-time error the product could not resolve except by renaming its own
// construct.
// And namespacing is what makes aliasing (`use x.y.{ n as m }`) mean anything
// for these kinds: two same-named flat constructs can coexist, so there is
// something to alias between.
//
// # The key is (namespace, name), spelled `<namespace>.<name>`
//
// A dot, not a colon, and deliberately: a colon is the CONCEPT id separator, and
// a flat construct is not a concept. `catalog.listItems` reads as what it is
// -- the module path an author already writes in a `use` line.
//
// The namespace comes from the construct's ORIGIN through
// dslfs.NamespaceFromFilePath, which is the same function ambient concept
// resolution and canonical-id assembly use. One rule, three
// consumers: a construct's namespace, a concept's namespace, and the ambient
// scope are the same answer to the same question, so they cannot disagree.
//
// # Resolution is Go's, and so is the failure mode
//
// A reference resolves in this order, and stops at the first hit:
//
//	1. the referencing file's OWN namespace     -- same-package, no import
//	2. an explicit `use` import                 -- including an alias
//
// and nothing else. There is no global fallback, because a global fallback
// would be a flat namespace again. An unresolvable bare name is an error that
// NAMES THE IMPORT that would fix it -- the same shape the concept path uses,
// so an author meets one vocabulary rather than two.
//
// Go again: every reference is either same-package or qualified through an
// import, so there is no unqualified cross-package lookup to be ambiguous. That
// is why the engine's own call sites pass a QUALIFIED name: once two namespaces
// may both hold `listItems`, a bare lookup has no answer, and picking one would
// silently bind the wrong construct.

import (
	"strings"

	languageAst "github.com/MemQL/Engine/component/language/ast"
	"github.com/MemQL/Engine/core/dslfs"
)

// constructKeySeparator joins a namespace to a construct name.
//
// A DOT rather than a colon: colon is the concept-id separator and reusing it
// would make `catalog:listItems` look like a malformed concept id in every log
// line and error message. The dot is what an author already types in
// `use catalog.queries.{ listItems }`.
const constructKeySeparator = "."

// QualifyConstruct is the registry key for a construct.
//
// An EMPTY namespace yields the bare name unchanged, and that is load-bearing
// rather than a convenience: engine-internal constructs with no file origin
// (test fixtures, synthetic candidates, Go-registered builtins) must stay
// reachable. They occupy the unnamespaced key space, which nothing else can
// collide with because every file-loaded construct has a namespace.
func QualifyConstruct(namespace, name string) string {
	namespace = strings.TrimSpace(namespace)
	name = strings.TrimSpace(name)
	if namespace == "" {
		return name
	}
	return namespace + constructKeySeparator + name
}

// SplitConstructKey is QualifyConstruct's inverse.
//
// Splits at the LAST separator, because a namespace is a PATH and may itself
// contain dots in the `use` spelling of a nested one. The construct name never
// contains a dot -- the parser refuses it -- so the last separator is
// unambiguously the join.
func SplitConstructKey(key string) (namespace, name string) {
	key = strings.TrimSpace(key)
	if i := strings.LastIndex(key, constructKeySeparator); i >= 0 {
		return key[:i], key[i+1:]
	}
	return "", key
}

// ConstructNamespaceForOrigin is the namespace a construct loaded from `origin`
// belongs to.
//
// Delegates to the SAME function ambient concept resolution and canonical-id
// assembly use. A second definition of "which namespace is this file in" is
// the drift core/dslfs exists to prevent.
func ConstructNamespaceForOrigin(origin string) string {
	return dslfs.NamespaceFromFilePath(origin)
}

// ConstructScope is one file's view of the flat-kind name space: its own
// namespace, plus whatever its `use` lines brought in.
//
// Built once per file at load and carried on each construct, so RESOLUTION
// HAPPENS AT LOAD TIME. That placement is the whole design. At EXECUTION time a
// reference inside a compiled body is looked up with no file context anywhere
// near it -- `newFunctionValidator(fns.LookupIndex(), nil)` in engine.go -- so
// "which namespace is this reference in" can only be asked at load. Resolving
// at load and storing the qualified name makes the runtime lookup
// context-free, exactly as baking canonical concept ids in at load does.
type ConstructScope struct {
	// Namespace is the referencing file's own -- searched first, with no import.
	Namespace string
	// Imports maps a LOCAL name (the alias when there is one) to what it binds.
	Imports map[string]ImportBinding
}

// ImportBinding is what one imported local name resolves to.
//
// BOTH HALVES ARE NEEDED, and forgetting the second is a real bug rather than a
// tidiness point: `use probe.shapes.{ widgetFull as probeWidget }` binds the
// LOCAL name `probeWidget` to the construct `probe.widgetFull`. Carrying only
// the namespace would compose `probe.probeWidget` -- a key nothing registered --
// so every aliased reference would silently fail to resolve.
type ImportBinding struct {
	// Namespace the construct was imported from.
	Namespace string
	// SourceName is what the DECLARING namespace calls it, which is the half an
	// alias renames away from.
	SourceName string
}

// NewConstructScope builds a scope from a file's origin and its `use` lines.
//
// ALIASES ARE RESOLVED TO THEIR LOCAL NAME: `use probe.shapes.{ widget as
// probeWidget }` binds `probeWidget`, leaving a bare `widget` to mean this
// file's own.
func NewConstructScope(origin string, uses []*languageAst.UseDeclaration) ConstructScope {
	scope := ConstructScope{
		Namespace: ConstructNamespaceForOrigin(origin),
		Imports:   map[string]ImportBinding{},
	}
	for _, use := range uses {
		if use == nil {
			continue
		}
		ns := namespaceOfUsePath(use.Parts)
		if ns == "" {
			continue
		}
		for _, sourceName := range use.Names {
			local := sourceName
			if alias, ok := use.Aliases[sourceName]; ok && strings.TrimSpace(alias) != "" {
				local = alias
			}
			scope.Imports[local] = ImportBinding{Namespace: ns, SourceName: sourceName}
		}
	}
	return scope
}

// namespaceOfUsePath turns a dotted module path into a namespace.
//
// The LAST part is the construct FILE (`concepts`, `traits`, `queries`, ...) and
// everything before it is the namespace, slash-joined -- so `common.traits`
// yields "common" and `catalog.archive.archiveQueries` yields
// "catalog/archive". That mirrors the on-disk layout the path is a spelling
// of, which is what keeps a nested namespace importable at all.
func namespaceOfUsePath(parts []string) string {
	if len(parts) < 2 {
		return ""
	}
	segments := make([]string, 0, len(parts)-1)
	for _, part := range parts[:len(parts)-1] {
		if strings.TrimSpace(part) == "" {
			continue
		}
		segments = append(segments, part)
	}
	return strings.Join(segments, "/")
}

// Resolve turns a bare reference into a registry key.
//
// `exists` is supplied by the caller rather than the registry being reached
// directly, because the flat kinds live in several registries and the rule must
// be identical across all of them -- one function for every registry, rather
// than a copy per registry that drifts.
//
// The search order is the whole contract: OWN NAMESPACE, then imports. A name
// already carrying a separator is taken as fully qualified and checked as-is,
// so an author (or the engine) may always be explicit.
func (s ConstructScope) Resolve(bare string, exists func(key string) bool) (string, bool) {
	bare = strings.TrimSpace(bare)
	if bare == "" {
		return "", false
	}
	// Already qualified: verify rather than re-resolve.
	if strings.Contains(bare, constructKeySeparator) {
		return bare, exists(bare)
	}
	if s.Namespace != "" {
		if key := QualifyConstruct(s.Namespace, bare); exists(key) {
			return key, true
		}
	}
	if binding, ok := s.Imports[bare]; ok {
		// The SOURCE name under the imported namespace, not the local one: an
		// alias renames the reference, never the construct.
		if key := QualifyConstruct(binding.Namespace, binding.SourceName); exists(key) {
			return key, true
		}
	}
	// The unnamespaced space: engine-internal constructs with no file origin.
	if exists(bare) {
		return bare, true
	}
	return "", false
}
