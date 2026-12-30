// Package dsl is the engine's DSL tree: the domains compiled into the engine,
// and the domains mounted beside them.
//
// Tree returns the merged view every loader walks. Each top-level directory of
// that view is one domain, from one of three places:
//
//   - the embedded tree, compiled in from this directory;
//   - a tree a Go package registers with RegisterTree from its init();
//   - a directory under MEMQL_DSL_PATH that carries its own memql.toml,
//     mounted at boot by MountRuntimeDomainsFromEnv.
//
// A domain the embedded tree ships is a core domain: no registration or mount
// can claim its name.
package dsl

import (
	"embed"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MemQL/Engine/core/dslfs"
)

// embedFS is the embedded tree. The embed line names memql.toml and the
// directory of every core domain, each with the all: prefix, which keeps
// _-prefixed files so the walker applies its soft-disable rule to them rather
// than the embed step dropping them.
//
// memql.toml is the one root file: the language line every core domain speaks
// (EmbeddedManifest below). It is not a domain, and every walker reads only
// .memql files, so nothing loads it but EmbeddedManifest.
//
//go:embed memql.toml all:accounts all:cluster all:common all:identity all:platform all:rbac
var embedFS embed.FS

// EmbeddedManifestPath is where the embedded tree's language line lives in the
// repository, and the name every message about it uses.
const EmbeddedManifestPath = "dsl/" + dslfs.ManifestFile

// embeddedManifest reads dsl/memql.toml once: it is compiled into the binary,
// so it can only change with a rebuild.
var embeddedManifest = sync.OnceValues(func() (dslfs.Manifest, error) {
	data, err := fs.ReadFile(embedFS, dslfs.ManifestFile)
	if err != nil {
		return dslfs.Manifest{}, fmt.Errorf("%s: %w", EmbeddedManifestPath, err)
	}
	m, err := dslfs.ParseManifest(data)
	if err != nil {
		return dslfs.Manifest{}, fmt.Errorf("%s: %w", EmbeddedManifestPath, err)
	}
	return m, nil
})

// EmbeddedManifest returns the language line of the embedded tree
// (dsl/memql.toml). The embedded tree is compiled in as one tree,
// so it declares its line once and every core domain speaks it; a domain
// mounted from anywhere else declares its own in <domain>/memql.toml, because
// a domain directory is the only thing a bundle, a package or a mount delivers.
// An error here is a build defect, and the loader refuses every core domain
// with it rather than guessing a line.
func EmbeddedManifest() (dslfs.Manifest, error) {
	return embeddedManifest()
}

// cachedCoreDomains is coreDomains as a set, built once: the embedded FS
// cannot change after the binary is built, and a resolver asks per domain.
var cachedCoreDomains = sync.OnceValue(func() map[string]bool {
	set := map[string]bool{}
	for _, d := range coreDomains() {
		set[d] = true
	}
	return set
})

// IsCoreDomain reports whether domain is one the embedded tree ships -- a
// core domain, which speaks the embedded language line and which no pack or
// mount can claim.
func IsCoreDomain(domain string) bool {
	return cachedCoreDomains()[domain]
}

// EmbeddedTree is the embedded tree as the language-line resolver sees it: it
// satisfies component/language/parser.CoreTree, so a loader in any module
// resolves a tree with parser.ResolveLanguageLines(tree, dsl.EmbeddedTree{})
// without this package importing the parser.
type EmbeddedTree struct{}

// IsCoreDomain is the package function IsCoreDomain.
func (EmbeddedTree) IsCoreDomain(domain string) bool { return IsCoreDomain(domain) }

// EmbeddedManifest is the package function EmbeddedManifest.
func (EmbeddedTree) EmbeddedManifest() (dslfs.Manifest, error) { return EmbeddedManifest() }

// EmbeddedManifestPath is the constant EmbeddedManifestPath.
func (EmbeddedTree) EmbeddedManifestPath() string { return EmbeddedManifestPath }

// pluginTrees holds the additional DSL subtrees registered by external
// Go modules via RegisterTree. Each entry maps a domain name (the
// top-level directory inside the merged tree -- e.g. "mypack") to
// the FS rooted at the domain's contents (the registering package's
// embed.FS holding its .memql files).
//
// Indexed by domain name; registration refuses duplicate ownership.
var (
	pluginTreesMu sync.RWMutex
	pluginTrees   = map[string]fs.FS{}
	// runtimeTrees marks the domains mounted at run time, as opposed to
	// the ones a compiled package registered.
	runtimeTrees = map[string]bool{}
)

// RegisterTree mounts an additional DSL subtree under `domain/` in
// the unified tree returned by Tree. Intended for use from the init()
// of the Go package that carries the domain:
//
//	//go:embed all:*.memql
//	var packFS embed.FS
//
//	func init() {
//	    memqldsl.RegisterTree("mypack", packFS)
//	}
//
// After registration, every DSL loader that walks dsl.Tree() sees
// the pack's files under `mypack/` alongside the embedded domains.
//
// Namespace ownership is validated at registration time: the domain
// must not be empty, must not contain a '/', must not collide with a
// core embedded domain, and must not collide with another pack's
// already-registered domain (see ValidatePackDomain). A collision is a
// FATAL programming error in the init() path -- RegisterTree panics
// (consistent with its other guards) so a pack that would shadow a core
// namespace or fight another pack for one fails loudly at startup
// instead of silently mis-binding.
//
// Panics on empty/slash/colliding domain or nil tree.
func RegisterTree(domain string, tree fs.FS) {
	registerTree(domain, tree, false)
}

func registerTree(domain string, tree fs.FS, runtime bool) {
	if tree == nil {
		panic("dsl.RegisterTree: tree must not be nil")
	}
	trimmed := strings.TrimSpace(domain)
	pluginTreesMu.Lock()
	defer pluginTreesMu.Unlock()
	if err := ValidatePackDomain(trimmed, coreDomains(), registeredPluginDomainsLocked()); err != nil {
		panic("dsl.RegisterTree: " + err.Error())
	}
	pluginTrees[trimmed] = tree
	runtimeTrees[trimmed] = runtime
}

// registerRuntimeTree mounts a runtime domain, or answers why it cannot.
//
// The runtime mount's registration: unlike RegisterTree, which a compiled
// pack's init() calls and which panics on a collision so a build defect fails
// loudly, a runtime domain is DSL a package shipped, and a name it cannot
// claim is a domain left out, never a node that does not start.
func registerRuntimeTree(domain string, tree fs.FS) error {
	if tree == nil {
		return fmt.Errorf("runtime domain %q has no tree", domain)
	}
	pluginTreesMu.Lock()
	defer pluginTreesMu.Unlock()
	if err := ValidatePackDomain(domain, coreDomains(), registeredPluginDomainsLocked()); err != nil {
		return err
	}
	pluginTrees[domain] = tree
	runtimeTrees[domain] = true
	return nil
}

// IsPackDomain reports whether a compiled package registered domain (RegisterTree): not one of
// the embedded tree, and not one that was mounted at run time.
func IsPackDomain(domain string) bool {
	pluginTreesMu.RLock()
	defer pluginTreesMu.RUnlock()
	return pluginTrees[domain] != nil && !runtimeTrees[domain]
}

// PackDomains is every such domain, sorted.
func PackDomains() []string {
	pluginTreesMu.RLock()
	defer pluginTreesMu.RUnlock()
	return slices.DeleteFunc(slices.Sorted(maps.Keys(pluginTrees)), func(domain string) bool { return runtimeTrees[domain] })
}

// UnregisterTree removes a previously registered plug-in domain from the
// unified tree. Production packs register once at init() and never
// unregister; this exists for test teardown (and registry symmetry): the
// fail-loud duplicate-domain guard in RegisterTree means a test can no
// longer re-register the same domain to "replace" a throwaway overlay, so
// it must remove it explicitly instead. No-op when the domain isn't
// registered. Only touches the plug-in registry -- core embedded domains
// don't live there and are never affected.
func UnregisterTree(domain string) {
	domain = strings.TrimSpace(domain)
	pluginTreesMu.Lock()
	defer pluginTreesMu.Unlock()
	delete(pluginTrees, domain)
	delete(runtimeTrees, domain)
}

// Tree returns an fs.FS rooted at the unified DSL tree. Each top-
// level entry under the FS is a domain folder: the embedded domains
// plus the ones registered with RegisterTree or mounted at boot.
//
// The returned FS is read-only and safe for concurrent use; the
// underlying layered view is rebuilt on every call to pick up any
// init()-time registrations that happened after the previous call
// (the registry is a global protected by a sync.RWMutex; this is
// fine -- init() registrations land before the first Tree() call
// in normal binary startup, but we don't lock in that ordering).
func Tree() fs.FS {
	pluginTreesMu.RLock()
	overlays := make(map[string]fs.FS, len(pluginTrees))
	runtime := make(map[string]bool, len(pluginTrees))
	for k, v := range pluginTrees {
		overlays[k] = v
		runtime[k] = runtimeTrees[k]
	}
	pluginTreesMu.RUnlock()
	if len(overlays) == 0 {
		// Fast path: nothing registered or mounted. The embedded tree
		// is the whole view, so skip the layered wrapper.
		return embedFS
	}
	return &layeredFS{base: embedFS, overlays: overlays, runtime: runtime}
}

// layeredFS overlays a set of named plugin trees onto a base FS.
// Plugin trees are mounted under `<domain>/`; lookups under that
// prefix delegate to the registered FS. Lookups elsewhere delegate
// to the base FS. Root-level directory listings merge base + every
// non-conflicting overlay's domain key.
//
// Conflicts (a plugin domain that collides with an embedded domain
// name) are fully shadowed: the embedded tree owns the domain
// outright, and the overlay's contents are unreachable. This keeps
// the core domains canonical and avoids a partial-merge
// shape where embedded files appear alongside plugin files under
// the same domain.
type layeredFS struct {
	base     fs.FS
	overlays map[string]fs.FS
	// runtime marks the overlays that are runtime domains (mounted from
	// MEMQL_DSL_PATH) rather than compiled packs. It is what SourceOf
	// answers from; see source.go.
	runtime map[string]bool
	// embeddedDomains caches the set of top-level directory names
	// in the base FS so the per-call shadowing check is O(1). Built
	// lazily on first use; immutable for the lifetime of the
	// layeredFS instance (Tree() builds a fresh one per call).
	embeddedDomainsOnce sync.Once
	embeddedDomains     map[string]struct{}
}

// embeddedHas reports whether the base FS has a top-level entry
// named domain (a "domain" in the loader's sense -- the first path
// segment under root). Used to decide whether an overlay's
// registration is shadowed.
func (l *layeredFS) embeddedHas(domain string) bool {
	l.embeddedDomainsOnce.Do(func() {
		entries, err := fs.ReadDir(l.base, ".")
		if err != nil {
			l.embeddedDomains = map[string]struct{}{}
			return
		}
		l.embeddedDomains = make(map[string]struct{}, len(entries))
		for _, e := range entries {
			l.embeddedDomains[e.Name()] = struct{}{}
		}
	})
	_, ok := l.embeddedDomains[domain]
	return ok
}

// overlayFor returns the overlay registered for domain, if one
// exists AND the base FS does not already own that domain. The
// "fully shadowed on conflict" rule lives here -- callers that go
// through this helper get the right answer without re-checking.
func (l *layeredFS) overlayFor(domain string) (fs.FS, bool) {
	if l.embeddedHas(domain) {
		return nil, false
	}
	overlay, ok := l.overlays[domain]
	return overlay, ok
}

// Open opens the named file. Path semantics match standard fs.FS:
// rooted, slash-separated, no leading slash, "." for the root.
func (l *layeredFS) Open(name string) (fs.File, error) {
	if name == "." || name == "" {
		return l.base.Open(".")
	}
	// Determine the path's first segment. If that segment is an
	// embedded domain, the embedded tree owns it -- delegate
	// straight to base (which will succeed for hits and return
	// fs.ErrNotExist for misses, both correct).
	prefix, rest := splitFirst(name)
	if l.embeddedHas(prefix) {
		return l.base.Open(name)
	}
	// First segment isn't an embedded domain. Try a plugin overlay
	// registered under that name.
	if overlay, ok := l.overlayFor(prefix); ok {
		target := rest
		if target == "" {
			target = "."
		}
		return overlay.Open(target)
	}
	// No embedded domain, no overlay -- not found.
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// ReadDir lists directory entries. At the root, the result merges
// embedded entries + a synthetic entry per registered non-shadowed
// plugin domain. Inside an overlay (or an embedded domain),
// delegates to the appropriate underlying FS.
func (l *layeredFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "." || name == "" {
		base, err := fs.ReadDir(l.base, ".")
		if err != nil {
			return nil, err
		}
		seen := map[string]struct{}{}
		out := make([]fs.DirEntry, 0, len(base)+len(l.overlays))
		for _, e := range base {
			seen[e.Name()] = struct{}{}
			out = append(out, e)
		}
		// Sort overlay names so the merged listing is deterministic;
		// loaders don't rely on order today but tests are easier to
		// pin when the result is stable.
		names := make([]string, 0, len(l.overlays))
		for k := range l.overlays {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if _, conflict := seen[k]; conflict {
				// Embedded domain shadows the overlay -- skip the
				// synthetic entry so a single name doesn't appear
				// twice in the listing.
				continue
			}
			out = append(out, syntheticDirEntry{name: k})
		}
		return out, nil
	}
	prefix, rest := splitFirst(name)
	if l.embeddedHas(prefix) {
		return fs.ReadDir(l.base, name)
	}
	if overlay, ok := l.overlayFor(prefix); ok {
		target := rest
		if target == "" {
			target = "."
		}
		return fs.ReadDir(overlay, target)
	}
	return fs.ReadDir(l.base, name)
}

// splitFirst returns the first path segment + the rest. "mypack"
// -> ("mypack", ""). "mypack/queries.memql" -> ("mypack",
// "queries.memql"). "mypack/nested/queries.memql" ->
// ("mypack", "nested/queries.memql").
func splitFirst(name string) (head, tail string) {
	idx := strings.IndexByte(name, '/')
	if idx < 0 {
		return name, ""
	}
	return name[:idx], name[idx+1:]
}

// syntheticDirEntry stands in for the directory entry of a mounted
// overlay at the root of the layered FS. Loaders only read .Name()
// + .IsDir() at the root level, so the minimum surface is enough.
// Info() returns a synthetic FileInfo that reports the entry as a
// directory; loaders that walk deeper hit the overlay directly via
// Open / ReadDir.
type syntheticDirEntry struct {
	name string
}

func (s syntheticDirEntry) Name() string {
	return s.name
}

func (s syntheticDirEntry) IsDir() bool {
	return true
}

func (s syntheticDirEntry) Type() fs.FileMode {
	return fs.ModeDir
}

func (s syntheticDirEntry) Info() (fs.FileInfo, error) {
	return syntheticFileInfo{name: s.name}, nil
}

// syntheticFileInfo is the minimal companion to syntheticDirEntry.
// Loaders that call Info() on the root-level overlay entries only
// read IsDir + Name + Mode; everything else returns zero-value
// safe defaults.
type syntheticFileInfo struct {
	name string
}

func (s syntheticFileInfo) Name() string       { return s.name }
func (s syntheticFileInfo) Size() int64        { return 0 }
func (s syntheticFileInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (s syntheticFileInfo) ModTime() time.Time { return time.Time{} }
func (s syntheticFileInfo) IsDir() bool        { return true }
func (s syntheticFileInfo) Sys() any           { return nil }
