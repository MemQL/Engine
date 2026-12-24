package memql

// unified_loader.go loads the concepts of the domain-first DSL tree: it
// extracts every concept declaration from each .memql file, assembles its
// canonical id, and registers it.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/annotations"
	languageAst "github.com/MemQL/Engine/component/language/ast"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// ConceptSkip is one concept the unified loader could not build and
// therefore did not register. It exists so a caller can gate on a
// dropped concept rather than having to scrape a log.
type ConceptSkip struct {
	File    string // origin path in the DSL tree
	Concept string // canonical id the concept would have had
	Err     error  // why the schema build failed
	// Refusal is set when the skip is about the TREE rather than one concept:
	// a domain whose language line the engine refuses. None of
	// that domain's concepts is built, Concept is empty, and the skip is the
	// very entry Init records on its load report, rendered the same way, so a
	// caller holding both (an offline pass) prints it once.
	Refusal *baseloader.Skip
}

// String leads with the CONSEQUENCE rather than the cause. The wrapped error
// already names the concept and the offending property; what it does not say,
// and what the author needs first, is that the whole concept is gone -- not
// the property. An id declared a second time has no such consequence: the first
// declaration is there.
func (s ConceptSkip) String() string {
	if s.Refusal != nil {
		return skipDiagnostic(*s.Refusal)
	}
	if s.declaresAgain() {
		return s.Err.Error()
	}
	return fmt.Sprintf("concept %q DROPPED, so every query, mutation and shape bound to it "+
		"will fail at runtime: %v", s.Concept, s.Err)
}

// ConceptSkipsHeading names what a list of concept skips holds, for the line
// a refused boot leads with. A domain whose language line the engine refuses, a
// malformed concept, one that does not say who reads and who writes its rows, one that
// shows the rows of accounts by rank, and one whose id is declared already are different
// things to fix, so the heading counts each: refused DOMAINS (one may carry two
// refusals) and CONCEPTS.
func ConceptSkipsHeading(skips []ConceptSkip) string {
	refusedDomains := map[string]bool{}
	malformed, unstated, shown, repeated := 0, 0, 0, 0
	for _, s := range skips {
		switch {
		case s.Refusal != nil:
			refusedDomains[s.Refusal.Name] = true
		case s.isUnstated():
			unstated++
		case s.showsAcrossAccounts():
			shown++
		case s.declaresAgain():
			repeated++
		default:
			malformed++
		}
	}
	var parts []string
	if len(refusedDomains) > 0 {
		parts = append(parts, fmt.Sprintf("%d domain(s) whose language line this engine will not read", len(refusedDomains)))
	}
	if malformed > 0 {
		parts = append(parts, fmt.Sprintf("%d malformed concept(s)", malformed))
	}
	if unstated > 0 {
		parts = append(parts, fmt.Sprintf("%d concept(s) without a whole rule about who reads and who writes their rows", unstated))
	}
	if shown > 0 {
		parts = append(parts, fmt.Sprintf("%d concept(s) that show the rows of one account to people of another", shown))
	}
	if repeated > 0 {
		parts = append(parts, fmt.Sprintf("%d concept(s) that declare an id a second time", repeated))
	}
	return strings.Join(parts, ", and ")
}

// LoadUnifiedConcepts loads every concept in the mounted tree and
// registers it. See LoadUnifiedConceptsWithSkips for the variant that
// also reports which concepts were dropped. A concept that does not say who
// reads and who writes its rows (rowauthz_stated.go), one that shows the rows of
// accounts by rank (rowauthz_across_accounts.go), and one whose id is declared
// already (one_declaration.go), are an error here, because a caller of this one has
// no list to find them in.
func LoadUnifiedConcepts(logger *slog.Logger) (int, error) {
	n, skips, err := LoadUnifiedConceptsWithSkips(logger)
	if err != nil {
		return n, err
	}
	return n, refusedForTheirRule(skips)
}

// refusedForTheirRule is the refusals of the concepts that are well formed and
// were not loaded, as one error, or nil.
func refusedForTheirRule(skips []ConceptSkip) error {
	var all []error
	for _, skip := range skips {
		if skip.isUnstated() || skip.showsAcrossAccounts() || skip.declaresAgain() {
			all = append(all, fmt.Errorf("%s: %w", skip.File, skip.Err))
		}
	}
	return errors.Join(all...)
}

// LoadUnifiedConceptsWithSkips walks the unified DSL tree at dsl.Tree(),
// finds every ConceptDecl in every file, assembles each concept's
// ID from its @version + @namespace + declaration name, and
// registers them in the supplied memoryNodes registry.
//
// Every binary loads every concept: there is no per-node filtering.
// Build tags gate runtime integrations; the DSL surface is uniform
// across all node types.
//
// Returns the number of concepts loaded + any errors accumulated
// across files. Concepts that fail to build are skipped so that one
// bad concept cannot stop a node booting -- but the skip is RETURNED
// as well as logged. A dropped concept takes every query,
// mutation and shape bound to it with it, and a caller that only sees
// a log line cannot gate on that: a lint that ran this code and discarded
// the answer would pass a bundle with a mistyped property, which then
// loses a concept at boot.
//
// Implementation note: instead of going through the full import loader
// (which runs the full struct-form rewriter chain and gets
// confused by multi-concept consolidated files), we use the
// concepts-only extractor (ExtractConceptDecls) which scans each
// file's source text for `concept ... { }` blocks and parses each
// in isolation. This bypasses the rewriter limitation and gives
// full concept coverage from the tree.
//
// LoadUnifiedConceptsWithSkips is LoadUnifiedConcepts plus the list of
// concepts that failed to parse or to build, that do not say who reads and
// who writes their rows, that show the rows of accounts by rank, or whose id is
// declared already. Boot refuses on any of them unless the operator sets
// MEMQL_DSL_ALLOW_SKIPS, and the offline passes turn each entry into a diagnostic.
func LoadUnifiedConceptsWithSkips(logger *slog.Logger) (int, []ConceptSkip, error) {
	concepts, skips, err := BuildUnifiedConcepts(logger, memqldsl.Tree())
	if err != nil {
		return 0, skips, err
	}

	// Merge into the global registry. MergeAll is additive, so
	// concepts already registered stay present.
	memoryNodes.MergeAll(concepts)

	if logger != nil {
		logger.Info("unified loader: registered concepts",
			"component", "memql.unifiedLoader",
			"count", len(concepts))
		warnUnstatedRules(logger, concepts)
	}

	return len(concepts), skips, nil
}

// BuildUnifiedConcepts is LoadUnifiedConceptsWithSkips without the
// registration: it builds every concept declared in the given tree and RETURNS
// them, touching no global state.
//
// The split exists because "validate a tree" and "install a tree" are
// different operations. An offline package analysis has to do the first over
// a tree that must never become the process's live schema, even for an
// instant -- so it builds into a registry of its own (memoryNodes.NewRegistry)
// and hands that to Init. Boot does both, in that order, through the wrapper
// above.
func BuildUnifiedConcepts(logger *slog.Logger, tree fs.FS) (map[string]*memoryNodes.Concept, []ConceptSkip, error) {
	concepts, _, skips, err := buildUnifiedConceptsWithOrigins(logger, tree)
	return concepts, skips, err
}

// buildUnifiedConceptsWithOrigins is BuildUnifiedConcepts that also says which
// file declared each concept it built: origins maps a built concept's canonical
// id to the tree-relative path of its declaration, and holds an entry for
// exactly the concepts in the returned map (one that failed to build is a skip,
// not an origin).
//
// Package analysis needs it to tell a candidate's concepts from the rest of the
// merged tree it validates over -- the engine's, and every other product
// installed on the node -- because the domains a package ships are the domains
// of the concepts ITS files declare, spelled exactly as the loader assembled
// them. Asking the loader, rather than re-deriving ids from namespace.pin files,
// is what makes a pin with no concept behind it ship nothing.
func buildUnifiedConceptsWithOrigins(logger *slog.Logger, tree fs.FS) (map[string]*memoryNodes.Concept, map[string]string, []ConceptSkip, error) {
	var skips []ConceptSkip
	paths, err := dslfs.WalkMemqlFiles(tree)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("walk unified DSL tree: %w", err)
	}

	// A domain whose language line the engine refuses contributes NO concept.
	// This runs before Init and before any concept reaches the
	// database, so it is the first gate a newer or undeclared tree meets: a
	// concept read under a language the engine does not speak is not a
	// concept it can vouch for. One skip per refusal, identical to the entry
	// Init records, so boot refuses here and the offline passes print it
	// once.
	lines, lineProblems := ResolveLanguageLines(tree)
	for _, p := range lineProblems {
		refusal := languageLineSkip(p)
		skips = append(skips, ConceptSkip{File: p.Source, Err: errors.New(p.Message), Refusal: &refusal})
		if logger != nil {
			logger.Warn("unified loader: skipping the concepts of a domain whose language line is refused",
				"component", "memql.unifiedLoader",
				"domain", p.Domain,
				"file", p.Source,
				"error", p.Message)
		}
	}

	// Pass 1: read + parse every concept file, cache its decls + `use`
	// imports, and build a global index dir -> { conceptName -> canonicalId }.
	// The index is what resolves @relationship targets written as
	// `use`-imported bare concept names: a target's canonical id
	// can carry a sub-namespace (e.g. `state` -> v1:catalog:item:state),
	// so it must be looked up from the target concept's own assembled id,
	// not derived from the import path.
	type conceptFile struct {
		path  string
		dir   string
		decls []*languageAst.ConceptDecl
		uses  []*languageParser.UseDeclaration
	}
	var files []conceptFile
	index := make(map[string]map[string]string)       // dir -> conceptName -> canonicalId
	declared := make(map[string][]conceptDeclaration) // canonicalId -> its declarations, in the order they are read

	for _, p := range paths {
		if line, ok := lines.For(p); ok && line.Refused {
			continue // skipped whole; its refusal is the skip recorded above
		}
		file, openErr := tree.Open(p)
		if openErr != nil {
			if logger != nil {
				logger.Warn("unified loader: skipping unreadable file",
					"component", "memql.unifiedLoader",
					"file", p,
					"error", openErr)
			}
			continue
		}
		raw, readErr := io.ReadAll(file)
		file.Close()
		if readErr != nil {
			continue
		}
		// Through the front end of the edition the file's domain declares,
		// like every other reader. A file the front end
		// refuses is left out -- its text is not the core grammar's -- and
		// engine Init refuses the tree naming it.
		raw, prepErr := lines.Prepare(p, raw)
		if prepErr != nil {
			if logger != nil {
				logger.Warn("unified loader: skipping a file its edition's front end refused",
					"component", "memql.unifiedLoader",
					"file", p,
					"error", prepErr)
			}
			continue
		}

		decls, unparsed := ExtractConceptDecls(string(raw))
		// A concept that does not parse is a skip, which strict boot refuses:
		// dropped here with nothing reported, a node would boot without it
		// and every construct bound to it would fail at run time naming an
		// import rather than the concept.
		for _, pe := range unparsed {
			skips = append(skips, ConceptSkip{File: p, Concept: pe.Name, Err: pe})
			if logger != nil {
				logger.Warn("unified loader: skipping a concept that does not parse",
					"component", "memql.unifiedLoader",
					"file", p,
					"concept", pe.Name,
					"error", pe)
			}
		}
		if len(decls) == 0 {
			continue
		}
		// Best-effort: a parse failure just yields no
		// imports and cross-namespace targets fall through to the warning.
		uses, _ := parsedUseDeclarations(string(raw))
		// The file's NAMESPACE is the whole directory path rather than its
		// first segment: a subdirectory is a different namespace, so
		// beta/sub/concepts.memql declares v1:beta/sub:widget.
		// Ambient resolution reads the same rule from the same function, which
		// is what keeps assembly and scope from disagreeing.
		dir := NamespaceFromFilePath(p)
		files = append(files, conceptFile{path: p, dir: dir, decls: decls, uses: uses})

		for _, decl := range decls {
			id, idErr := languageAst.AssembleConceptIdFromDeclInDir(decl, dir, namespacePin(tree, dir))
			if idErr != nil || id == "" {
				continue
			}
			if index[dir] == nil {
				index[dir] = make(map[string]string)
			}
			index[dir][decl.Name] = id
			declared[id] = append(declared[id], conceptDeclaration{file: p, decl: decl})
		}
	}

	// Pass 2: resolve relationship targets through the index, then build +
	// register each concept.
	concepts := make(map[string]*memoryNodes.Concept)
	origins := make(map[string]string)

	// Which declaration of an id is the one that counts (one_declaration.go).
	sourceOf := func(file string) memqldsl.Source { return memqldsl.SourceOf(tree, file) }
	standing := standingDeclarations(declared, sourceOf)
	var leftOut []*memoryNodes.Concept

	for _, cf := range files {
		for _, decl := range cf.decls {
			id, idErr := languageAst.AssembleConceptIdFromDeclInDir(decl, cf.dir, namespacePin(tree, cf.dir))
			idErr = conceptIdRefusal(decl, idErr)
			if idErr != nil {
				// The moved-file guard and malformed attributes
				// are load ERRORS, not warn-skips: a silently dropped or
				// mis-namespaced concept changes canonical ids, so boot
				// and every offline pass must fail loudly here.
				return nil, nil, skips, fmt.Errorf("%s: %w", cf.path, idErr)
			}

			resolveRelationshipTargets(decl, cf.dir, cf.uses, index, id, logger)

			concept, buildErr := memoryNodes.BuildConceptFromDecl(decl, id)
			if buildErr != nil {
				// Recorded as well as logged: this skip drops the WHOLE
				// concept, so every construct bound to it fails at runtime
				skips = append(skips, ConceptSkip{File: cf.path, Concept: id, Err: buildErr})
				if logger != nil {
					logger.Warn("unified loader: skipping concept that failed to build",
						"component", "memql.unifiedLoader",
						"file", cf.path,
						"concept", id,
						"error", buildErr)
				}
				continue
			}
			concept.DeclaredIn = cf.path

			// Nor is one whose id is declared already. A mounted bundle's is left
			// out and told, and a program's is refused.
			if stands := standing[id]; stands.decl != decl {
				if sourceOf(cf.path) == memqldsl.SourceRuntime {
					leftOut = append(leftOut, concept)
					continue
				}
				again := declaredTwice(id, stands, conceptDeclaration{file: cf.path, decl: decl}, namespacePin(tree, cf.dir))
				skips = append(skips, ConceptSkip{File: cf.path, Concept: id, Err: again})
				if logger != nil {
					logger.Warn("unified loader: skipping a concept whose id is declared already",
						"component", "memql.unifiedLoader",
						"file", cf.path,
						"concept", id,
						"error", again)
				}
				continue
			}

			// A concept that leaves unsaid who reads or who writes its rows, or shows
			// the rows of accounts by rank, is not loaded either, but for a mounted
			// bundle's (rowauthz_stated.go).
			if unstated := unstatedRule(concept); unstated != nil && sourceOf(cf.path) != memqldsl.SourceRuntime {
				skip := ConceptSkip{File: cf.path, Concept: id, Err: unstated}
				skips = append(skips, skip)
				if logger != nil {
					says := "unified loader: skipping a concept that does not say who reads and who writes its rows"
					if skip.showsAcrossAccounts() {
						says = "unified loader: skipping a concept that shows the rows of one account to people of another"
					}
					logger.Warn(says,
						"component", "memql.unifiedLoader",
						"file", cf.path,
						"concept", id,
						"error", unstated)
				}
				continue
			}

			concepts[id] = concept
			origins[id] = cf.path
		}
	}
	for _, left := range leftOut {
		if stands := concepts[left.Name]; stands != nil {
			stands.LeftOut = append(stands.LeftOut, left)
		}
	}
	warnLeftOut(logger, leftOut, standing, concepts)

	return concepts, origins, skips, nil
}

// conceptIdRefusal answers a failed concept-id assembly with the annotation
// registry when the registry refuses the concept's own annotations: the
// assembler reads @version and @namespace BEFORE the concept translator
// checks them, so `@version(1)` would otherwise be reported in the
// assembler's uncoded words rather than as an annotation_* refusal naming
// what to write. An id failure the registry has no complaint
// about -- a malformed semver, a moved file -- keeps its own error.
func conceptIdRefusal(decl *languageAst.ConceptDecl, err error) error {
	if err == nil {
		return nil
	}
	if ref := annotations.CheckAll(annotations.Concept, languageParser.AnnotationUses(decl.Attributes)); ref != nil {
		return fmt.Errorf("concept %q: %w", decl.Name, ref)
	}
	return err
}

// resolveRelationshipTargets rewrites every @relationship target that is
// written as a `use`-imported bare concept name into its canonical
// id, in place on the decl, BEFORE the concept is built. A target already in
// canonical form (contains ':') is left untouched -- the engine resolves both
// forms. An unresolved bare name is logged with a hint and left as
// written (engine bootstrap then warns that the target concept is unknown).
func resolveRelationshipTargets(
	decl *languageAst.ConceptDecl,
	dir string,
	uses []*languageParser.UseDeclaration,
	index map[string]map[string]string,
	conceptId string,
	logger *slog.Logger,
) {
	for i := range decl.Relationships {
		t := decl.Relationships[i].Target
		if t == "" || strings.Contains(t, ":") {
			continue
		}
		if resolved := resolveRelationshipTargetName(t, dir, uses, index); resolved != "" {
			decl.Relationships[i].Target = resolved
			continue
		}
		if logger != nil {
			logger.Warn("unified loader: unresolved @relationship target -- add a `use <ns>.concepts.{ "+t+" }` import",
				"component", "memql.unifiedLoader",
				"concept", conceptId,
				"target", t)
		}
	}
}

// resolveRelationshipTargetName resolves a bare concept name to its canonical
// id: first against the owning file's own concepts (same-namespace, no import
// needed), then through the file's `use <ns>.concepts.{ name }` imports
// (cross-namespace). Returns "" when neither resolves it.
func resolveRelationshipTargetName(
	name string,
	dir string,
	uses []*languageParser.UseDeclaration,
	index map[string]map[string]string,
) string {
	if m, ok := index[dir]; ok {
		if id, ok := m[name]; ok {
			return id
		}
	}
	for _, u := range uses {
		if u == nil || len(u.Parts) < 2 || u.Parts[1] != "concepts" {
			continue
		}
		imported := false
		for _, n := range u.Names {
			if n == name {
				imported = true
				break
			}
		}
		if !imported {
			continue
		}
		if m, ok := index[u.Parts[0]]; ok {
			if id, ok := m[name]; ok {
				return id
			}
		}
	}
	return ""
}

// Ensure the standard library + memql packages are referenced so go
// vet doesn't complain about unused imports if the loader is
// extended later.
var _ = fmt.Sprintf

// namespacePin reads the domain's one-line namespace.pin file -- the
// escape hatch declaring a DELIBERATE @namespace divergence from the
// directory (e.g. dsl/deployment pins "cluster", which keeps its ids).
// Returns "" when no pin exists. The pin file is not a .memql file, so
// every walker ignores it; go:embed all:<domain> and the runtime domain
// mounts both carry it.
func namespacePin(tree fs.FS, dir string) string {
	f, err := tree.Open(dir + "/namespace.pin")
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// skipDiagnostic is how the offline passes print one load-report skip. A
// ConceptSkip that stands for a tree-level refusal (a refused language line)
// prints through here too, which is what makes the concept-phase
// copy of a refusal and Init's copy one diagnostic rather than two.
func skipDiagnostic(s baseloader.Skip) string {
	return fmt.Sprintf("%s %q (%s): %s", s.Keyword, s.Name, s.Phase, s.Err)
}
