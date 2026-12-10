package dslgate

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// imports.go -- the cross-namespace import gate.
//
// # What `use` means
//
// `use` has two jobs:
//
//	kind        registry                     does `use` affect resolution?
//	concept     namespaced, v1:<ns>:<name>   YES -- it is the disambiguator
//	the others  flat, keyed by bare name     NO  -- resolves without it
//
// For the flat kinds the import would be documentation that nothing checks: a
// cross-domain reference to `statusIsActive` (a trait another domain declares)
// resolves with NO import at all. This gate makes the import a contract: a
// cross-namespace reference must be imported, for every kind, with
// same-namespace ambient as the uniform exception. The import block is the
// file's dependency list rather than a comment about it.
//
// # What this gate does NOT do
//
// It does not resolve. It reports a reference that names a construct another
// namespace declares with no import naming it, which is the contract; binding
// stays where binding lives. And it is deliberately CONSERVATIVE about what
// counts as a reference -- see the report() switch below -- because a false
// positive here refuses a boot.
//
// # Where it is enforced
//
// AT BOOT, over the merged corpus, like every other contract gate: a domain
// mounted from MEMQL_DSL_PATH is checked exactly as the embedded tree is. The
// entry point is dslgate.ScanFiles and the rule reads the whole corpus. Do not
// re-express it against one file to make it cheaper: pass 1 fails OPEN on a
// partial corpus, because a name whose declaration is missing reads as
// declared nowhere and is passed over silently.

// GateCrossNamespaceImport -- a construct references another namespace's
// construct with no `use` naming it.
const GateCrossNamespaceImport Gate = "cross-namespace-import"

// flatKinds are the kinds whose registries are keyed by bare name. They
// are the kinds this gate is FOR: concepts already enforce their own imports
// through signature resolution, and reporting them here would double-report a
// refusal the resolver states better.
var flatKinds = map[string]bool{
	"query": true, "mutation": true, "logic": true, "spec": true,
	"trait": true, "shape": true, "builtin": true, "seed": true,
}

// declLineRe matches a TOP-LEVEL construct declaration. Unindented on purpose:
// `^\s*` also matches a concept FIELD, and a field named like a construct kind
// -- `seed enum("daily", ...)` -- would then register a bogus declaration
// named `enum`, after which a call-shaped `enum(` anywhere reads as a
// cross-namespace reference.
//
// The declaration ends at `{`, `(` or `=`. The `=` is edition 2026's brace-less
// predicate: `spec order isX = row => ...` and `trait isY =
// row => ...` carry no brace at all, and without it every spec and trait is
// declared nowhere -- after which pass 1 has no namespace for them and every
// cross-namespace use of one is silently passed over. A predicate's USE is a
// call, `isX(row)`, which callRe reads.
var declLineRe = regexp.MustCompile(`(?m)^(query|mutation|logic|spec|trait|shape|builtin|seed|concept|automation|action|capability)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\s*[{(=]`)

var useLineRe = regexp.MustCompile(`(?m)^\s*use\s+([a-zA-Z0-9_.]+)\.\{([^}]*)\}`)

// callRe matches a call, excluding an ANNOTATION (`@enum(...)`) and a member
// call (`x.y(...)`) -- neither names a construct.
var callRe = regexp.MustCompile(`(^|[^@\w.])([a-z][A-Za-z0-9_]*)\s*\(`)

var shapeClauseRe = regexp.MustCompile(`(?m)^\s*shape\s+([a-z][A-Za-z0-9_]*)\s*$`)

var lineCommentRe = regexp.MustCompile(`(?m)//.*$`)
var stringLitRe = regexp.MustCompile(`"(\\.|[^"\\])*"`)

// codeOnly strips string literals and then comments, so neither prose nor a
// quoted example can be read as a reference.
//
// ORDER IS LOad-BEARING, and getting it backwards is a real defect rather than
// a style point: stripping comments FIRST removes a `//` that lives inside a
// string -- a URL in a @description -- which eats that string's closing quote
// and desynchronises every string match after it in the file, so a sentence in
// a description reads as a call to the builtin it describes.
func codeOnly(src string) string {
	return lineCommentRe.ReplaceAllString(stringLitRe.ReplaceAllString(src, `""`), "")
}

// namespaceOf is a file's namespace: its containing directory within the tree.
//
// EACH DIRECTORY IS A NAMESPACE, including a nested one -- orders/archive/ is
// `orders/archive`, not `orders`. A file under orders/archive/ imports a
// concept of its PARENT directory with `use orders.concepts.{ order }`, an
// import that would be redundant if the subdirectory were part of the same
// namespace.
func namespaceOf(file string) string {
	dir := path.Dir(file)
	if dir == "." || dir == "/" {
		return ""
	}
	return dir
}

type declaredAt struct {
	kind      string
	namespace string
	file      string
}

// useFor is the import that brings name into scope: the dotted path of the
// file that declares it, which is what a `use` path names. A kind is not a
// file name -- queries live in queries.memql and logic in logic.memql -- so
// the file is read, not derived.
func useFor(d declaredAt, name string) string {
	stem := strings.TrimSuffix(path.Base(d.file), ".memql")
	return fmt.Sprintf("use %s.%s.{ %s }", strings.ReplaceAll(d.namespace, "/", "."), stem, name)
}

// scanCrossNamespaceImports is a CORPUS-level gate: whether a reference crosses
// a namespace boundary cannot be answered from one file, because it depends on
// where the referenced name is declared.
//
// It takes the file set rather than an fs.FS, and that is what puts it on the
// boot path: the runtime already holds every file's bytes --
// baseloader.ReadAll read them for the loaders -- so expressing the gate
// against those bytes costs no walk and no open. Reading the tree itself is
// ScanTree's job, one layer up.
//
// A CORE file's reference to a name declared ONLY by a runtime domain is not
// reported: it is the late-binding seam the engine documents, and
// the core file cannot carry the import the remedy would spell. opts.CoreDomain
// is the verdict on which directories are core; nil reports everything.
//
// PASS 1 IS WHY THE WHOLE SET IS REQUIRED. A reference is a violation only when
// some file DECLARES the name in another namespace; a name declared in a file
// the caller did not supply reads as declared nowhere, and report() returns on
// `!known`. So a partial set fails OPEN, silently. ScanFiles' doc says this to
// its callers; it is repeated here because this is the function whose logic
// depends on it.
func scanCrossNamespaceImports(files []SourceFile, opts Options) []Violation {
	// What each file declares, imports and references is read off its text
	// once per process (source_facts.go); only the join below -- which
	// namespace declares what, and the core-domain verdict -- is per scan.
	paths := make([]string, 0, len(files))
	facts := make(map[string]*sourceFacts, len(files))
	for _, f := range files {
		paths = append(paths, f.Path)
		facts[f.Path] = factsOf(f.Content)
	}

	// Pass 1: where each construct name is declared. The duplicate detector
	// means a flat name cannot legitimately be declared twice, so first
	// wins and a duplicate is that gate's problem rather than this one's. A
	// two-identifier signature (`query <Concept> <name>`) declares its second
	// identifier (declFact.name).
	declared := map[string]declaredAt{}
	for _, p := range paths {
		for _, d := range facts[p].declarations() {
			if _, seen := declared[d.name]; !seen {
				declared[d.name] = declaredAt{kind: d.kind, namespace: namespaceOf(p), file: p}
			}
		}
	}

	var out []Violation
	for _, p := range paths {
		ns := namespaceOf(p)

		imported := map[string]bool{}
		for _, u := range facts[p].useLines() {
			for _, n := range strings.Split(u.names, ",") {
				n = strings.TrimSpace(n)
				// `<source> as <local>`: the SOURCE name is what authorizes the
				// reference. Both spellings are accepted here --
				// the gate asks whether the dependency is declared, not which
				// name it was bound to.
				if i := strings.Index(n, " as "); i >= 0 {
					local := strings.TrimSpace(n[i+4:])
					n = strings.TrimSpace(n[:i])
					if local != "" {
						imported[local] = true
					}
				}
				if n != "" {
					imported[n] = true
				}
			}
		}
		declaredHere := map[string]bool{}
		for _, d := range facts[p].declarations() {
			declaredHere[d.name] = true
		}

		reported := map[string]bool{}
		report := func(name string) {
			d, known := declared[name]
			switch {
			case !known, !flatKinds[d.kind], d.namespace == ns, declaredHere[name], imported[name], reported[name]:
				return
			case opts.coreNamespace(ns) && !opts.coreNamespace(d.namespace):
				// THE LATE-BINDING SEAM. A sealed core file is calling a
				// name that only a runtime domain declares. The `use` the
				// gate would ask for has to be written into the core file,
				// which cannot name a namespace it does not know exists; so
				// on the merged tree every conforming mounted domain would
				// trip this gate and strict boot would refuse the node.
				// Exempting exactly this direction keeps the seam open and
				// every other direction checked.
				return
			}
			reported[name] = true
			out = append(out, Violation{
				Gate: GateCrossNamespaceImport,
				File: p,
				Kind: d.kind,
				Detail: fmt.Sprintf("references %s %q, which namespace %q declares, with no import naming it -- add `%s`",
					d.kind, name, d.namespace, useFor(d, name)),
			})
		}

		// The calls, then the `shape` clauses (sourceFacts.references).
		for _, name := range facts[p].references() {
			report(name)
		}
	}
	return out
}
