// Package dslgate holds the DSL CONTRACT gates -- the checks that must hold
// for any .memql tree the engine loads, wherever that tree came from: the
// embedded core tree, a domain registered with RegisterTree, or one mounted
// from MEMQL_DSL_PATH.
//
// # The split
//
// A CONTRACT gate protects something the engine's behaviour depends on:
// authorization scoping, an operator the engine still honours but authors must
// not write, the namespace that decides whether a filter compiles to a table
// column or a JSONB path. Those live here and run at LOAD time, so they cover
// every tree identically. One of them refuses a `,` inside parentheses in a
// filter, which the engine reads as OR: it turns an ownership conjunct into a
// disjunct, an authorization bypass.
//
// A HOUSE-STYLE gate protects consistency of authoring -- naming conventions,
// redundant annotations, longhand spellings with a canonical short form. Those
// do not belong here: refusing a boot over a convention would be a worse
// outcome than the convention drifting.
//
// # How load-time enforcement works
//
// The runtime calls ScanFiles ONCE, over the whole merged file set: the same
// []baseloader.RawFile the loaders register from. Every violation is recorded
// on the load report as a skip, so strict boot REFUSES rather than warns, with
// MEMQL_DSL_ALLOW_SKIPS as the operator break-glass -- the same mechanism a
// construct that fails to parse already goes through.
//
// # Why the entry point is FILES and not one file
//
// One gate cannot be expressed per file: whether a reference crosses a
// namespace boundary depends on where the referenced name is DECLARED, which
// one file cannot answer. The tree-level pass costs no second walk: the
// runtime already holds every file's bytes, so it is regex work over bytes
// already read.
//
// The rule that follows for a NEW gate: express it against ScanFiles. A gate
// that needs only one file's text still gets the whole set and may ignore the
// rest; a gate that needs the corpus has it.
//
// # One detector
//
// Every check of a rule delegates to the one implementation here rather than
// keeping its own copy. Two detectors drift, and the drift is reliably
// fail-open; one implementation cannot disagree with itself.
package dslgate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// Gate names the rule a violation broke. Stable strings: they appear in boot
// logs and in the strict-boot refusal.
type Gate string

const (
	// GateRetiredOperator -- a filter clause uses a retired operator form.
	GateRetiredOperator Gate = "retired-operator"
	// GateFilterRowIntrinsic -- a filter names a row intrinsic without `row.`.
	GateFilterRowIntrinsic Gate = "filter-row-intrinsic"
	// GateSortRowIntrinsic -- a sort key names a row intrinsic without `row.`.
	GateSortRowIntrinsic Gate = "sort-row-intrinsic"
	// GateUserScopeSelection -- a construct selects rows by a user-scope column
	// with no caller check, admin gate, @public or @serverOnly.
	GateUserScopeSelection Gate = "authz-user-scope"
	// GateAdminGateComposition -- an admin gate that a false value would not
	// zero the result set with.
	GateAdminGateComposition Gate = "authz-admin-gate"
	// GateCrossNamespaceImport is declared in imports.go, where the rule lives.
)

// Violation is one contract-gate failure, attributed as precisely as the gate
// can attribute it.
type Violation struct {
	Gate      Gate
	File      string // path within the scanned tree
	Line      int    // 1-based; 0 when the gate cannot place it
	Kind      string // construct keyword (query / mutation / seed), when known
	Construct string // construct name, when known
	Detail    string // operator-facing sentence, including the remedy
}

// String renders a violation for a log line or a test failure.
func (v Violation) String() string {
	loc := v.File
	if v.Line > 0 {
		loc = fmt.Sprintf("%s:%d", v.File, v.Line)
	}
	if v.Construct != "" {
		return fmt.Sprintf("%s [%s] %s %s: %s", loc, v.Gate, v.Kind, v.Construct, v.Detail)
	}
	return fmt.Sprintf("%s [%s] %s", loc, v.Gate, v.Detail)
}

// Options carries what the gates cannot read off the source text alone.
type Options struct {
	// ServerOnly reports whether the construct named by (file, name) carries a
	// real @serverOnly annotation. @serverOnly answers the same question
	// @public does from the other side: the construct is not
	// callable by a client at all, so a caller-scope filter is neither present
	// nor meaningful.
	//
	// It is an OPTION rather than a source-text scan on purpose. Deciding it
	// by regex is fail-OPEN: a line beginning `@serverOnly`
	// inside a multi-line annotation string, or inside a block comment opened
	// on an `@`-line, satisfies the regex, which EXEMPTS the construct here
	// while Function.ServerOnly stays false and nothing is enforced at
	// runtime. The engine passes its own loaded verdict; a caller with no
	// loader (a pure source scan) passes the same rule applied to a parse.
	//
	// nil means "no construct is @serverOnly", which is the fail-CLOSED
	// direction: a genuinely server-only construct is reported rather than
	// silently exempted. Callers that have the verdict should supply it.
	ServerOnly func(file, name string) bool

	// CoreDomain reports whether a top-level tree directory is one the engine
	// ships embedded -- a namespace whose files are sealed at build time.
	//
	// The cross-namespace-import gate needs it to tell two references apart
	// that read identically off the source: an author who forgot a `use`, and
	// the core tree calling a construct it documents as supplied by a domain
	// mounted at run time. The second cannot carry an import -- the engine does
	// not know that namespace exists -- so the gate exempts a CORE file's
	// reference to a name declared ONLY by a non-core domain, and nothing else.
	// Every other direction still needs its `use`: runtime -> core, runtime ->
	// runtime, core -> core.
	//
	// nil means "no domain is core", the fail-CLOSED direction: with no verdict
	// supplied every cross-namespace reference is reported. The engine passes
	// the embedded tree's own domain list; a scan over a single tree with no
	// runtime overlay has no late-bound reference to exempt and may leave it
	// nil.
	CoreDomain func(domain string) bool

	// BuiltinStepRefusal reports why builtin `name`, called from an automation
	// step with the literal argument text `args`, would be refused at parse --
	// or "" when it would be accepted. `known` is false for a name this build
	// resolves to no builtin, which is the fail-OPEN direction and the right
	// one: a mounted domain may call a builtin a bare-tree scan cannot see.
	//
	// It is a PREDICATE rather than the profile string because the verdict
	// belongs to parseMetaCommandArgs, and a copy of that rule living in the
	// gate would be a copy free to disagree with the runtime. The engine
	// supplies its own parser over its own registry entry.
	//
	// nil means the gate does not run. See builtin_step_args.go.
	BuiltinStepRefusal func(name, args string) (detail string, known bool)
}

func (o Options) serverOnly(file, name string) bool {
	if o.ServerOnly == nil {
		return false
	}
	return o.ServerOnly(file, name)
}

// coreNamespace reports whether a namespace (a directory path within the tree,
// as namespaceOf returns it) belongs to a core domain. A nested namespace --
// `orders/archive` -- is core when its top-level directory is, because that is
// the directory the embedded tree ships and the unit RegisterTree mounts.
func (o Options) coreNamespace(namespace string) bool {
	if o.CoreDomain == nil || namespace == "" {
		return false
	}
	domain := namespace
	if i := strings.IndexByte(domain, '/'); i >= 0 {
		domain = domain[:i]
	}
	return o.CoreDomain(domain)
}

// UserScopeSelectionExemptions records constructs that select rows by a
// user-scope column without a caller check, and are known-outstanding rather
// than accepted. Keyed "<file> <constructName>".
//
// An entry here is DEBT, not a blessing: it keeps the gate green for a finding
// already tracked elsewhere while still failing on anything new. Removing the
// entry is part of resolving the finding.
//
// It lives in this package rather than in the test so the load-time gate and
// the test-time gate cannot hold different tables -- an entry that silenced
// the test while the engine refused to boot would be a trap laid for the next
// author.
var UserScopeSelectionExemptions = map[string]string{
	// Empty: no construct is exempt.
}

// SourceFile is one .memql file's (path, content) pair, as the scan sees it.
// Path is relative to the tree root, because that is what namespaceOf reads a
// file's namespace from and what a violation is reported against.
//
// It duplicates baseloader.RawFile's shape rather than importing it, so the
// rules stay independent of the loader pipeline: a test, a tool and the
// engine all build this from whatever they hold.
type SourceFile struct {
	Path    string
	Content string
}

// ScanFiles runs every contract gate over a whole file set and returns the
// violations, ordered by file then line so boot logs and test output are
// deterministic.
//
// THIS IS THE ENTRY POINT BOOT USES, and taking the whole set rather than one
// file is what lets a tree-level rule refuse a boot. See the package
// comment.
//
// files must be the MERGED set -- embedded core domains plus every RegisterTree
// overlay, which is where MEMQL_DSL_PATH domains arrive -- so that one
// scan covers every source a node loads from. A partial set is not merely a
// weaker check for the cross-namespace gate: it is a WRONG one, because a
// reference whose declaration was not in the set reads as naming nothing and is
// silently passed over.
func ScanFiles(files []SourceFile, opts Options) []Violation {
	var out []Violation
	for _, f := range files {
		out = append(out, ScanSource(f.Path, f.Content, opts)...)
	}
	// The cross-namespace import gate is CORPUS-level, not per-file: whether a
	// reference crosses a boundary depends on where the referenced name is
	// declared, which one file cannot answer.
	out = append(out, scanCrossNamespaceImports(files, opts)...)
	// The sub-automation gate is corpus-level for the same reason and one more:
	// whether a callee resolves depends on what is declared ANYWHERE, and
	// resolving per file would make A-calls-B succeed or fail on directory
	// order.
	out = append(out, scanSubAutomationCalls(files)...)
	// The builtin-step gate is corpus-level because the profile that decides
	// the verdict is declared in builtins.memql and the call is written in
	// automations.memql -- two files, each well-formed alone.
	out = append(out, scanBuiltinStepArgs(files, opts)...)
	// A statement body's config reads and bare calls are corpus-level because
	// a bare call may name a spec or trait declared in any file.
	out = append(out, scanStatementBodies(files)...)

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Gate < out[j].Gate
	})
	return out
}

// ScanTree reads every .memql file in tree and delegates to ScanFiles.
//
// It is the convenience entry for a caller holding an fs.FS rather than the
// bytes -- tests and any offline tool. It performs the I/O and
// nothing else: the rules live behind ScanFiles, so this cannot become a second
// implementation that disagrees with the one boot runs.
func ScanTree(tree fs.FS, opts Options) ([]Violation, error) {
	if tree == nil {
		return nil, nil
	}
	paths, err := dslfs.WalkMemqlFiles(tree)
	if err != nil {
		return nil, fmt.Errorf("walking DSL tree: %w", err)
	}
	// The gates read the core grammar, so each file is read through the
	// front end of the edition its domain declares, exactly as
	// boot's pass over baseloader.ReadAll does: a domain whose language line
	// is refused is not scanned (boot reads none of it), and a file its front
	// end refuses is an error naming it.
	lines, _ := languageParser.ResolveLanguageLines(tree, memqldsl.EmbeddedTree{})
	files := make([]SourceFile, 0, len(paths))
	for _, p := range paths {
		f, openErr := tree.Open(p)
		if openErr != nil {
			return nil, fmt.Errorf("open %s: %w", p, openErr)
		}
		raw, readErr := io.ReadAll(f)
		f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", p, readErr)
		}
		prepared, prepErr := lines.Prepare(p, raw)
		if errors.Is(prepErr, languageParser.ErrLanguageLineRefused) {
			continue
		}
		if prepErr != nil {
			return nil, fmt.Errorf("%s: %w", p, prepErr)
		}
		files = append(files, SourceFile{Path: p, Content: string(prepared)})
	}
	return ScanFiles(files, opts), nil
}

// ScanSource runs every contract gate over one file's source.
func ScanSource(path, src string, opts Options) []Violation {
	var out []Violation
	out = append(out, scanRetiredOperators(path, src)...)
	out = append(out, scanRowIntrinsics(path, src)...)
	out = append(out, scanConstructAuthz(path, src, opts)...)
	// The duplicate-import gate is PER-FILE: whether one local name is bound
	// twice depends on that file's own `use` lines and nothing else. It rides
	// ScanSource rather than ScanFiles so a single-file caller gets the same
	// verdict boot does.
	out = append(out, scanDuplicateImportNames(path, src)...)
	// Per-file for the same reason: whether a statement opens with a
	// construct keyword is a fact about this file's text.
	out = append(out, scanUnknownConstructKeywords(path, src)...)
	// Per-file too: whether a declaration sits in a file its loader reads is
	// a fact about this file's path and text.
	out = append(out, scanConstructPlacement(path, src)...)
	// And whether a `use` line sits above the file's first construct.
	out = append(out, scanMisplacedUseLines(path, src)...)
	return out
}
