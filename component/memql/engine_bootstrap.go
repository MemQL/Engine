package memql

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/deprecation"
	"github.com/MemQL/Engine/component/memql/baseloader"
	memqldsl "github.com/MemQL/Engine/dsl"
)

func (e *MemQLEngine) Init(concepts concept.Registry) error {
	return e.initFromTree(concepts, memqldsl.Tree(), true)
}

// initFromTree validates the same boot contracts against one explicit source.
// publish=false keeps candidate definitions and runtime bindings private.
func (e *MemQLEngine) initFromTree(concepts concept.Registry, tree fs.FS, publish bool) error {
	e.setConceptRelationships(nil)
	e.concepts = nil
	e.initialized = false
	e.functions = nil

	// Fresh structured load report for this Init pass. Every unified loader
	// below accumulates its skipped[] constructs into it; the uniqueness gate
	// folds in duplicates; the strict-boot check consults it before the tail
	// summary log. Rebuilt per Init so tests that re-Init never leak a stale
	// problem set.
	report := newLoadReport()
	e.loadReport = report

	// THE LANGUAGE LINE FIRST. Every domain declares the language
	// it is written in, and a domain the engine will not read -- no line, a
	// newer one, an edition it has no front end for -- is recorded here,
	// before any loader runs, so strict boot refuses the tree below and
	// MEMQL_DSL_ALLOW_SKIPS is the break-glass. The domain still parses, with
	// the engine's own edition, so one boot reports every problem it has.
	e.resolveLanguageLinesFromTree(tree, report)

	if concepts == nil {
		return fmt.Errorf("concept registry is required")
	}

	all := concepts.List()

	relationshipsByConcept, err := deriveConceptRegistryState(all)
	if err != nil {
		return err
	}
	e.setConceptRelationships(relationshipsByConcept)
	e.concepts = concepts

	if len(all) == 0 {
		e.initialized = true
		return nil
	}

	schemaIdx, err := buildSchemaIndex(concepts)
	if err != nil {
		return err
	}
	specRegistry, err := loadEmbeddedSpecs(e.Logger, schemaIdx)
	if err != nil {
		return err
	}
	e.setSchemaIndex(schemaIdx)
	e.specs = specRegistry

	// Load functions after specs (functions can reference specs)
	functionRegistry, err := loadEmbeddedFunctions(e.Logger, e.concepts)
	if err != nil {
		return err
	}
	e.functions = functionRegistry

	// Load functions from the unified domain-first tree
	// (dsl/<domain>/<entity>.memql) and upsert them into the same
	// registry.
	if _, _, ulErr := loadUnifiedFunctionsFromTree(tree, e.Logger, functionRegistry, e.concepts, report); ulErr != nil {
		e.Logger.Warn("unified function loader returned an error",
			"component", "memql.engine",
			"error", ulErr)
	}

	if err := e.initBuiltinExecutorHandlers(); err != nil {
		return err
	}

	// Load shape templates
	shapeRegistry, err := loadEmbeddedShapes(e.Logger, e.concepts)
	if err != nil {
		return err
	}
	e.shapes = shapeRegistry

	// Overlay shapes from the domain-first tree.
	if _, ulErr := loadUnifiedShapesFromTree(tree, e.Logger, shapeRegistry, report); ulErr != nil {
		e.Logger.Warn("unified shape loader returned an error; legacy covers gap",
			"component", "memql.engine", "error", ulErr)
	}

	// Compare every shape body against the concept it binds. The converter
	// has no registry, so without this pass a body could project a property
	// the concept does not declare and the only symptom would be a wire key
	// whose value is null. A violation is a strict-boot problem, not a Warn:
	// the shape is registered and every query bound to it silently returns
	// the wrong projection.
	// Runs BEFORE the default-projection expansion so the report describes
	// the AUTHORED state.
	for _, v := range validateShapeConceptBindings(shapeRegistry, e.concepts) {
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("shape does not agree with its bound concept",
				"component", "memql.engine",
				"shape", v.Shape,
				"origin", v.Origin,
				"detail", v.Detail)
		}
		report.AddSkip(baseloader.Skip{
			Component: "memql.shapeConceptValidator",
			Keyword:   "shape",
			Name:      v.Shape,
			File:      v.Origin,
			Phase:     "validate",
			Err:       v.Detail,
			Code:      v.Code,
		})
	}

	// Expand empty-body, signature-bound shapes into a
	// projection over every projectable (non-@internal) field of their
	// concept. Runs after both concepts and shapes are loaded so the
	// concept field list is available. Additive -- shapes with an
	// explicit body are untouched.
	expandDefaultShapeProjections(e.Logger, shapeRegistry, e.concepts)

	// Load specs + traits from the tree via the dedicated parser.
	// Specs / traits use the SpecRegistry; the unified function
	// loader does NOT handle them. Without this call the registry
	// stays empty + every executor lookup misses.
	if _, ulErr := loadUnifiedSpecsFromTree(tree, e.Logger, specRegistry, report); ulErr != nil {
		e.Logger.Warn("unified spec loader returned an error",
			"component", "memql.engine", "error", ulErr)
	}

	// Finalize every spec + trait now that concepts + shapes are loaded.
	// Resolves each spec's signature binding, rewrites the body's bare field
	// references to their underlying access form, and classifies row-spec vs
	// context-spec. A binding violation is a contract error -- surfaced loudly
	// rather than silently dropped.
	if rsErr := resolveSpecBindings(e.Logger, specRegistry, shapeRegistry, e.concepts); rsErr != nil {
		e.Logger.Warn("spec binding resolver reported violations",
			"component", "memql.engine", "error", rsErr)
	}

	// THE ONE LOWERING, at load.
	// Runs here -- the first point at which every spec's binding and kind are
	// resolved and every query is registered -- and before anything below
	// reads a spec body: every edition-2026 spec and trait body is lowered
	// into its Expr, every v1 query filter is lowered again with the spec
	// registry (the predicate kind check), every lowered tree is dry-compiled,
	// and every refine lambda is validated. Each failure is a strict-boot
	// problem on the report, so a pushdown expression that does not lower is
	// refused at boot, naming the node, the position and the nearest spelling,
	// instead of failing on a live call.
	for _, problem := range e.lowerAllPushdownPositions(report, specRegistry, shapeRegistry, functionRegistry) {
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("pushdown expression does not lower",
				"component", "memql.engine", "detail", problem.Error())
		}
	}

	// Overlay builtins from the tree (struct-form `builtin NAME { ... }`
	// blocks). Builtins are functions internally so they merge into the
	// FunctionRegistry.
	if _, ulErr := loadUnifiedBuiltinsFromTree(tree, e.Logger, functionRegistry, report); ulErr != nil {
		e.Logger.Warn("unified builtin loader returned an error; legacy covers gap",
			"component", "memql.engine", "error", ulErr)
	}

	// Load DSL-declared seeds. Walks every `seed NAME { ... }` block
	// across the DSL tree and registers compiled SeedDefinitions in the
	// SeedRegistry. The SeedMaterializer reads from this registry on
	// engine startup and on v1:identity:user create events to
	// materialize the seeded rows.
	seedRegistry := NewSeedRegistry()
	if _, slErr := loadUnifiedSeedsFromTree(tree, e.Logger, seedRegistry, report); slErr != nil {
		e.Logger.Warn("unified seed loader returned an error",
			"component", "memql.engine", "error", slErr)
	}
	// A seed whose signature concept no mounted domain declares has no row
	// to write, and would otherwise fail at materialization on every boot as
	// a log line. Refused here, with the code a query or a mutation whose
	// signature concept does not resolve carries.
	for _, v := range validateSeedConceptBindings(seedRegistry, e.concepts) {
		report.AddSkip(baseloader.SkipFor("memql.seedConceptValidator", "seed", v.Seed, v.File, "validate", v.Err))
	}
	e.seeds = seedRegistry
	e.seedMaterializer = NewSeedMaterializer(e, e.seeds)

	// Cross-registry CQS pass. Catches the cross-file violations the
	// per-file ValidateCQS in tryParseNewFunctionSyntax misses: a query in
	// file A calling a mutation in file B is rejected here, fail-loud at
	// engine startup rather than silently corrupting data when the call
	// site fires for the first time. No escape valve.
	if err := ValidateCQSAcrossRegistry(functionRegistry); err != nil {
		return err
	}

	// DSL dependency-tree validation: every structural reference (a
	// query's `shape` slot, a shape's `include`) must resolve to a
	// construct of the enclosing concept, or be an explicit
	// `concept.name` cross-concept reference. A violation is a hard
	// load-time error with an actionable fix message. No escape valve.
	if err := validateDependencyTree(tree); err != nil {
		return err
	}

	// In-memory-vs-SQL guardrail lint. Warn (never fail) when a logic body
	// runs a collection chain over an unfiltered full-concept query read --
	// that work belongs in a query `filter` / SQL pushdown, not an in-memory
	// scan. Mirrors the dead-logic lint's warning severity; load is
	// unaffected.
	// LookupIndex, not Snapshot: the lint resolves a logic body's
	// call target by the BARE name the author wrote (`functions[call.Name]`),
	// so a qualified-only map would make every call unresolvable and silence
	// the lint completely rather than failing loudly.
	warnInMemoryCollectionScans(e.Logger, functionRegistry.LookupIndex())

	// FLAT-KIND REFERENCE RESOLUTION. Runs here, after every
	// registry is populated, because load order across namespaces is not
	// defined -- a query in `catalog` may call a builtin in `common` that
	// loaded later, and resolving during load would make the answer depend on
	// file order. Second pass over a complete registry, like
	// resolveRelationshipTargets is for concepts.
	//
	// ZERO REWRITES IS THE EXPECTED RESULT on a tree with no cross-namespace
	// name collisions, and that is not a no-op: every reference already
	// resolves through the registry's bare-name floor. The pass becomes
	// load-bearing the moment a product DSL bundle declares a construct whose
	// name a core construct also uses -- which is the state construct
	// namespacing exists to make possible.
	if rewrites := resolveConstructReferences(
		functionRegistry, specRegistry, shapeRegistry, baseloader.ReadAllFrom(tree, e.Logger),
		// Logger is PROMOTED through the embedded *component.Component, so it
		// has to be guarded on the Component too -- a Component-less engine
		// panics on the promoted field.
	); rewrites > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Info("memql.constructReferences: qualified cross-namespace references",
			"component", "memql.constructReferences", "rewrites", rewrites)
	}

	// Load-time per-kind uniqueness gate, folded into the LoadReport. Two
	// authored constructs that land in the SAME runtime registry -- query /
	// mutation / logic / builtin -> FunctionRegistry, spec / trait ->
	// SpecRegistry, shapes / seeds / automations / actions -> their own --
	// with the same bare name silently overwrite one another by load order
	// (Upsert never checks; Add drops the loser). This walks the same merged
	// tree the loaders register from (embedded core + every RegisterTree'd
	// pack, each file once), so on a carrier node the check spans core + the
	// product pack. It is a strict-boot signal (below) alongside the skipped
	// constructs each loader recorded on the report.
	// One read of the merged tree serves both whole-tree source passes below.
	rawTree := baseloader.ReadAllFrom(tree, e.Logger)

	// DSL contract gates: authorization scoping, retired filter operators
	// the engine still honours, and the `row.` intrinsic namespace. A Go test
	// walking THIS repo's tree would leave a product DSL bundle mounted at
	// MEMQL_DSL_PATH unchecked, so they run here, over the same merged source
	// the loaders register from, and land on the report as strict-boot
	// problems. See contract_gates.go for which gates run here and which stay
	// as tests.
	if violations := recordContractGateProblems(report, rawTree, functionRegistry); len(violations) > 0 &&
		e.Component != nil && e.Logger != nil {
		for _, v := range violations {
			e.Logger.Error("DSL contract gate violation",
				"component", "memql.engine",
				"gate", string(v.Gate),
				"construct", v.Construct,
				"origin", v.File,
				"line", v.Line,
				"detail", v.Detail)
		}
	}

	// Deprecated language forms. Beside the contract gates
	// and over the same merged source: a use of a form still inside its
	// window loads, lands on the report as a WARNING naming its replacement
	// and the release it stops loading at (which a strict boot ignores), and
	// is counted; a use of a form whose window is spent is a strict-boot
	// problem, refused as the parser refuses it. The release is the one the
	// whole process decides at, so a load and a parse cannot disagree about
	// the same spelling. See deprecated_uses.go.
	var deprecationLogger *slog.Logger
	if e.Component != nil && e.Logger != nil {
		deprecationLogger = e.Logger
	}
	recordDeprecatedUsesWithMetrics(report, rawTree, deprecationLogger, deprecation.Current(), publish)

	// @requiresRank slug validation. A floor naming a role the ladder does
	// not know ranks 0, and a floor of 0 admits every caller -- so a typo
	// would read as a gate and be none. This is what makes the annotation
	// form checkable at LOAD, which is why it is an annotation rather than a
	// spec conjunct.
	//
	// Landed on the report as strict-boot problems, exactly like the
	// contract gates above, so a MEMQL_DSL_PATH product bundle is covered
	// by the same check this repo's own tree is.
	// context.Background(): Init carries none, and this read belongs to
	// the boot rather than to any request. On a FIRST boot the catalog is
	// being seeded by this very startup, so the ladder reads empty and
	// rankOf falls back to the engine's compiled base ladder -- which is
	// why every base rung validates on a fresh cluster, by the seed's slug
	// ("user", "viewer") or the user row's alias ("writer", "reader")
	// alike, and a custom-role floor is the case that needs a seeded
	// catalog.
	for _, problem := range e.validateRequiresRankSlugs(context.Background(), functionRegistry) {
		report.AddSkip(baseloader.Skip{
			Component: "memql.engine",
			Keyword:   "requiresRank",
			Name:      "requiresRank",
			Phase:     "contract-gate:requiresRank",
			Err:       problem.Error(),
			Code:      baseloader.RuleCode(problem),
		})
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("@requiresRank names an unknown role",
				"component", "memql.engine",
				"detail", problem.Error())
		}
	}

	// The capability half of the same load-time check.
	// A misspelled resource is a requirement no role can satisfy, which refuses
	// every caller and gates a surface into SILENCE rather than into a refusal
	// somebody reads -- so it refuses to load, with the vocabulary in the
	// message. Landed on the report as a strict-boot problem, exactly like its
	// rank sibling above, so a MEMQL_DSL_PATH product bundle is covered by the
	// same check this repo's own tree is.
	for _, problem := range e.validateRequiresCapabilitySlugs(context.Background(), functionRegistry) {
		report.AddSkip(baseloader.Skip{
			Component: "memql.engine",
			Keyword:   "requiresCapability",
			Name:      "requiresCapability",
			Phase:     "contract-gate:requiresCapability",
			Err:       problem.Error(),
		})
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("@requiresCapability names an unknown verb or resource",
				"component", "memql.engine",
				"detail", problem.Error())
		}
	}

	// The OTHER slug a declaration can name: an
	// `unowned="<role>"` floor. Same failure as a mistyped @requiresRank
	// and worse in one direction -- an unresolvable floor would admit
	// every caller to every cluster-owned row of the concept.
	for _, problem := range e.validateRowAuthzUnownedSlugs(context.Background()) {
		report.AddSkip(baseloader.Skip{
			Component: "memql.engine",
			Keyword:   "rowAuthz",
			Name:      "unowned",
			Phase:     "contract-gate:rowAuthzUnowned",
			Err:       problem.Error(),
		})
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("@rowAuthz(unowned=...) names an unknown role",
				"component", "memql.engine",
				"detail", problem.Error())
		}
	}

	// The mutations a server-written concept names as its writers, and those
	// over it that it does not name (server_written.go). Checked here because
	// the concept is parsed before any mutation is, and landed on the report as
	// strict-boot problems like the gates above, over the registries THIS Init
	// was handed.
	//
	// ONE EXCEPTION, for a bundle mounted from MEMQL_DSL_PATH: it was not built
	// with this engine, and a mutation of it that no client can call is refused
	// at every call whatever the load says. So the node starts, and says once
	// which ones they are.
	mountedWriters := e.reportUnlessMounted(report, tree, "serverWritten", "contract-gate:serverWritten", "@serverWritten and the mutations over its concept do not agree",
		append(writtenThroughProblems(all, functionRegistry), unstatedWriterProblems(all, functionRegistry)...))
	if len(mountedWriters) > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Warn("DSL mutations write a concept the server writes and do not say so: no client can call them",
			"component", "memql.engine",
			"count", len(mountedWriters),
			"mutations", strings.Join(mountedWriters, ", "),
			"hint", "mark each @serverOnly, or name it in the concept's @serverWritten(through=\"...\") if a client may call it")
	}

	// The mutations that store a row of an owned concept, and say neither whose it
	// is nor who may call them (owned_writers.go). On the report like the ones
	// above, with the same exception for a mounted bundle.
	mountedOwners := e.reportUnlessMounted(report, tree, "rowAuthz", "contract-gate:rowAuthzOwner", "a mutation over an owned concept does not say whose the row is",
		unstatedOwnerProblems(all, functionRegistry))
	if len(mountedOwners) > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Warn("DSL mutations of a mounted bundle store a row that belongs to somebody, and say neither whose it is nor who may call them",
			"component", "memql.engine",
			"count", len(mountedOwners),
			"mutations", strings.Join(mountedOwners, ", "),
			"hint", "whoever may write data can store a row in another person's name with one of these. In the folder of MEMQL_DSL_PATH, let each write its caller "+
				"into the field the concept's @rowAuthz(owner=) names (actor.userId), or give it @requiresRank above the lowest role, or @requiresCapability, or mark it @serverOnly")
	}

	// The gated queries over a concept of another tree (rowauthz_gated_queries.go).
	// On the report like the ones above, with the same exception for a mounted
	// bundle.
	mountedGates := e.reportUnlessMounted(report, tree, "rowAuthz", "contract-gate:rowAuthzGatedQueries", "a query states who may call it over a concept of another tree, which leaves its rows to its own",
		gatedElsewhereProblems(all, functionRegistry))
	if len(mountedGates) > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Warn("DSL queries of a mounted bundle say who may call them over a concept of another tree: each caller reads there what they read without the query, or nothing",
			"component", "memql.engine",
			"count", len(mountedGates),
			"queries", strings.Join(mountedGates, ", "),
			"hint", "@rowAuthz(gatedQueries) leaves the rows of a concept to the gated queries of its own tree. In the folder of MEMQL_DSL_PATH, call one of those, "+
				"or keep each query to its caller's own rows")
	}

	// The concepts and the queries that show the rows of one account to people of
	// another (rowauthz_across_accounts.go). On the report like the ones above, with
	// the same exception for a mounted bundle, and for a query of the program that a
	// right or a role of such a bundle opens.
	mountedAcross := e.reportUnlessMounted(report, tree, "rowAuthz", "contract-gate:rowAuthzAccounts", "the rows of one account are shown to people of another",
		e.shownAcrossAccounts(context.Background(), tree, all, functionRegistry))
	if len(mountedAcross) > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Warn("DSL declarations of a mounted bundle show the rows of one account to people of another",
			"component", "memql.engine",
			"count", len(mountedAcross),
			"shown", strings.Join(mountedAcross, ", "),
			"hint", "a role ranks the same in every account. In the folder of MEMQL_DSL_PATH, take rankVisible (with rankStrict and unowned=) or the lower role out of the @rowAuthz of a concept, "+
				"and write account=\"accountId\" beside owner=\"<field>\" for the people of a row's account, who change it too, "+
				"or rankFloor=\"admin\" for the administrators where no higher role stands there. "+
				"@serverWritten keeps the writing to the server, and @serverWritten(clusterOwner) to the owner of the instance. "+
				"Give a query about other people @requiresRank(\"admin\"), or keep it to its caller's own rows, or take the right from the role and leave it to the administrators or those above them. "+
				"A query that is listed in a file of seeds is opened by a right or a role that stands there: on this instance that role ranks below the administrators")
	}

	// `@belongsTo` across concepts (belongs_to.go). One concept's declaration
	// is checked where that concept is built; what is left needs every concept
	// at once -- the concept a `via` follows has to exist, has to be one whose
	// rows can have an account, and the chain has to end.
	//
	// Refused HERE rather than left to the write path because none of these
	// fails a write: a row whose `via` leads to a cluster-wide concept finds
	// nothing to follow, falls through to the call's account, and is filed
	// under the wrong one with no error anywhere, and a loop has no concept
	// where an account starts at all. Landed on the report as strict-boot
	// problems, like the gates above, so a MEMQL_DSL_PATH product bundle is
	// held to the same check this repo's own tree is.
	//
	// It reads `all`, the registry THIS Init was handed, and not the process's
	// default registry: a candidate validation (a deploy's analysis) builds its
	// concepts into a registry of its own, and judging the live one instead
	// would report the node's chains for the candidate's.
	//
	// ONE EXCEPTION, for the concepts of bundles mounted from MEMQL_DSL_PATH: where
	// one of them declares an id that has a declaration already, its own is left out
	// (one_declaration.go), and a concept that followed it may follow one without an
	// account now. The node starts, and says once which ones do.
	var unfollowed []string
	for _, problem := range belongsToProblems(all) {
		if c, err := concepts.Get(problem.concept); err == nil && followsWhatWasLeftOut(concepts, c) {
			unfollowed = append(unfollowed, c.Name+" in "+c.DeclaredIn)
			continue
		}
		report.AddSkip(baseloader.Skip{
			Component: "memql.engine",
			Keyword:   "belongsTo",
			Name:      "via",
			Phase:     "contract-gate:belongsTo",
			Err:       problem.err.Error(),
			Code:      problem.err.Code,
		})
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("@belongsTo via chain is not sound",
				"component", "memql.engine",
				"concept", problem.concept,
				"detail", problem.err.Error())
		}
	}
	if len(unfollowed) > 0 && e.Component != nil && e.Logger != nil {
		e.Logger.Warn("DSL concepts take their account from a concept that has none: a row of theirs gets the account of the call that writes it",
			"component", "memql.engine",
			"count", len(unfollowed),
			"concepts", strings.Join(unfollowed, ", "),
			"hint", "a folder of MEMQL_DSL_PATH declares what they follow with an account, under an id that is declared already, and that declaration is left out. "+
				"Follow a concept whose rows belong to an account, or declare @belongsTo(account)")
	}

	// The concepts that declared no `@belongsTo` at all, read through that
	// form's deprecation window (recordUndeclaredBelongsTo). Inside the window
	// -- and in every unstamped build -- NOT a problem and NOT on the report:
	// one WARN line, the gauge and the count under the rule, and
	// warnUndeclaredBelongsTo says why it is deliberately neither a skip nor a
	// report warning. Past the window, a release refuses each one as a coded
	// skip. The gauge and the count are the node's own, so only a publishing
	// load sets them; a candidate validation logs to whatever logger it was
	// handed.
	var belongsToLogger *slog.Logger
	if e.Component != nil && e.Logger != nil {
		belongsToLogger = e.Logger
	}
	recordUndeclaredBelongsTo(report, belongsToLogger, all, deprecation.Current(), publish)

	dups := DetectDuplicateConstructs(rawTree)
	report.SetDuplicates(dups)
	if e.Component != nil && e.Logger != nil && len(dups) > 0 {
		for _, d := range dups {
			e.Logger.Error("duplicate DSL construct registration (silent last-wins)",
				"component", "memql.engine",
				"group", d.Group,
				"name", d.Name,
				"origins", strings.Join(d.Origins, " | "),
				"count", len(d.Origins))
		}
		e.Logger.Error("DSL uniqueness gate: duplicate construct name(s) detected across core + packs",
			"component", "memql.engine",
			"duplicateCount", len(dups))
	}

	// Strict DSL boot. A skipped in-tree construct (any unified loader's
	// parse/register drop) or a same-registry duplicate means the embedded
	// core tree or a registered pack HALF-loaded. A half-loaded pack is
	// worse than one that fails: a multi-node cluster would boot green with
	// arbitrary construct subsets. Refuse to boot so the failure is loud +
	// uniform instead of silent + per-node. MEMQL_DSL_ALLOW_SKIPS is the
	// operator break-glass.
	if report.HasProblems() {
		if !DSLAllowSkips() {
			return fmt.Errorf("strict DSL boot refused: %d problem(s) loading the embedded tree + registered packs (%d skipped construct(s), %d duplicate(s)); set %s=1 to boot anyway (operator break-glass).\n%s",
				report.ProblemCount(), len(report.Skipped), len(report.Duplicates), AllowSkipsEnvVar, report.Detail())
		}
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error("MEMQL_DSL_ALLOW_SKIPS set: booting despite DSL load problems (operator break-glass)",
				"component", "memql.engine",
				"problems", report.ProblemCount(),
				"skipped", len(report.Skipped),
				"duplicates", len(report.Duplicates),
				"detail", report.Detail())
		}
	}

	// Log boot validation summary + the structured load-report summary
	// (one healthy line, or ERROR + per-problem detail on skips/dups).
	e.logBootValidationSummary(functionRegistry, shapeRegistry, specRegistry)
	report.logSummary(e.Logger)

	e.initialized = true

	return nil
}

// reportUnlessMounted puts each problem on the load report, and returns the constructs
// whose problem is not there, each with its file: those of a bundle mounted from
// MEMQL_DSL_PATH. It was not built with this engine, so the node starts with it, and
// the caller says once in the log which ones they are. The file says whose one is: a
// directory inside a bundle can be named like a domain of the engine's.
func (e *MemQLEngine) reportUnlessMounted(report *LoadReport, tree fs.FS, keyword, phase, says string, problems []constructProblem) []string {
	var mounted []string
	for _, problem := range problems {
		if problem.construct != "" && memqldsl.SourceOf(tree, problem.file) == memqldsl.SourceRuntime {
			mounted = append(mounted, problem.construct+" in "+problem.file)
			continue
		}
		report.AddSkip(baseloader.Skip{
			Component: "memql.engine",
			Keyword:   keyword,
			Name:      problem.concept,
			File:      problem.file,
			Phase:     phase,
			Err:       problem.err.Error(),
			Code:      problem.err.code,
		})
		if e.Component != nil && e.Logger != nil {
			e.Logger.Error(says,
				"component", "memql.engine",
				"concept", problem.concept,
				"detail", problem.err.Error())
		}
	}
	return mounted
}

// deriveConceptRegistryState is THE derivation the engine performs over a
// concept registry, and the only implementation of it.
//
// Holding onto the registry is the small half of what Init does with it. The
// large half is DERIVING state from it, and two structural invariants live
// entirely inside that derivation:
//
//   - Every `@relationship` is normalized, its target resolved against the
//     registry, its `field` checked against whichever side declares it (the
//     declaring concept for `outgoing`, the TARGET for `incoming`), and
//     duplicate / direction-conflicting edges refused. What
//     survives becomes e.relationships, which drives id canonicalization on the
//     write path, (concept, id) resolution on the filter path, and traversal.
//   - The node-type invariants on the `type` column: a `collection` must declare
//     a `contains` edge, a `reference` must declare `alias` or `equals`, and
//     `contains` is legal only on a collection.
//
// It is a function rather than inline code in Init because a concept can
// arrive AFTER boot, merged into the live registry of a running engine. A
// concept merged into the registry and nothing else would write rows
// perfectly well while contributing no relationships and passing no node-type
// check -- both invariants above would simply not exist for it, silently: not
// a missing edge, but ids persisting non-canonical and lookups quietly
// returning nothing. Re-deriving over the WHOLE registry on such an add is
// cheap (adds are rare) and, more to the point, is the SAME code -- two
// implementations of one rule drift apart.
//
// It MUTATES the concepts it walks, in place: trimmed Name, defaulted +
// lower-cased NodeType, and normalized Relationships are written back onto each
// *Concept (that write-back is what makes `concepts()` metadata report
// canonical values).
//
// IDEMPOTENCY IS LOAD-BEARING, in two senses:
//
//  1. It must produce identical VALUES on a second pass, because an add
//     derives over the candidate set BEFORE merging it -- which is what
//     leaves the live registry untouched when a candidate is refused, there
//     being no remove on MemoryRegistry to roll back with. The first pass
//     writes a derived `fieldSource`, so normalizeRelationshipDefinition
//     refuses only one that contradicts the derivation. See the comment at
//     that refusal.
//
//  2. It must perform no redundant WRITES on a second pass, because on an
//     add the concepts it walks are LIVE: request goroutines read
//     Concept.Relationships directly for id canonicalization (partition_context.go)
//     and filter-side resolution (executor_filter.go). Re-writing a slice element
//     with the value it already holds is still a concurrent write, and a data
//     race for being one. Hence the guarded assignments below: an
//     already-derived concept is READ and not touched, so the only concept this
//     writes to during an add is the candidate, which no reader can reach
//     until it is merged.
//
// Anything added here MUST satisfy both.
func deriveConceptRegistryState(all []*concept.Concept) (map[string][]RelationshipDefinition, error) {
	conceptNames := make(map[string]struct{}, len(all))
	conceptsByName := make(map[string]*concept.Concept, len(all))
	relationshipsByConcept := make(map[string][]RelationshipDefinition, len(all))

	for _, c := range all {
		if c == nil {
			return nil, fmt.Errorf("concept registry contains nil concept entry")
		}

		name := strings.TrimSpace(c.Name)
		if name == "" {
			return nil, fmt.Errorf("concept registry contains a concept with empty name")
		}

		if _, exists := conceptNames[name]; exists {
			return nil, fmt.Errorf("concept registry contains duplicate concept %q", name)
		}

		// Guarded: see "no redundant WRITES" above. Same for NodeType and each
		// relationship element below.
		if c.Name != name {
			c.Name = name
		}
		conceptNames[name] = struct{}{}
		conceptsByName[name] = c
		relationshipsByConcept[name] = nil
	}

	duplicateTracker := make(map[string]map[string]map[string]struct{})
	reverseTracker := make(map[string]relationshipEdge)

	for _, c := range all {
		name := c.Name
		if len(c.Relationships) == 0 {
			continue
		}

		for idx := range c.Relationships {
			normalized, err := normalizeRelationshipDefinition(c.Relationships[idx])
			if err != nil {
				return nil, fmt.Errorf("concept %q relationship[%d]: %w", name, idx, err)
			}

			if _, ok := conceptNames[normalized.TargetConcept]; !ok {
				// Every binary loads every concept, so no target lives on
				// another node type: a missing target means a typo or a
				// missing `use` import.
				//
				// Skipping would not be a missing edge, it would be silent
				// data corruption: the relationship drives id canonicalization
				// on both the write path and the filter path, so no
				// relationship means ids persist non-canonical and (concept,
				// id) lookups quietly return nothing, with no error anywhere.
				return nil, fmt.Errorf(
					"concept %q relationship[%d] on field %q: target %q is not a registered concept.%s",
					name, idx, normalized.Field, normalized.TargetConcept,
					suggestRelationshipTarget(normalized.TargetConcept, conceptNames),
				)
			}

			if err := checkRelationshipFieldDeclared(normalized, c, conceptsByName[normalized.TargetConcept]); err != nil {
				return nil, fmt.Errorf("concept %q relationship[%d]: %w", name, idx, err)
			}

			if err := checkDuplicateRelationship(duplicateTracker, name, normalized); err != nil {
				return nil, err
			}

			if err := checkRelationshipDirection(reverseTracker, name, normalized); err != nil {
				return nil, err
			}

			if c.Relationships[idx] != normalized {
				c.Relationships[idx] = normalized
			}
			relationshipsByConcept[name] = append(relationshipsByConcept[name], normalized)
		}
	}

	for _, c := range all {
		nodeType := strings.ToLower(strings.TrimSpace(c.NodeType))
		if nodeType == "" {
			nodeType = concept.NodeTypeObject
		}

		switch nodeType {
		case concept.NodeTypeObject, concept.NodeTypeCollection, concept.NodeTypeReference:
		default:
			return nil, fmt.Errorf("concept %q has invalid node type %q", c.Name, c.NodeType)
		}

		if c.NodeType != nodeType {
			c.NodeType = nodeType
		}

		defs := relationshipsByConcept[c.Name]

		if nodeType == concept.NodeTypeReference && !hasRelationshipOfType(defs, relationshipTypeAlias, relationshipTypeEquals) {
			return nil, fmt.Errorf("reference concept %q must declare alias or equals relationship", c.Name)
		}

		if nodeType == concept.NodeTypeCollection && !hasRelationshipOfType(defs, relationshipTypeContains) {
			return nil, fmt.Errorf("collection concept %q must declare contains relationship", c.Name)
		}

		for _, def := range defs {
			switch def.Type {
			case relationshipTypeContains:
				if nodeType != concept.NodeTypeCollection {
					return nil, fmt.Errorf("concept %q must be type collection to define contains relationships", c.Name)
				}
			}
		}
	}

	return relationshipsByConcept, nil
}

// suggestRelationshipTarget returns a trailing hint naming likely intended
// targets for an unresolvable one, or "" when nothing is close enough.
//
// The author who hits this error may be working in a product repo mounted at
// MEMQL_DSL_PATH and cannot read this engine's source, so the message has to do
// the work that reading the code would otherwise do for them.
func suggestRelationshipTarget(target string, registered map[string]struct{}) string {
	target = strings.TrimSpace(target)
	if target == "" || len(registered) == 0 {
		return ""
	}

	// A bare name (no colons) is almost always a missing `use` import rather
	// than a typo -- the resolver leaves it unrewritten when it cannot map it.
	// Say so plainly instead of guessing at spelling.
	if !strings.Contains(target, ":") {
		return fmt.Sprintf(
			" %q is a bare name that resolved to nothing -- add a file-top import: use <ns>.concepts.{ %s }",
			target, target)
	}

	// Otherwise look for near neighbours. The threshold scales with the name's
	// length so a short id does not match half the registry.
	limit := 3
	if n := len(target) / 5; n < limit {
		limit = n
	}
	if limit < 1 {
		limit = 1
	}

	var close []string
	for name := range registered {
		if d := levenshtein(target, name); d <= limit {
			close = append(close, name)
		}
	}
	if len(close) == 0 {
		return ""
	}

	sort.Strings(close)
	if len(close) > 3 {
		close = close[:3]
	}
	return fmt.Sprintf(" Did you mean %s?", strings.Join(quoteAll(close), " or "))
}

func quoteAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strconv.Quote(v)
	}
	return out
}

// levenshtein is the standard edit distance, used only to build a
// did-you-mean hint on an already-failing load. Registry-sized inputs, so the
// two-row form is plenty.
func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	ar, br := []rune(a), []rune(b)
	// The extra boundary cell and distance increments must fit in int.
	if len(ar) >= math.MaxInt || len(br) >= math.MaxInt {
		return math.MaxInt
	}
	prev := make([]int, len(br)+1)
	curr := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		curr[0] = i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, min(curr[j-1]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(br)]
}

// checkRelationshipFieldDeclared verifies that a relationship's `field` names a
// field the owning concept actually declares.
//
// WHICH concept owns the field depends on DIRECTION, and getting that wrong is
// the whole subtlety here:
//
//   - outgoing: the foreign key lives on the declaring row, so `field` is a
//     field of the declaring concept.
//   - incoming: the foreign key lives on the FAR side, so `field` is a field of
//     the TARGET concept. For example `hub` declares field="hubId" where
//     hubId is a field of `spoke`. A naive
//     "must be declared here" rule makes every incoming relationship illegal.
//
// There is no third case: normalizeRelationshipDefinition runs first and
// refuses any other direction.
//
// Matching is EXACT, not case-insensitive. The write path and the traversal
// path already look the field up by exact key, so a case-mismatched field
// canonicalized on filter and not on write -- an edge that half-works, which is
// worse than one that plainly does not.
func checkRelationshipFieldDeclared(def RelationshipDefinition, declaring, target *concept.Concept) error {
	// A table/metadata field source names a row intrinsic rather than a payload
	// field (only createdBy may do this), so there is no schema entry to match.
	if def.FieldSource == concept.FieldSourceTable {
		return nil
	}

	// Two directions, so this is a choice rather than a switch with a silent
	// default: a default branch returning nil would skip the check for any
	// direction nobody had reasoned about.
	owner := declaring
	if def.Direction == relationshipDirectionIncoming {
		owner = target
	}
	if owner == nil {
		// Target unresolvable; the earlier target check already reports that
		// with a better message than anything available here.
		return nil
	}

	// @relationship binds TOP-LEVEL fields. A dotted path names a leaf inside
	// one, so the root segment is what has to exist.
	root := def.Field
	if dot := strings.Index(root, "."); dot >= 0 {
		root = root[:dot]
	}

	declared := owner.DeclaredFields()
	if owner == target {
		// A mounted folder's edge may name a field only a declaration of the target
		// that was left out has (one_declaration.go).
		declared = fieldsKnownIn(target, declaring.DeclaredIn)
	}
	for _, name := range declared {
		if name == root {
			return nil
		}
	}

	where := "the concept"
	if def.Direction == relationshipDirectionIncoming {
		where = fmt.Sprintf("its target %q", owner.Name)
	}
	return fmt.Errorf(
		"field %q is not declared on %s.%s",
		def.Field, where, suggestRelationshipField(root, declared))
}

// suggestRelationshipField mirrors suggestRelationshipTarget for field names:
// a typo is the common case, so name the near neighbour instead of leaving the
// author to diff two spellings by eye.
func suggestRelationshipField(field string, declared []string) string {
	if field == "" || len(declared) == 0 {
		return ""
	}

	limit := 2
	if len(field) <= 4 {
		limit = 1
	}

	var close []string
	for _, name := range declared {
		if levenshtein(field, name) <= limit {
			close = append(close, name)
		}
	}
	if len(close) == 0 {
		return ""
	}
	if len(close) > 3 {
		close = close[:3]
	}
	return fmt.Sprintf(" Did you mean %s?", strings.Join(quoteAll(close), " or "))
}
