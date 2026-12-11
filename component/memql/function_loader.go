package memql

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/compiler"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// loadEmbeddedFunctions returns an empty registry. Engine bootstrap calls it
// first; the unified loaders (loadUnifiedFunctionsFromTree in
// unified_functions_loader.go, loadUnifiedBuiltinsFromTree in
// unified_kinds_loader.go) then fill it from dsl/<domain>/*.memql.
func loadEmbeddedFunctions(logger *slog.Logger, registry memoryNodes.Registry) (*FunctionRegistry, error) {
	_ = logger
	_ = registry
	return newFunctionRegistry(), nil
}

// withRewriteCause augments a parse failure with the struct-form rewrite
// error that produced the un-normalised source, when there is one. The
// parser rejects an un-rewritten struct construct with a generic
// "unexpected token <keyword>" that hides the real cause (e.g. a retired
// `insert <Concept> { ... }` named-write form). The rewrite error names the
// exact construct and the fix, so callers (and the unifiedFunctionLoader's
// skip-slice warning) see why the slice failed rather than a misleading
// token complaint.
//
// A refusal the rewrite placed at the author's clause is the
// failure itself: the parse error only says the parser met the construct
// unlowered, and would lead the report with the construct's header.
func withRewriteCause(parseErr, rewriteErr error) error {
	if rewriteErr == nil {
		return parseErr
	}
	var placed *languageParser.PositionedRewriteError
	if errors.As(rewriteErr, &placed) {
		return rewriteErr
	}
	return fmt.Errorf("%w (struct-form rewrite failed: %v)", parseErr, rewriteErr)
}

func tryParseFunctionSliceInNamespace(expectedName, expectedKind, content, origin string, registry memoryNodes.Registry, line, bodyOffset int, declaredNamespace string) (*Function, error) {
	// What the author wrote, placed in the file when the slice's line is
	// known: the positions the lexer reports below come from here.
	authored := content
	if line > 0 && bodyOffset >= 0 && bodyOffset <= len(content) {
		authored = content[:bodyOffset] + languageParser.AnchorSource(content[bodyOffset:], line)
	}

	// Author-facing refusal: reject the procedural form
	// `func (Receiver) name(ctx any) ...` before any rewriting runs. The
	// internal IR is procedural (the rewriter below synthesises it from
	// struct form), but no .memql author may write that shape directly.
	// The compiler test fixtures that consume procedural source bypass
	// this loader entirely.
	//
	// This refusal, the signature concepts and the struct-form rewrite below
	// read nothing but the slice's text, so they are read once per process per
	// text (function_slice_text_memo.go); the refusals are placed against this
	// call's authored text.
	text := sliceTextFactsOf(content)
	if text.legacyForm != nil {
		return nil, fmt.Errorf("%s: %w", origin, languageParser.PositionRewriteError(authored, text.legacyForm))
	}

	// Snapshot the signature-bound concepts BEFORE NormaliseAll
	// rewrites the struct form to procedural -- once the rewrite runs
	// the `<kind> <Concept> <name> {` shape is gone and the regex
	// in extractAllSignatureConceptNames has nothing to match.
	signatureConcepts := text.signatureConcepts

	// Apply every struct-form rewriter here: the parser below reads only
	// the procedural shape. A per-stage rewrite error leaves `content` as
	// the un-normalised struct form, which then fails the parser below with
	// a cryptic "unexpected token <keyword>" -- the rewrite error is the
	// ACTUAL cause (e.g. a retired `insert <Concept> { ... }` named-write
	// form). Keep it and attach it to the parse failure so the real reason
	// surfaces instead of being swallowed.
	var rewriteErr error
	if text.rewriteErr == nil {
		content = text.normalised
	} else {
		// Placed at the author's clause, in the file when the slice was
		// anchored to it.
		rewriteErr = languageParser.PositionRewriteError(authored, text.rewriteErr)
	}

	// Keep the pre-translation source for the declared-usage validator.
	// The validator scans `@use*(...)` annotation targets + args fields
	// against `\b<name>\.` references in the body, which would already be
	// translated to `payload.` if we ran it on the post-translation source.
	rawSourceForUsage := content

	// Concept-namespace path translation. A function bound via the
	// canonical signature form (`mutation <Concept> <name>`) writes
	// payload references in the `<Concept>.X` form (e.g. `item.name`).
	// Translate every occurrence of `\b<name>\.` to `payload.` BEFORE
	// the parser sees the source, so downstream evaluator code keeps
	// reading rows under its existing `payload.X` accessor without
	// any AST-level changes. Translation is naive `\b<name>\.`
	// replacement -- it intentionally rewrites `<name>.` occurrences
	// in comments / docstrings too (comments don't affect parsing).
	// The signature concepts were captured from the PRE-rewrite
	// source above; we apply the translation against the post-rewrite
	// content here.
	//
	// NOT for a query with an edition-2026 lambda. The
	// translation is textual, and a v1 filter names every row read through
	// its parameter -- `row => row.<concept>.x == 1` would become
	// `row.payload.x`, and a parameter the author named after the concept
	// (`registration => registration.revoked`) would become a read of an
	// undefined `payload`. A query never needs the translation in the first
	// place: its filter reads payload fields bare or through the parameter
	// (v1), and the conformance gate refuses `<concept>.<field>` in a filter.
	// `=>` appears in a query only as a v1 lambda: a bare-field filter
	// refuses lambdas, and collection-method lambdas live in logic bodies.
	v1Query := strings.Contains(content, "func (Query)") && strings.Contains(content, "=>")
	for _, name := range signatureConcepts {
		if v1Query {
			break
		}
		content = translateSignatureConceptPathsToPayload(content, name)
	}

	// Resolve the typed foreign-concept form
	// `canonicalId(x, <importedConceptName>)` to the canonical-id string form
	// against the file's `use ...concepts.{ ... }` imports + the registry. The
	// quoted string form passes through unchanged (additive).
	//
	// BOTH arguments are the ASSEMBLY directory's, not the last path segment's.
	// The ambient rule admits an id this domain could have
	// declared, which means it has to be handed the same directory
	// AssembleConceptIdFromDeclInDir was -- the file's namespace, as
	// unified_loader.go derives it -- plus that directory's namespace.pin.
	//
	// Passing DomainFromFilePath's LAST segment here is a WIDENING, not merely
	// a miss: for catalog/items/probe.memql it would admit any id whose
	// namespace is `items`, which is a foreign domain's namespace that assembly
	// for this file can never emit -- a cross-namespace bind with no import, on
	// the path that derives row ids. The same-domain scope the last segment
	// describes is a different question, and this is not it.
	if resolved, cerr := NewConceptResolver(registry).ResolveCanonicalIdConceptRefsInNamespace(
		content, NamespaceFromFilePath(origin), declaredNamespace); cerr != nil {
		return nil, fmt.Errorf("%s: %w", origin, cerr)
	} else {
		content = resolved
	}

	// Try parsing with the full parser. The text lexed carries the author's
	// positions (languageParser.PositionLowering), marked after every text
	// transform above so none of them reads a marker: a refusal names the
	// author's line and column, not the lowered text's. content itself stays
	// unmarked for the text-reading validators below.
	// Keyed by both texts (function_slice_text_memo.go): content is read
	// AFTER the registry-dependent resolution above, so a registry that
	// resolves this slice differently is a different key.
	lexed := positionLoweringOf(authored, content)
	lexer := languageParser.NewLexer(lexed)
	tokens, err := lexer.Tokenize()
	if err != nil {
		return nil, withRewriteCause(err, rewriteErr)
	}

	p := languageParser.NewParser(tokens)
	p.SetDocComments(lexer.DocComments())
	ast, err := p.Parse()
	if err != nil {
		return nil, withRewriteCause(err, rewriteErr)
	}

	// Check if we got a File with definitions
	file, ok := ast.(*languageParser.File)
	if !ok {
		return nil, fmt.Errorf("expected File, got %T", ast)
	}

	if len(file.Definitions) == 0 {
		return nil, fmt.Errorf("no definitions found")
	}

	// Resolve symbolic concept references. Trigger when EITHER a
	// file-top `use` directive OR a signature-bound concept is
	// present -- the resolver handles both.
	if registry != nil && (len(file.Uses) > 0 || len(signatureConcepts) > 0) {
		version := VersionFromFilePath(origin)
		if version == "" {
			version = "v1" // default
		}
		resolver := NewConceptResolver(registry)
		// BOTH arguments are the ASSEMBLY directory's, for the same reason the
		// canonicalId call above passes them. This is the site that REWRITES
		// THE AST: the symbol table it builds sets a mutation's write target and
		// a query's `concept ==` filter. Handing it DomainFromFilePath's LAST
		// segment is a widening, not a near miss -- for
		// catalog/items/probe.memql the hint becomes `items`, so a signature
		// `mutation widget ...` binds a foreign `v1:items:widget` with no
		// import, on the path that derives row ids, while assembly for that
		// same file can only ever emit `v1:catalog/items:*`.
		if err := resolver.ResolveFileWithSignatureConceptsInDomain(
			file, version, signatureConcepts,
			NamespaceFromFilePath(origin), declaredNamespace,
		); err != nil {
			return nil, fmt.Errorf("concept resolution: %w", err)
		}
	}

	// Set BoundConcept from the resolved use declaration OR the
	// canonical construct-signature concept (`mutation <Concept>
	// <name> { ... }`). The resulting fully-qualified concept ID is
	// the implicit binding for bare `concept` in query expressions
	// and argument-less `insert()` calls. Exactly one binding source
	// is permitted; the concept-resolver guards against collisions.
	var boundConcept string
	// The single-use fallbacks below serve the procedural
	// single-construct layout, where the file's one import IS the concept
	// binding. They must never fire for a construct whose binding lives in
	// its SIGNATURE: a file of signature-bound queries with a single
	// (cross-domain) use line would otherwise bind every query to that
	// import, and ensureBoundConceptFilter would inject it into their row
	// filters.
	legacyBindingEligible := len(signatureConcepts) == 0
	if legacyBindingEligible && len(file.Definitions) > 0 {
		fd, ok := file.Definitions[0].(*languageParser.FunctionDef)
		legacyBindingEligible = ok && (fd.Type == languageParser.FunctionTypeQuery || fd.Type == languageParser.FunctionTypeMutation)
	}
	// Form A (`use catalog.item`) is rejected at parse
	// time, but the resolver still stamps ResolvedId on any
	// declaration it manages to canonicalize. Pick that up first.
	// Form B (`use catalog.concepts.{ item, entry }`)
	// leaves ResolvedId empty -- the binding comes from one of the
	// fallbacks below.
	if legacyBindingEligible && len(file.Uses) == 1 && file.Uses[0].ResolvedId != "" {
		boundConcept = file.Uses[0].ResolvedId
	}
	// Form B with a single imported Name: resolve that name through
	// the registry. Procedural queries with bare `concept;` rely on
	// this when the file imports exactly one concept.
	if legacyBindingEligible && boundConcept == "" && registry != nil && len(file.Uses) == 1 && len(file.Uses[0].Names) == 1 {
		resolver := NewConceptResolver(registry)
		nsHint := ""
		if len(file.Uses[0].Parts) > 0 {
			nsHint = file.Uses[0].Parts[0]
		}
		if id, err := resolver.resolveBareConceptNameWithNamespace(file.Uses[0].Names[0], nsHint); err == nil {
			boundConcept = id
		}
	}
	// Canonical shape: the concept binding lives in the
	// signature (`mutation <Concept> <name> { ... }`). When no Form A
	// `use` directive is present, resolve the signature concept via
	// the registry's trailing-segment match.
	//
	// Routed through the SAME ResolveSignatureConceptInNamespace the
	// AST-rewriting site above uses, so the ambient scope rule has exactly one
	// implementation. Gating this site alone, with the rewrite ungated, would
	// give the worst of both: an empty boundConcept -- disabling @secret
	// redaction via markSecretArgsFields and skipping ensureBoundConceptFilter
	// -- while the foreign write target the other site had stamped would go
	// through anyway.
	//
	// The error is swallowed here, and that is unreachable rather than
	// lenient: the resolver site above runs first whenever
	// len(signatureConcepts) > 0 and returns the refusal as a hard load
	// error, so a refused bind never arrives here to be silently blanked.
	// Sharing the helper is what makes that true -- the two sites cannot
	// disagree about which ids are in scope.
	if boundConcept == "" && registry != nil && len(signatureConcepts) == 1 {
		resolver := NewConceptResolver(registry)
		if id, err := resolver.ResolveSignatureConceptInNamespace(
			file.Uses, signatureConcepts[0],
			NamespaceFromFilePath(origin), declaredNamespace,
		); err == nil {
			boundConcept = id
		}
	}

	// Enforce the single-use rule for queries and mutations -- procedural
	// form only. In the single-construct file layout, each query or
	// mutation operates on at most one concept declared via its single
	// `use catalog.concepts.{ item }` declaration; multiple uses are an
	// error. The canonical shape puts the concept binding in the
	// construct signature (`mutation <Concept> <name>`),
	// and the multi-construct file layout (per `function_slices.go`
	// header) prepends every file-top use declaration to every emitted
	// slice so the slice parser has the imports it needs.
	//
	// Skip the check when the construct has a signature-bound concept;
	// fall through to it only for procedural-form queries /
	// mutations whose single use *is* the concept binding.
	if len(signatureConcepts) == 0 && len(file.Definitions) > 0 {
		if fd, ok := file.Definitions[0].(*languageParser.FunctionDef); ok {
			switch fd.Type {
			case languageParser.FunctionTypeQuery, languageParser.FunctionTypeMutation:
				if len(file.Uses) > 1 {
					return nil, fmt.Errorf("function %q: query/mutation functions must have at most one use declaration (found %d)", expectedName, len(file.Uses))
				}
			}
		}
	}

	// Validate file composition (CQS rules)
	if err := compiler.ValidateFileComposition(file); err != nil {
		return nil, fmt.Errorf("file composition error: %w", err)
	}

	// CQS call-graph enforcement.
	// Catches in-file violations:
	//   - Query   -> Mutation : forbidden (read path side-effect free)
	//   - Mutation -> Mutation: forbidden (one observable write per body)
	//   - Spec     -> Mutation: forbidden (predicates are read-only)
	// Cross-file CQS (caller in file A, callee in file B) is enforced
	// by ValidateCQSAcrossRegistry after all files have been loaded.
	if err := compiler.ValidateCQS(collectFunctionDefsFromFile(file)); err != nil {
		return nil, fmt.Errorf("CQS violation in %s: %w", origin, err)
	}

	// Check for automations in named-function directories (should be in
	// automations/). The check applies only when this entry point was
	// invoked for a non-automation construct -- the unified loader and
	// the per-construct parsers route automation slices here with
	// expectedKind="automation" to share the rewrite + AST conversion
	// machinery, so legitimate automation sources must not be rejected.
	if !strings.EqualFold(expectedKind, "automation") {
		comp := compiler.AnalyzeComposition(file)
		if comp.Automations > 0 {
			return nil, fmt.Errorf("automation definitions should be in automations/ directory, not query/mutation files")
		}
	}

	// Get the primary definition (mutation or first query)
	def := file.Definitions[0]
	funcDef, ok := def.(*languageParser.FunctionDef)
	if !ok {
		return nil, fmt.Errorf("expected FunctionDef, got %T", def)
	}

	// Find the primary definition (mutation takes precedence over queries)
	for _, d := range file.Definitions {
		if fd, ok := d.(*languageParser.FunctionDef); ok {
			if fd.Type == languageParser.FunctionTypeMutation {
				funcDef = fd
				break
			}
		}
	}

	if err := validateStrictFunctionContract(funcDef, expectedName, content); err != nil {
		return nil, err
	}

	// No naming-prefix enforcement: construct names are free (a query can
	// be `byId`, a mutation `create`); references resolve structurally by
	// slot keyword + enclosing concept. Correctness is enforced by the
	// dependency-tree validator (validateDependencyTree) at engine load
	// time instead of by a name prefix.

	// Declared-must-be-used enforcement. Every `@use*(target)` annotation
	// and every declared args field must be referenced in the body
	// somewhere; stale declarations error here.
	if err := validateDeclaredUsage(rawSourceForUsage, funcDef); err != nil {
		return nil, err
	}

	// First-class event-context binding: a Logic that reads the
	// triggering event must declare `event` as an input so the runner threads
	// it into every nested step's argument-resolution scope. The inverse of
	// the declared-usage Logic exemption above -- declared-but-unused `event`
	// is fine (cron logics), used-but-undeclared `event` is a hard error.
	if err := validateLogicEventBinding(rawSourceForUsage, funcDef); err != nil {
		return nil, err
	}

	// Actor-binding enforcement: reading the auth envelope is a
	// declared capability -- `actor.*` in the body requires `@actor` in
	// the preamble, exactly the used-requires-declared shape of the
	// event-binding rule above. Landing in this chain means strict boot
	// and any lint that runs this loader inherit it.
	if err := validateActorBinding(rawSourceForUsage, funcDef); err != nil {
		return nil, err
	}

	// Closed-set member validation: an unknown actor member is a load
	// error on all four surfaces; left to run, it would be a runtime error
	// on two of them and a SILENT NIL on the other two.
	if err := validateActorMemberPaths(rawSourceForUsage, funcDef); err != nil {
		return nil, err
	}

	// Field-level event-schema validation: a Logic that OPTS IN by
	// declaring `@eventField(...)` has every `event.payload.<field>` reference
	// checked against that declared schema -- rejecting typos / fields the
	// (possibly synthetic) triggering event cannot carry. Opt-in, so unannotated
	// logics are unaffected (zero false-rejects).
	if err := validateLogicEventFields(rawSourceForUsage, funcDef); err != nil {
		return nil, err
	}

	// Validate the function name matches the file-derived function name.
	if funcDef.Name != "" && funcDef.Name != expectedName {
		return nil, fmt.Errorf("function name %q does not match expected name %q", funcDef.Name, expectedName)
	}
	if expectedKind != "" && !strings.EqualFold(string(funcDef.Type), expectedKind) {
		return nil, fmt.Errorf("function %q kind %q does not match expected kind %q from filename", expectedName, funcDef.Type, expectedKind)
	}

	// Convert to Function struct
	fn := &Function{
		Name:         expectedName,
		Description:  languageParser.EffectiveDescription(funcDef.DocComment, funcDef.Description),
		DocComment:   funcDef.DocComment,
		FunctionKind: string(funcDef.Type),
		BoundConcept: boundConcept,
		Origin:       origin,
		// Attribute values. A FUNCTION carries no @version: nothing
		// would read it. A concept and a seed carry one, where it is
		// id-bearing.
		Enabled:  funcDef.Enabled,
		CacheTTL: funcDef.CacheTTL,
		// @serverOnly -- same flag-attribute shape. Bars the
		// construct from client-originated calls while leaving server-side Go
		// free to call it; see auth.CallOrigin for why that distinction needs
		// a signal of its own.
		ServerOnly: hasFlagAttribute(funcDef.Attributes, "serverOnly"),
		// @requiresRank("<role>") -- the actor-rank floor. A valued
		// attribute rather than a flag, and validated at LOAD against the
		// role ladder: that is why it is an annotation and not a spec
		// conjunct. A spec is recognised BY NAME by dslgate.AdminGateRe, so
		// every new gate would be a new regex entry and a chance to ship a
		// silent one.
		RequiresRank:       stringAttributeValue(funcDef.Attributes, "requiresRank"),
		RequiresCapability: capabilityAttributeValue(funcDef.Attributes),
	}

	// Handle rate limit

	// Handle args assertions populated from the function's args block.
	if funcDef.ArgsSchema != nil {
		schema, err := convertArgsSchema(funcDef.ArgsSchema)
		if err != nil {
			return nil, fmt.Errorf("function %q args schema: %w", expectedName, err)
		}
		fn.ArgsSchema = schema
		markSecretArgsFields(fn.ArgsSchema, boundConcept, registry)
	}

	// Extract and convert expression from the body
	// The parser produces languageParser.ExpressionNode types, but the executor expects
	// memql.ExpressionNode types. We use the AST converter to bridge this gap.
	if funcDef.Body != nil {
		switch funcDef.Type {
		case languageParser.FunctionTypeMutation:
			// Mutation functions: parse the mutation statement into a runtime template.
			stmt, ok := funcDef.Body.(*languageParser.MutationStmt)
			if !ok || stmt == nil {
				return nil, fmt.Errorf("function %q mutation body must be an insert() statement, got %T", expectedName, funcDef.Body)
			}

			// If the mutation body didn't specify a concept (implicit from
			// use), fill it from BoundConcept. It is also the concept the
			// sensitive-field gate checks the fields of.
			mutationConcept := stmt.Concept
			if mutationConcept == "" && boundConcept != "" {
				mutationConcept = boundConcept
			}

			// The values: the statement's parsed nodes -- PayloadExpr and
			// the four slots -- built, checked and laid out by
			// newMutationTemplateV1 (mutation_values_v1.go). Every mutation
			// builds from its edition-2026 parse; a statement that was not
			// parsed that way is refused there.
			tmpl, err := mutationTemplateFromStmtV1(stmt, mutationConcept)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			// The sensitive-field gate: a caller-supplied arg can never write
			// a field the concept marks @internal or @serverSet -- those
			// are server-only / server-stamped. This gate makes the
			// accept/stamp sugar safe (an `accept { internalField }`
			// desugars to `internalField: args.internalField`, which is
			// rejected here) AND catches a hand-written `insert` that
			// binds a sensitive field straight from caller args. It reads
			// the block's fields: the laid-out payload and overlay, with
			// parsed nodes at the leaves.
			if err := validateMutationCallerArgs(registry, mutationConcept, expectedName, mutationBlockFieldsV1(tmpl)); err != nil {
				return nil, err
			}

			mergeFields, err := mutationMergeFields(funcDef, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			appendFields, err := mutationAppendFields(funcDef, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			addToSetFields, err := mutationSetFields(funcDef, languageParser.AttrAddToSet, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			removeFromSetFields, err := mutationSetFields(funcDef, languageParser.AttrRemoveFromSet, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			if err := validateSetMembershipFields(appendFields, addToSetFields, removeFromSetFields); err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			createOnlyFields, err := mutationCreateOnlyFields(funcDef, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			noUnsetFields, err := mutationNoUnsetFields(funcDef)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			// Every field those annotations name is one the write can shape
			// (mutation_write_shaping.go).
			if err := validateWriteShapingFields(registry, mutationConcept, tmpl, string(stmt.Kind), []writeShaping{
				{annotation: languageParser.AttrCreateOnly, fields: createOnlyFields},
				{annotation: languageParser.AttrNoUnset, fields: noUnsetFields},
				{annotation: languageParser.AttrMergeFields, fields: mergeFields, needs: "object"},
				{annotation: languageParser.AttrAppendFields, fields: appendFields, needs: "list"},
				{annotation: languageParser.AttrAddToSet, fields: addToSetFields, needs: "list"},
				{annotation: languageParser.AttrRemoveFromSet, fields: removeFromSetFields, needs: "list"},
			}); err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			scrubPii, err := mutationScrubPii(funcDef, stmt.Kind)
			if err != nil {
				return nil, fmt.Errorf("function %q: %w", expectedName, err)
			}

			tmpl.MergeFields = mergeFields
			tmpl.AppendFields = appendFields
			tmpl.AddToSetFields = addToSetFields
			tmpl.RemoveFromSetFields = removeFromSetFields
			tmpl.CreateOnlyFields = createOnlyFields
			tmpl.NoUnsetFields = noUnsetFields
			tmpl.ScrubPii = scrubPii
			fn.MutationTemplate = tmpl
			fn.ExprSource = extractExpressionFromContent(content)

		case languageParser.FunctionTypeLogic:
			// A logic's statement body compiles HERE, at
			// load, never at call: CompileBody refuses a read of a later name,
			// the scope rules and the construct rules (a logic may not
			// publish, nor call an automation or an action, and ends with a
			// return), all of them at once.
			auto, ok := funcDef.Body.(*languageParser.AutomationDef)
			if !ok || auto.Body == nil {
				return nil, fmt.Errorf("function %q: a logic's body is its statements, got %T", expectedName, funcDef.Body)
			}
			var argNames []string
			if funcDef.ArgsSchema != nil {
				for _, f := range funcDef.ArgsSchema.Fields {
					argNames = append(argNames, f.Name)
				}
			}
			steps, problems := compiler.CompileBody("logic", expectedName, argNames, auto.Body)
			if len(problems) > 0 {
				return nil, fmt.Errorf("function %q: %w", expectedName, compiler.BodyProblems(problems))
			}
			fn.LogicBody = steps
			fn.ExprSource = extractExpressionFromContent(content)

		default:
			// Query functions: convert the expression AST to executable engine AST.
			if parserExpr, ok := funcDef.Body.(languageParser.ExpressionNode); ok {
				// An edition-2026 filter -- the lambda the struct-form
				// rewriter joins onto the concept binding -- lowers through
				// Lower, against the bound concept's declared fields and the
				// query's declared arguments. The spec registry
				// is not loaded yet, so a predicate application's kind is
				// checked later, by the Init pass, from fn.V1Filter.
				var lowerOpts []ASTConverterOption
				var bound *memoryNodes.Concept
				if funcDef.Type == languageParser.FunctionTypeQuery {
					if registry != nil && boundConcept != "" {
						if c, err := registry.Get(boundConcept); err == nil {
							bound = c
						}
					}
					argTypes := argTypesFromSchema(fn.ArgsSchema)
					lowerOpts = append(lowerOpts, WithPredicateLowering(func(lam *languageParser.LambdaExpr) (ExpressionNode, error) {
						if fn.V1Filter != nil {
							return nil, fmt.Errorf("a query has one filter, and %q has a second lambda where a condition goes", expectedName)
						}
						fn.V1Filter = lam
						return lowerQueryFilter(lam, bound, argTypes, nil)
					}))
				}
				converter := NewASTConverter(lowerOpts...)
				engineExpr, err := converter.ConvertExpression(parserExpr)
				if err != nil {
					return nil, fmt.Errorf("convert function %q body: %w", expectedName, err)
				}
				// The sort clause names a declared field or a sortable row
				// intrinsic, in a direction written "asc" or "desc".
				// After the filter, so a query wrong in both
				// is refused in reading order.
				if funcDef.Type == languageParser.FunctionTypeQuery {
					if err := checkQuerySortClause(parserExpr, bound); err != nil {
						return nil, err
					}
				}
				// Resolve bare `concept` keyword: if the expression (or
				// any sub-expression) is a SpecReferenceExpression with
				// Name "concept", replace it with a ComparisonExpression
				// that binds to the function's use-declared concept.
				if boundConcept != "" {
					engineExpr = resolveBareConcept(engineExpr, boundConcept)
				}
				// For queries bound to a single concept via @useConcept,
				// fold an implicit `concept == boundConcept` into the
				// filter when the author hasn't written one explicitly.
				// Without this, `magicLinkRequest.tokenHash == ...` gets
				// translated to `payload.tokenHash == ...` before the
				// engine sees it, leaving no concept handle for
				// extractConceptFromExpression -> partitionForConcept to
				// latch onto. Global-scope concepts then route to the
				// envelope's partition (typically "default") instead of
				// "_system" where their rows live, and the read silently
				// returns nothing. Mutations are unaffected: their
				// executor reads BoundConcept directly off the function.
				if boundConcept != "" && funcDef.Type == languageParser.FunctionTypeQuery {
					engineExpr = ensureBoundConceptFilter(engineExpr, boundConcept)
				}
				// Turn the struct-form `@cache(ttl=N)` annotation (parsed
				// into fn.CacheTTL) into the per-plan cache hint the engine
				// consumes. The result-cache hint mechanism is keyed off
				// `CacheHintSeconds` on the `concept==X` comparison node
				// (collectCacheHints), so we stamp the TTL there. Without
				// this, `@cache(ttl=N)` on a struct query would be parsed but
				// silently dropped. `@cache(ttl=0)` stamps 0, which
				// cacheTTLForBundle reads as the explicit "never cache"
				// escape.
				if funcDef.Type == languageParser.FunctionTypeQuery && strings.TrimSpace(fn.CacheTTL) != "" {
					if err := applyQueryCacheTTL(engineExpr, fn.CacheTTL); err != nil {
						return nil, fmt.Errorf("function %q cache ttl: %w", expectedName, err)
					}
				}
				fn.Expr = engineExpr
				fn.ExprSource = extractExpressionFromContent(content)

				// Temporal-access visibility. A query that reads
				// `asOf latest` returns clock-dependent (non-reproducible)
				// data, so its loaded contract is marked time-dependent. An
				// `asOf <explicit timestamp>` is deterministic and is
				// NOT marked. The flag is derived from the clause
				// (authoritative -- cannot drift from the body).
				if funcDef.Type == languageParser.FunctionTypeQuery {
					// DERIVED from the body alone. An `@latestMode`
					// annotation is refused at load: it could force true
					// on a query whose body does not read `asOf latest`,
					// so a restatement left behind by an edit would
					// outrank the thing it restates. Refusing it is the
					// only way the two can never disagree.
					fn.LatestMode = queryLatestMode(engineExpr)
				}
			} else {
				return nil, fmt.Errorf("function %q body is not an expression node: %T", expectedName, funcDef.Body)
			}
		}
	} else {
		slog.Warn("function definition body is nil", "expectedName", expectedName)
	}

	return fn, nil
}

// signatureConceptRe matches the canonical struct-form signature
// `<kind> <Concept> <name> {` and captures the concept bare name. It
// feeds the per-name payload-translation pipeline that rewrites
// `<Concept>.X` references in the construct body to `payload.X` before
// the expression parser tokenises.
//
// The mutation declaration keyword is `mutation`, the same word as the
// kind-prefixed CALL keyword, so this alternation and the call-site one
// agree. It binds the signature concept the same way query/shape/seed do.
var signatureConceptRe = regexp.MustCompile(
	`(?m)^[ \t]*(?:query|mutation|shape|seed)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\{`,
)

// extractAllSignatureConceptNames scans raw .memql source for every
// signature-bound concept binding (`mutation <Concept> <name> {`,
// `query <Concept> <name> {`, etc.) and returns the distinct concept
// names in declaration order.
func extractAllSignatureConceptNames(source string) []string {
	// Scan a comment-blanked view so a `<kind> <Concept> <name> {`
	// shape inside a `//` / `/* */` comment isn't captured as a real
	// signature binding.
	matches := signatureConceptRe.FindAllStringSubmatch(languageParser.BlankComments(source), -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		name := m[1]
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// translateSignatureConceptPathsToPayload rewrites every
// `\b<bareName>\.` occurrence in `source` to `payload.`. The
// signature itself (`mutation <Concept> <name>`) is preserved
// because the bare name is followed by a space and the construct
// name, not a `.`, so the regex doesn't match it.
func translateSignatureConceptPathsToPayload(source, bareName string) string {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(bareName) + `\.`)
	return re.ReplaceAllString(source, "payload.")
}

// ensureBoundConceptFilter returns expr AND'd with a
// `concept == boundConcept` comparison, unless the expression
// already contains that same equality somewhere in an AND chain.
// A nil input returns the bare comparison. The wrap makes the
// implicit concept binding from @useConcept explicit in the AST so
// downstream stages (concept-extraction for partition routing,
// SQL concept filter, post-filter validation) all see the same
// concept handle the author intended.
//
// Directive wrappers (shape, sort, paginate, select, timestamp,
// depth) must be the outermost nodes in a query expression --
// parser.go's ensureNoDirectiveNodes enforces this. Descending into the
// wrapper's Target keeps the directive on the outside and lands
// the AND on the inner filter where it belongs.
// applyQueryCacheTTL stamps the query function's `@cache(ttl=N)` TTL
// (N seconds) onto the `concept==X` comparison node(s) of its compiled
// expression. The engine's result cache reads the TTL back out via
// collectCacheHints, which only inspects CacheHintSeconds
// on concept-equality comparisons -- so stamping it here is the single
// wiring point that makes `@cache(ttl=N)` on a struct query take effect.
//
// ttlRaw is the raw annotation string (`@cache(ttl=30)` -> "30",
// `@cache(0)` -> "0"); it must be a non-negative integer count of
// seconds. A value of 0 is preserved verbatim (the explicit "never
// cache" escape cacheTTLForBundle recognises).
func applyQueryCacheTTL(expr ExpressionNode, ttlRaw string) error {
	seconds, err := strconv.Atoi(strings.TrimSpace(ttlRaw))
	if err != nil {
		return fmt.Errorf("invalid @cache(ttl=%q): expected a whole number of seconds", ttlRaw)
	}
	if seconds < 0 {
		return fmt.Errorf("invalid @cache(ttl=%d): seconds must be >= 0", seconds)
	}
	if !stampConceptCacheHint(expr, seconds) {
		return fmt.Errorf("@cache requires a `concept==...` filter to attach to; none found")
	}
	return nil
}

// stampConceptCacheHint walks expr and sets CacheHintSeconds on every
// `concept==X` equality comparison it finds, returning whether at least
// one was stamped. It descends through the directive wrappers and AND/OR
// chains the same way collectCacheHints reads them, so the hint lands on
// the node the engine later inspects.
func stampConceptCacheHint(expr ExpressionNode, seconds int) bool {
	switch n := expr.(type) {
	case nil:
		return false
	case *ComparisonExpression:
		if n.Operator == OpEq && n.Field.Raw == "concept" {
			s := seconds
			n.CacheHintSeconds = &s
			return true
		}
		return false
	case *LogicalExpression:
		left := stampConceptCacheHint(n.Left, seconds)
		right := stampConceptCacheHint(n.Right, seconds)
		return left || right
	case *NotExpression:
		// Not descended: `!(concept == X)` is the concept the query does NOT
		// read, and a TTL is a statement about the concept it does.
		// collectCacheHints skips the same node for the same reason.
		return false
	case *RelationshipExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *SortExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *PaginateExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *SelectExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *TimestampExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *DepthExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *CountExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *ShapeExpression:
		return stampConceptCacheHint(n.Target, seconds)
	case *RefineExpression:
		return stampConceptCacheHint(n.Target, seconds)
	default:
		return false
	}
}

func ensureBoundConceptFilter(expr ExpressionNode, boundConcept string) ExpressionNode {
	switch n := expr.(type) {
	case *ShapeExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *SortExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *PaginateExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *RefineExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *SelectExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *TimestampExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *DepthExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	case *CountExpression:
		n.Target = ensureBoundConceptFilter(n.Target, boundConcept)
		return n
	}
	conceptCmp := &ComparisonExpression{
		Field:    FieldReference{Raw: "concept", Parts: []string{"concept"}},
		Operator: OpEq,
		Value:    boundConcept,
	}
	if expr == nil {
		return conceptCmp
	}
	if containsBoundConceptEquality(expr, boundConcept) {
		return expr
	}
	return &LogicalExpression{Op: LogicalAnd, Left: expr, Right: conceptCmp}
}

// containsBoundConceptEquality reports whether expr (or any AND-leaf
// descendant) already binds `concept == boundConcept`. Only AND
// chains are walked: an OR branch can't be relied on to constrain
// the concept on every path, so we treat it as "not present" and
// add our own AND.
func containsBoundConceptEquality(expr ExpressionNode, boundConcept string) bool {
	switch n := expr.(type) {
	case nil:
		return false
	case *ComparisonExpression:
		if n == nil || n.Operator != OpEq || n.Field.Raw != "concept" {
			return false
		}
		v, ok := n.Value.(string)
		return ok && v == boundConcept
	case *LogicalExpression:
		if n == nil || n.Op != LogicalAnd {
			return false
		}
		return containsBoundConceptEquality(n.Left, boundConcept) ||
			containsBoundConceptEquality(n.Right, boundConcept)
	case *NotExpression:
		// A negated equality is the opposite of a binding: `!(concept == X)`
		// excludes X, so the bound-concept conjunct is still owed.
		return false
	default:
		return false
	}
}

// resolveBareConcept walks an expression tree and replaces any bare
// `concept` reference (a SpecReferenceExpression with Name "concept")
// with a ComparisonExpression{concept == boundConcept}. This supports
// the implicit concept binding syntax where `use cluster.node` +
// `return concept, nil` is equivalent to `return concept==v1:cluster:node, nil`.
func resolveBareConcept(expr ExpressionNode, boundConcept string) ExpressionNode {
	if expr == nil {
		return nil
	}
	switch n := expr.(type) {
	case *SpecReferenceExpression:
		if n.Name == "concept" {
			return &ComparisonExpression{
				Field: FieldReference{
					Raw:   "concept",
					Parts: []string{"concept"},
				},
				Operator: OpEq,
				Value:    boundConcept,
			}
		}
		return n
	case *LogicalExpression:
		return &LogicalExpression{
			Op:    n.Op,
			Left:  resolveBareConcept(n.Left, boundConcept),
			Right: resolveBareConcept(n.Right, boundConcept),
		}
	case *NotExpression:
		return &NotExpression{Target: resolveBareConcept(n.Target, boundConcept)}
	case *RelationshipExpression:
		return &RelationshipExpression{
			Function: n.Function,
			Target:   resolveBareConcept(n.Target, boundConcept),
			Label:    n.Label,
		}
	case *SortExpression:
		return &SortExpression{
			Fields: n.Fields,
			Target: resolveBareConcept(n.Target, boundConcept),
		}
	case *PaginateExpression:
		return &PaginateExpression{
			Limit:  n.Limit,
			Target: resolveBareConcept(n.Target, boundConcept),
		}
	case *RefineExpression:
		return &RefineExpression{
			Target:   resolveBareConcept(n.Target, boundConcept),
			Lambda:   n.Lambda,
			Bindings: n.Bindings,
		}
	case *ShapeExpression:
		return &ShapeExpression{
			Target:        resolveBareConcept(n.Target, boundConcept),
			Template:      n.Template,
			TemplateName:  n.TemplateName,
			IncludeBundle: n.IncludeBundle,
		}
	case *CountExpression:
		return &CountExpression{
			Target: resolveBareConcept(n.Target, boundConcept),
		}
	default:
		return expr
	}
}

// extractExpressionFromContent extracts the expression part from a function definition.
func extractExpressionFromContent(content string) string {
	// Find the content between { and the last }
	start := strings.Index(content, "{")
	end := strings.LastIndex(content, "}")
	if start >= 0 && end > start {
		return strings.TrimSpace(content[start+1 : end])
	}
	return content
}

func validateStrictFunctionContract(funcDef *languageParser.FunctionDef, expectedName, content string) error {
	if funcDef == nil {
		return fmt.Errorf("function %q: definition is nil", expectedName)
	}

	switch funcDef.Type {
	case languageParser.FunctionTypeQuery:
		if len(funcDef.Args) != 1 || !strings.EqualFold(strings.TrimSpace(funcDef.Args[0].Type), "any") {
			return fmt.Errorf("function %q: query signature must be (args any)", expectedName)
		}
		if len(funcDef.Returns) != 2 ||
			!strings.EqualFold(strings.TrimSpace(funcDef.Returns[0]), "any") ||
			!strings.EqualFold(strings.TrimSpace(funcDef.Returns[1]), "error") {
			return fmt.Errorf("function %q: query return signature must be (any, error)", expectedName)
		}
		if !functionBodyStartsWithReturn(content) {
			return fmt.Errorf("function %q: query body must start with 'return'", expectedName)
		}
	case languageParser.FunctionTypeMutation:
		if len(funcDef.Args) != 1 || !strings.EqualFold(strings.TrimSpace(funcDef.Args[0].Type), "any") {
			return fmt.Errorf("function %q: mutation signature must be (args any)", expectedName)
		}
		if len(funcDef.Returns) != 1 || !strings.EqualFold(strings.TrimSpace(funcDef.Returns[0]), "error") {
			return fmt.Errorf("function %q: mutation return signature must be error", expectedName)
		}
		if !functionBodyStartsWithReturn(content) {
			return fmt.Errorf("function %q: mutation body must start with 'return'", expectedName)
		}
	}

	return nil
}

func functionBodyStartsWithReturn(content string) bool {
	// Locate the procedural `func (...)` header on a comment-blanked
	// view so a `func (Query)` token inside a `//` / `/* */` comment in
	// the construct's leading docblock isn't mistaken for the real
	// header. Offsets are preserved, so the indices index
	// straight back into the original `content`.
	scan := languageParser.BlankComments(content)
	funcIdx := strings.Index(scan, "func ")
	if funcIdx < 0 {
		return false
	}
	start := strings.Index(scan[funcIdx:], "{")
	if start < 0 {
		return false
	}
	start += funcIdx
	end := strings.LastIndex(content, "}")
	if start < 0 || end <= start {
		return false
	}
	body := strings.TrimSpace(content[start+1 : end])

	// Skip leading comments and blank lines to find the first
	// statement. The canonical procedural body starts with `return
	// <expr>`.
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.HasPrefix(trimmed, "return ") {
			return true
		}
		return false
	}

	return false
}

// collectFunctionDefsFromFile filters a parsed *File down to the
// function definitions it contains. Used by the per-file CQS
// check in tryParseFunctionSliceInNamespace.
// hasFlagAttribute reports whether a flag-style `@name` attribute is present on
// a parsed construct. Used for annotations the langparser surfaces only on the
// raw Attributes slice (no typed FunctionDef field) -- e.g. @serverOnly.
func hasFlagAttribute(attrs []*languageParser.Attribute, name string) bool {
	for _, a := range attrs {
		if a != nil && a.Name == name {
			return true
		}
	}
	return false
}

// stringAttributeValue reads a single-value attribute -- `@name("value")`
// -- off a parsed construct, returning "" when it is absent. Accepts the
// bare-value spelling and the single positional argument the parser may
// surface, because both reach here depending on how the annotation was
// written.
func stringAttributeValue(attrs []*languageParser.Attribute, name string) string {
	for _, a := range attrs {
		if a == nil || a.Name != name {
			continue
		}
		if s, ok := a.Value.(string); ok {
			return strings.TrimSpace(s)
		}
		for _, v := range a.Args {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// capabilityAttributeValue reads `@requiresCapability("verb", "resource")`.
//
// The generic attribute parser stores two comma-separated strings as a
// []string, so the syntax needs no parser support. What IS needed is
// this function refusing to half-read it: a one- or three-argument form
// produces a requirement with a missing half, and the load-time validator
// refuses that by name rather than treating it as no requirement. Returning the
// partial value rather than the zero value is deliberate -- the zero value
// would silently become "no gate", which is the failure this annotation exists
// to make impossible.
func capabilityAttributeValue(attrs []*languageParser.Attribute) CapabilityRequirement {
	for _, a := range attrs {
		if a == nil || a.Name != "requiresCapability" {
			continue
		}
		switch v := a.Value.(type) {
		case []string:
			req := CapabilityRequirement{}
			if len(v) > 0 {
				req.Verb = strings.TrimSpace(v[0])
			}
			if len(v) > 1 {
				req.Resource = strings.TrimSpace(v[1])
			}
			return req
		case string:
			// One argument. Carried through as a half-requirement so the
			// validator refuses it with the author's own spelling in the
			// message.
			return CapabilityRequirement{Verb: strings.TrimSpace(v)}
		}
	}
	return CapabilityRequirement{}
}

func collectFunctionDefsFromFile(file *languageParser.File) []*languageParser.FunctionDef {
	if file == nil {
		return nil
	}
	out := make([]*languageParser.FunctionDef, 0, len(file.Definitions))
	for _, def := range file.Definitions {
		if fn, ok := def.(*languageParser.FunctionDef); ok {
			out = append(out, fn)
		}
	}
	return out
}

// convertArgsSchema converts languageParser.ArgsSchema to memql.ArgsSchemaConfig.
// Returns an error when a field's regex @pattern fails to compile so
// malformed DSL fails loud at function-load time rather than per-call.
func convertArgsSchema(assertDef *languageParser.ArgsSchema) (*ArgsSchemaConfig, error) {
	if assertDef == nil || len(assertDef.Fields) == 0 {
		return nil, nil
	}

	config := &ArgsSchemaConfig{
		Fields:               make([]*FunctionArgsField, len(assertDef.Fields)),
		AdditionalProperties: assertDef.AdditionalProperties,
	}

	for i, field := range assertDef.Fields {
		converted, err := convertArgsField(field)
		if err != nil {
			return nil, err
		}
		config.Fields[i] = converted
	}

	return config, nil
}

// markSecretArgsFields stamps FunctionArgsField.Secret on every args field
// whose name matches a field the bound concept annotates `@secret`, so a
// rejected value on that argument is redacted from the validation error
// message instead of being quoted into it.
//
// Resolved HERE rather than in the validator for the same reason @pattern is
// compiled here: it needs the concept registry, which the loader has and the
// validator deliberately does not -- functionValidator holds only functions +
// specs and is ctx-free by design. Doing it once at load also means the
// per-call path stays a field read.
//
// Nested and array-item fields are stamped by name too. A concept's @secret
// fields are top-level, so an exact name match on a nested field is a
// heuristic -- but it errs toward redacting a message rather than leaking a
// credential, which is the right direction for a diagnostic. It never
// suppresses a validation FAILURE; only the value inside the message.
//
// Fails OPEN, deliberately and visibly: no bound concept, no registry, or a
// concept the registry cannot resolve leaves every field unstamped and the
// messages exactly as they were. The alternative -- refusing to load -- would
// let an unrelated registry gap take down boot over a diagnostic.
func markSecretArgsFields(schema *ArgsSchemaConfig, boundConcept string, registry memoryNodes.Registry) {
	if schema == nil || len(schema.Fields) == 0 || boundConcept == "" || registry == nil {
		return
	}
	concept, err := registry.Get(boundConcept)
	if err != nil || concept == nil {
		return
	}
	secret := concept.SecretFields()
	if len(secret) == 0 {
		return
	}
	names := make(map[string]struct{}, len(secret))
	for _, name := range secret {
		names[name] = struct{}{}
	}
	for _, field := range schema.Fields {
		markSecretArgsField(field, names)
	}
}

// markSecretArgsField stamps one field and its nested / item children.
func markSecretArgsField(field *FunctionArgsField, secretNames map[string]struct{}) {
	if field == nil {
		return
	}
	if _, ok := secretNames[field.Name]; ok {
		field.Secret = true
	}
	for _, nested := range field.Nested {
		markSecretArgsField(nested, secretNames)
	}
	// An array's Items carries the ELEMENT schema and usually has no name of
	// its own, so it inherits the array field's classification: a `[]string`
	// of secrets is a secret in every element.
	if field.Items != nil {
		if field.Secret {
			field.Items.Secret = true
		}
		markSecretArgsField(field.Items, secretNames)
	}
}

// convertArgsField converts languageParser.ArgsField to memql.FunctionArgsField.
// Compiles the @pattern regex once here so the validator can match
// against the cached *regexp.Regexp on every call.
func convertArgsField(field *languageParser.ArgsField) (*FunctionArgsField, error) {
	if field == nil {
		return nil, nil
	}

	result := &FunctionArgsField{
		Name:                 field.Name,
		Description:          field.DocComment,
		Type:                 field.Type,
		Optional:             field.Optional,
		Enum:                 append([]any(nil), field.Enum...),
		Minimum:              field.Minimum,
		Maximum:              field.Maximum,
		Format:               field.Format,
		MaxLength:            field.MaxLength,
		Pattern:              field.Pattern,
		AdditionalProperties: field.AdditionalProperties,
	}

	if field.Pattern != "" {
		// The one @pattern check a concept field's pattern is held to as
		// well, so one annotation has one answer and one code.
		compiled, err := memoryNodes.CompilePattern(field.Pattern)
		if err != nil {
			return nil, fmt.Errorf("args field %q: %w", field.Name, err)
		}
		result.patternRegex = compiled
	}

	if len(field.Nested) > 0 {
		result.Nested = make([]*FunctionArgsField, len(field.Nested))
		for i, nested := range field.Nested {
			converted, err := convertArgsField(nested)
			if err != nil {
				return nil, err
			}
			result.Nested[i] = converted
		}
	}
	if field.Items != nil {
		converted, err := convertArgsField(field.Items)
		if err != nil {
			return nil, err
		}
		result.Items = converted
	}

	return result, nil
}

// valueReferencesCallerArg reports whether a laid-out payload-template value
// is exactly a read of caller-supplied input -- `args.<path>`
// (v1CallerArgPath). A nested object or list is not one: the gate asks
// about the field's own value. Backs the sensitive-field gate.
func valueReferencesCallerArg(v any) bool {
	n, ok := v.(languageParser.ExpressionNode)
	if !ok {
		return false
	}
	_, isArg := v1CallerArgPath(n)
	return isArg
}

// validateMutationCallerArgs enforces the sensitive-field invariant
// that a mutation may not write a concept field marked @internal or
// @serverSet from caller args -- those fields are server-only
// (@internal) or server-stamped (@serverSet) and must come from
// `now`/`actor.X`/a literal, never the caller. This makes the
// accept/stamp sugar safe (an `accept { f }` desugars to
// `f: args.f`, rejected here when f is sensitive) and also catches a
// hand-written `insert` that binds a sensitive field from args.
//
// No-op when the concept can't be resolved, declares no sensitive
// fields, or the payload binds none of them from args.
func validateMutationCallerArgs(registry memoryNodes.Registry, conceptName, mutationName string, payload map[string]any) error {
	if registry == nil || len(payload) == 0 {
		return nil
	}
	conceptName = strings.TrimSpace(conceptName)
	if conceptName == "" {
		return nil
	}
	concept, err := registry.Get(conceptName)
	if err != nil || concept == nil {
		return nil
	}
	sensitive := append(concept.InternalFields(), concept.ServerSetFields()...)
	for _, field := range sensitive {
		if valueReferencesCallerArg(payload[field]) {
			return fmt.Errorf("mutation %q writes field %q from caller args, but concept %q marks it @internal or @serverSet (server-only / server-stamped) -- stamp it in `stamp { ... }` from now/actor.X/a literal instead of accepting it from the caller", mutationName, field, conceptName)
		}
	}
	return nil
}
