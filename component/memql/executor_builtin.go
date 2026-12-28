package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/dslspec"
	"github.com/MemQL/Engine/component/language/parser"
)

func (e *MemQLEngine) initBuiltinExecutorHandlers() error {
	handlers := map[string]builtinExecutorHandler{
		"accountAccess":       e.accountAccessBuiltin,
		"accountAccessUpdate": e.accountAccessUpdateBuiltin,
		"myAccounts":          e.myAccountsBuiltin,
		"myPermissions":       e.myPermissionsBuiltin,
		"accountSwitch":       e.accountSwitchBuiltin,
		"teamPeople":          e.teamPeopleBuiltin,
		"conceptRowsSearch":   e.conceptRowsSearchBuiltin,
		BuiltinExecutorConcepts: func(ctx context.Context, args map[string]any, target int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateConceptsExpression(ctx, target, args)
		},
		BuiltinExecutorMemqlGrammar: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateGrammarExpression(ctx)
		},
		BuiltinExecutorMemqlVocabulary: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateVocabularyExpression(ctx, args)
		},
		BuiltinExecutorValidate: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateValidateExpression(ctx, args)
		},
		BuiltinExecutorFunctions: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateFunctionsExpression(ctx)
		},
		BuiltinExecutorHelp: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateHelpExpression(ctx, args)
		},
		BuiltinExecutorShapeTemplates: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateShapeTemplatesExpression(ctx, args)
		},
		BuiltinExecutorShapeHelp: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateShapeHelpExpression(ctx, args)
		},
		BuiltinExecutorContentId: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateContentIdExpression(ctx, args)
		},
		BuiltinExecutorPreviewInsert: func(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluatePreviewInsertExpression(ctx, args)
		},
		BuiltinExecutorServiceVersion: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateServiceVersionExpression(ctx)
		},
		BuiltinExecutorDataOrigins: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateDataOriginsExpression(ctx)
		},
		BuiltinExecutorLanguageStatus: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateLanguageStatusExpression(ctx)
		},
		BuiltinExecutorAutomationGraph: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			return e.evaluateAutomationGraphExpression(ctx)
		},
	}

	if e.functions != nil {
		for _, fn := range e.functions.Snapshot() {
			if fn == nil || !fn.IsBuiltin() {
				continue
			}
			// A @disabled builtin skips executor validation:
			// retiring a builtin whose Go executor is gone is the single
			// most likely reason to disable one, and must not brick boot.
			if !fn.Enabled {
				continue
			}
			// Integration capability executors (integration.*) are registered
			// dynamically after engine startup, so
			// their EXISTENCE cannot be checked here -- that is
			// AuditIntegrationExecutors, run once the integrations phase has
			// finished. Their SHAPE can be: a malformed FQN like
			// `integration.foo.` or `integration.foo` names a capability no
			// binary can ever register, in any build, so it is a typo by
			// construction and refused here.
			if strings.HasPrefix(fn.Executor, "integration.") {
				if err := validateIntegrationExecutorShape(fn.Executor); err != nil {
					return fmt.Errorf("builtin function %q: %w", fn.Name, err)
				}
				continue
			}
			if _, ok := handlers[fn.Executor]; !ok {
				return fmt.Errorf("builtin function %q declares unknown executor %q", fn.Name, fn.Executor)
			}
		}
	}
	e.builtinExecutorHandlers = handlers
	return nil
}

// evaluateBuiltinFunctionExpression dispatches to the appropriate executor for builtin functions.
func (e *MemQLEngine) evaluateBuiltinFunctionExpression(ctx context.Context, expr *BuiltinFunctionExpression, target int) ([]memorynodes.MemoryNode, error) {
	if expr == nil {
		return nil, fmt.Errorf("builtin function expression is nil")
	}
	if preview, _ := ctx.Value(builtinPreviewContextKey{}).(bool); preview {
		if err := CheckBuiltinPreview(expr.Executor); err != nil {
			return nil, err
		}
	}
	if e.builtinExecutorHandlers == nil {
		if err := e.initBuiltinExecutorHandlers(); err != nil {
			return nil, err
		}
	}
	// Who may do what is changed by somebody who came as themselves, with no badge,
	// by no program and with a credential that still stands (authority_changes.go). Every
	// execution crosses this seam, whatever called it, so it is asked here and by
	// no handler, and what the handler stores of it is asked with the context it
	// gets.
	if err := refuseOlderWay(expr.Executor); err != nil {
		return nil, err
	}
	ctx, err := startOperation(ctx, expr.Executor)
	if err == nil && e.builtinOutlasts[expr.Executor] {
		_, err = askOfCaller(ctx) // the same of what goes on after its caller's session
	}
	if err != nil {
		return nil, err
	}
	// The capability grant on a BUILTIN.
	// A top-level builtin call returns from executeWith's own branch before
	// the plan-level refusal runs, and an inline one reaches the plan gate
	// only through the validator's expansion -- so this is the one seam
	// every builtin execution crosses, and it asks the same question the
	// mutation and logic entry points ask. Internal origin passes here for
	// the reason it passes there: an automation acting on a person's
	// behalf is trusted Go, not a principal.
	judged, err := e.refuseBuiltinBelowRequiredCapability(ctx, expr)
	if err != nil {
		return nil, err
	}
	// And by nobody whose address was never shown (address_not_shown.go).
	if ctx, err = e.startForPerson(ctx, expr.Executor, expr.Args); err != nil {
		return nil, err
	}
	handler, ok := e.builtinExecutorHandlers[expr.Executor]
	if !ok || handler == nil {
		return nil, fmt.Errorf("unknown builtin executor %q", expr.Executor)
	}
	ctx, endAction := insideAction(ctx, judged.RequiresCapability)
	defer endAction()
	nodes, err := handler(contextOfHandler(ctx), expr.Args, target)
	if err != nil {
		return nodes, err
	}

	// PreserveOrder: the handler already ordered its result slice and
	// doesn't want the downstream nodesToMap -> mapToSortedSlice pass to
	// shuffle it. We stamp monotonically decreasing CreatedAt on each
	// returned node so the default "sort by CreatedAt DESC" fallback in
	// mapToSortedSlice reproduces the handler's slice order. A caller
	// that applies an explicit sort() directive still wins; this only
	// restores the expected behaviour in the common default-sort case.
	// See IntegrationCapability.PreserveOrder.
	if e.builtinPreserveOrder != nil && e.builtinPreserveOrder[expr.Executor] && len(nodes) > 1 {
		base := time.Now().UTC()
		for i := range nodes {
			nodes[i].CreatedAt = base.Add(-time.Duration(i) * time.Nanosecond)
		}
	}

	return nodes, nil
}

func (e *MemQLEngine) evaluateServiceVersionExpression(ctx context.Context) ([]memorynodes.MemoryNode, error) {
	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	schemaBytes, err := json.Marshal(map[string]any{
		"description": "Current MemQL service version.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(map[string]any{
		"version": e.currentServiceVersion(),
	})
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        "memql:version",
		Concept:   "memql:version",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    schemaBytes,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// evaluateGrammarExpression returns the generated EBNF authoring grammar,
// with the edition and grammar version it was built from.
//
// It is rendered from the parser's own tables at call time -- so a cluster
// answers with ITS grammar, not with whatever page was committed when its
// image was built. That is the whole point of serving it: a caller handed a
// grammar from a different version of the engine writes forms this one
// refuses.
func (e *MemQLEngine) evaluateGrammarExpression(ctx context.Context) ([]memorynodes.MemoryNode, error) {
	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	schemaBytes, err := json.Marshal(map[string]any{
		"description": "The generated EBNF authoring grammar for this cluster's MemQL edition.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(map[string]any{
		"format":         "ebnf",
		"edition":        parser.Edition,
		"grammarVersion": parser.GrammarVersion,
		"content":        dslspec.BNF(),
	})
	if err != nil {
		return nil, err
	}

	return []memorynodes.MemoryNode{{
		ID:        "memql:grammar",
		Concept:   "memql:grammar",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    schemaBytes,
		Payload:   payloadBytes,
	}}, nil
}

// evaluateVocabularyExpression returns every named thing in the language with
// its description. `kind` narrows to one of the closed set;
// omitted, every kind is returned.
//
// An unknown kind is REFUSED and the refusal names the kinds there are. The
// alternative -- answering with an empty list -- is the shape that reads as
// "this cluster has no annotations", which is a sentence a reader will believe.
func (e *MemQLEngine) evaluateVocabularyExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	kind, _ := args["kind"].(string)
	kind = strings.TrimSpace(kind)
	entries, known := dslspec.VocabularyOf(kind)
	if !known {
		return nil, fmt.Errorf("memqlVocabulary: unknown kind %q; the kinds are %s",
			kind, strings.Join(dslspec.VocabularyKinds(), ", "))
	}

	list := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		item := map[string]any{
			"kind":        entry.Kind,
			"name":        entry.Name,
			"signature":   entry.Signature,
			"description": entry.Description,
		}
		if entry.Tier != "" {
			item["tier"] = entry.Tier
		}
		list = append(list, item)
	}

	schemaBytes, err := json.Marshal(map[string]any{
		"description": "Every construct, annotation, keyword, operator, field type, function and builtin with its description.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(map[string]any{
		"edition":        parser.Edition,
		"grammarVersion": parser.GrammarVersion,
		"kinds":          dslspec.VocabularyKinds(),
		"entries":        list,
		"count":          len(list),
	})
	if err != nil {
		return nil, err
	}

	return []memorynodes.MemoryNode{{
		ID:        "memql:vocabulary",
		Concept:   "memql:vocabulary",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    schemaBytes,
		Payload:   payloadBytes,
	}}, nil
}

// evaluateValidateExpression validates a payload against a concept's JSON schema.
// Returns a single memory node containing the validation result with:
// - valid: boolean indicating if validation passed
// - errors: array of validation error objects (empty if valid)
// - schema: the JSON schema used for validation
// - required: array of required field names from the schema
// - provided: array of field names present in the payload
func (e *MemQLEngine) evaluateValidateExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	if e.concepts == nil {
		return nil, fmt.Errorf("concept registry is not initialized")
	}

	// Extract concept name from args
	conceptName, ok := args["concept"].(string)
	if !ok || conceptName == "" {
		return nil, fmt.Errorf("%w: validate() requires 'concept' field as a string", ErrInvalidArgument)
	}

	// Extract payload from args
	payload, ok := args["payload"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: validate() requires 'payload' field as an object", ErrInvalidArgument)
	}

	// Look up the concept
	concept, err := e.concepts.Get(conceptName)
	if err != nil {
		return nil, fmt.Errorf("concept %q not found: %w", conceptName, err)
	}

	// Get the definition schema
	schemaRaw, err := concept.DefinitionSchema()
	if err != nil {
		return nil, fmt.Errorf("failed to get schema for concept %q: %w", conceptName, err)
	}

	// Get required fields from the schema (sorted for deterministic output)
	requiredFields := concept.RequiredFields()
	sort.Strings(requiredFields)

	// Normalize payload BEFORE validation (same as insert/previewInsert behavior)
	// This strips reserved fields so validation matches insert() behavior
	normalizedPayload := normalizePayloadForId(payload)

	// Get provided fields from normalized payload (after stripping reserved fields)
	providedFields := make([]string, 0, len(normalizedPayload))
	for key := range normalizedPayload {
		providedFields = append(providedFields, key)
	}
	sort.Strings(providedFields)

	// Compile and validate the schema
	compiler := jsonschema.NewCompiler()
	compiler.Draft = jsonschema.Draft2019

	// Use hyphen-separated ID to avoid URL parsing issues with colons in concept names
	schemaId := fmt.Sprintf("validate://%s/definition", strings.ReplaceAll(conceptName, ":", "-"))
	if err := compiler.AddResource(schemaId, strings.NewReader(string(schemaRaw))); err != nil {
		return nil, fmt.Errorf("failed to compile schema for concept %q: %w", conceptName, err)
	}

	schema, err := compiler.Compile(schemaId)
	if err != nil {
		return nil, fmt.Errorf("failed to compile schema for concept %q: %w", conceptName, err)
	}

	// Perform validation on normalized payload.
	//
	// Redacted: every leaf message below is surfaced in
	// the returned result payload, and the jsonschema messages interpolate the
	// instance value, so a @secret field's value would otherwise be handed
	// straight back to the caller that invoked this builtin.
	validationErr := concept.RedactValidationError(schema.Validate(normalizedPayload))

	// Build the result
	var validationErrors []map[string]any
	isValid := validationErr == nil

	if !isValid {
		// Type assert to get detailed error information
		if ve, ok := validationErr.(*jsonschema.ValidationError); ok {
			basicOutput := ve.BasicOutput()
			for _, basicErr := range basicOutput.Errors {
				validationErrors = append(validationErrors, map[string]any{
					"instanceLocation": basicErr.InstanceLocation,
					"keywordLocation":  basicErr.KeywordLocation,
					"error":            basicErr.Error,
				})
			}
		} else {
			// Fallback for unexpected error types
			validationErrors = append(validationErrors, map[string]any{
				"error": validationErr.Error(),
			})
		}
	}

	// Build result payload
	resultPayload := map[string]any{
		"valid":    isValid,
		"errors":   validationErrors,
		"required": requiredFields,
		"provided": providedFields,
	}

	// Include schema summary (not full schema to keep response compact)
	var schemaSummary map[string]any
	if err := json.Unmarshal(schemaRaw, &schemaSummary); err == nil {
		// Extract key schema info for the response
		schemaInfo := map[string]any{
			"$id": schemaSummary["$id"],
		}
		if props, ok := schemaSummary["properties"].(map[string]any); ok {
			propNames := make([]string, 0, len(props))
			for name := range props {
				propNames = append(propNames, name)
			}
			sort.Strings(propNames)
			schemaInfo["properties"] = propNames
		}
		resultPayload["schema"] = schemaInfo
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	resultSchemaBytes, err := json.Marshal(map[string]any{
		"description": "Validation result from validate() builtin.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(resultPayload)
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        fmt.Sprintf("memql:validate:%s", conceptName),
		Concept:   "memql:validate",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    resultSchemaBytes,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// evaluateFunctionsExpression returns a minimal list of all registered functions.
// It returns name+description only to minimize payload size for discovery.
func (e *MemQLEngine) evaluateFunctionsExpression(ctx context.Context) ([]memorynodes.MemoryNode, error) {
	if e.functions == nil {
		return nil, fmt.Errorf("function registry is not initialized")
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	snapshot := e.functions.LookupIndex()
	if snapshot == nil {
		snapshot = make(map[string]*Function)
	}

	// Build minimal function list (name + description only)
	functionList := make([]map[string]any, 0, len(snapshot))
	names := make([]string, 0, len(snapshot))
	for name := range snapshot {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		fn := snapshot[name]
		if fn == nil || !fn.Enabled {
			continue
		}
		functionList = append(functionList, map[string]any{
			"name":        fn.Name,
			"description": fn.Description,
			"kind":        fn.FunctionKind,
		})
	}

	resultPayload := map[string]any{
		"functions": functionList,
		"count":     len(functionList),
	}

	schemaBytes, err := json.Marshal(map[string]any{
		"description": "Minimal function list from functions() builtin.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(resultPayload)
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        "memql:functions",
		Concept:   "memql:functions",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    schemaBytes,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// functionHelpPayload builds the help introspection payload for a named
// function: what it is, its cache setting, its declared arguments and its
// usage notes.
func functionHelpPayload(fn *Function) map[string]any {
	if fn == nil {
		return nil
	}
	payload := map[string]any{
		"type":        "function",
		"name":        fn.Name,
		"description": fn.Description,
		"kind":        fn.FunctionKind,
		"enabled":     fn.Enabled,
	}
	// Add optional fields if present.
	//
	// Only what the engine acts on is rendered: @cache(N) is live, so
	// cacheTTL is.
	if fn.CacheTTL != "" {
		payload["cacheTTL"] = fn.CacheTTL
	}
	if fn.ArgsSchema != nil && len(fn.ArgsSchema.Fields) > 0 {
		argsSchema := make([]map[string]any, 0, len(fn.ArgsSchema.Fields))
		for _, field := range fn.ArgsSchema.Fields {
			argsSchema = append(argsSchema, map[string]any{
				"name":     field.Name,
				"type":     field.Type,
				"optional": field.Optional,
			})
		}
		payload["argsSchema"] = argsSchema
	}
	if strings.TrimSpace(fn.UsageDoc) != "" {
		payload["usageDoc"] = strings.TrimSpace(fn.UsageDoc)
	}
	// Canonical query result envelope: every query returns its rows
	// as an array regardless of cardinality -- [] for no match, [x] for a single
	// match, [x, y, ...] for many. A single match is NEVER unwrapped to a bare
	// object, so callers iterate one shape.
	if strings.EqualFold(strings.TrimSpace(fn.FunctionKind), "query") {
		payload["resultEnvelope"] = "array: query results are always a JSON array (0 results -> [], 1 -> [x], many -> [x, y, ...]); a single match is never collapsed to a bare object"
	}
	return payload
}

// evaluateHelpExpression returns full details for a named function.
func (e *MemQLEngine) evaluateHelpExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	name, ok := args["name"].(string)
	if !ok || name == "" {
		return nil, fmt.Errorf("%w: help() requires 'name' argument", ErrInvalidArgument)
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	var resultPayload map[string]any

	// Try functions first
	if e.functions != nil {
		if fn, err := e.functions.Get(name); err == nil && fn != nil {
			resultPayload = functionHelpPayload(fn)
		}
	}

	if resultPayload == nil {
		return nil, fmt.Errorf("no function found with name %q", name)
	}

	schemaBytes, err := json.Marshal(map[string]any{
		"description": "Full details from help() builtin.",
	})
	if err != nil {
		return nil, err
	}

	payloadBytes, err := json.Marshal(resultPayload)
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        fmt.Sprintf("memql:help:%s", name),
		Concept:   "memql:help",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Schema:    schemaBytes,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

func (e *MemQLEngine) evaluateConceptsExpression(ctx context.Context, target int, args map[string]any) ([]memorynodes.MemoryNode, error) {
	if e.concepts == nil {
		return nil, fmt.Errorf("concept registry is not initialized")
	}

	// Extract optional pattern filter
	var pattern string
	if args != nil {
		if p, ok := args["pattern"].(string); ok {
			pattern = p
		}
	}

	list := e.concepts.List()
	sort.Slice(list, func(i, j int) bool {
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})

	// Filter by pattern if provided
	if pattern != "" {
		filtered := make([]*memorynodes.Concept, 0, len(list))
		patternLower := strings.ToLower(pattern)
		for _, c := range list {
			if c == nil {
				continue
			}
			// Match if pattern is contained in concept name (case-insensitive)
			if strings.Contains(strings.ToLower(c.Name), patternLower) {
				filtered = append(filtered, c)
			}
		}
		list = filtered
	}

	max := len(list)
	if target > 0 && target < max {
		max = target
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	schemaBytes, err := json.Marshal(map[string]any{
		"description": "Concept metadata exposed via concepts().",
	})
	if err != nil {
		return nil, err
	}

	nodes := make([]memorynodes.MemoryNode, 0, max)
	for idx := 0; idx < max; idx++ {
		c := list[idx]
		if c == nil {
			continue
		}

		payload := e.buildConceptPayload(c)
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}

		node := memorynodes.MemoryNode{
			ID:        fmt.Sprintf("memql:concept:%s", c.Name),
			Concept:   "memql:concept",
			Type:      memorynodes.NodeTypeObject,
			CreatedAt: now,
			CreatedBy: actor,
			Schema:    schemaBytes,
			Payload:   payloadBytes,
		}
		nodes = append(nodes, node)
	}

	return nodes, nil
}

func (e *MemQLEngine) evaluateShapeTemplatesExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	if e.shapes == nil {
		return nil, fmt.Errorf("shape registry is not initialized")
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	_ = args // concept-filter argument retired with the @concepts feature
	shapes := e.shapes.List()

	// Build minimal shape list (name + description only)
	shapeList := make([]map[string]any, 0, len(shapes))
	for _, shape := range shapes {
		shapeList = append(shapeList, map[string]any{
			"name":        shape.Name,
			"description": shape.Description,
		})
	}

	payloadBytes, err := json.Marshal(map[string]any{
		"shapes": shapeList,
		"count":  len(shapeList),
	})
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        "memql:shapeTemplates",
		Concept:   "memql:shapeTemplates",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// evaluateShapeHelpExpression returns full details for a shape template by name.
func (e *MemQLEngine) evaluateShapeHelpExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	if e.shapes == nil {
		return nil, fmt.Errorf("shape registry is not initialized")
	}

	if args == nil {
		return nil, fmt.Errorf("%w: shapeHelp() requires arguments (args is nil)", ErrInvalidArgument)
	}

	name, ok := args["name"].(string)
	if !ok || name == "" {
		return nil, fmt.Errorf("%w: shapeHelp() requires 'name' argument (got args: %v)", ErrInvalidArgument, args)
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	shape, found := e.shapes.Get(name)
	if !found {
		return nil, fmt.Errorf("shape %q not found", name)
	}

	// Build structured result with full template
	result := map[string]any{
		"name":        shape.Name,
		"description": shape.Description,
		"template":    shape.Template,
	}

	payloadBytes, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        "memql:shapeHelp:" + name,
		Concept:   "memql:shapeHelp",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// evaluateContentIdExpression predicts the content-addressed ID for a concept+payload.
func (e *MemQLEngine) evaluateContentIdExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	conceptName, _ := args["concept"].(string)
	payload, _ := args["payload"].(map[string]any)

	// Build result - use error codes for consistency with previewInsert
	if conceptName == "" {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "MISSING_REQUIRED_FIELD",
			"target": "concept",
		})
	}

	concept, err := e.concepts.Get(conceptName)
	if err != nil {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "CONCEPT_NOT_FOUND",
			"target": conceptName,
		})
	}

	// Normalize payload same as insert(): clone and strip reserved fields
	normalizedPayload := normalizePayloadForId(payload)
	id := concept.DeriveContentId(normalizedPayload)

	return preflightResultNode(actor, map[string]any{
		"valid":   true,
		"id":      id,
		"concept": conceptName,
	})
}

// evaluatePreviewInsertExpression validates payload, predicts ID, and checks existence.
func (e *MemQLEngine) evaluatePreviewInsertExpression(ctx context.Context, args map[string]any) ([]memorynodes.MemoryNode, error) {
	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, err
	}

	conceptName, _ := args["concept"].(string)
	payload, _ := args["payload"].(map[string]any)

	// Validate concept exists
	if conceptName == "" {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "MISSING_REQUIRED_FIELD",
			"target": "concept",
		})
	}

	concept, err := e.concepts.Get(conceptName)
	if err != nil {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "CONCEPT_NOT_FOUND",
			"target": conceptName,
		})
	}

	// Validate against schema (same approach as validate() function)
	schemaRaw, err := concept.DefinitionSchema()
	if err != nil {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "SCHEMA_ERROR",
			"target": conceptName,
		})
	}

	compiler := jsonschema.NewCompiler()
	compiler.Draft = jsonschema.Draft2019
	// Use hyphen-separated ID to avoid URL parsing issues with colons in concept names
	schemaId := fmt.Sprintf("preflight://%s/definition", strings.ReplaceAll(conceptName, ":", "-"))
	if err := compiler.AddResource(schemaId, strings.NewReader(string(schemaRaw))); err != nil {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "SCHEMA_ERROR",
			"target": conceptName,
		})
	}

	schema, err := compiler.Compile(schemaId)
	if err != nil {
		return preflightResultNode(actor, map[string]any{
			"valid":  false,
			"error":  "SCHEMA_ERROR",
			"target": conceptName,
		})
	}

	// Normalize payload BEFORE validation (same as insert behavior)
	// This strips reserved fields so validation doesn't fail on them
	normalizedPayload := normalizePayloadForId(payload)

	// Redacted for the same reason as the validate builtin above:
	// these messages reach the caller.
	validationErr := concept.RedactValidationError(schema.Validate(normalizedPayload))
	if validationErr != nil {
		var validationErrors []map[string]any
		if ve, ok := validationErr.(*jsonschema.ValidationError); ok {
			basicOutput := ve.BasicOutput()
			for _, basicErr := range basicOutput.Errors {
				validationErrors = append(validationErrors, map[string]any{
					"instanceLocation": basicErr.InstanceLocation,
					"keywordLocation":  basicErr.KeywordLocation,
					"error":            basicErr.Error,
				})
			}
		} else {
			validationErrors = append(validationErrors, map[string]any{
				"error": validationErr.Error(),
			})
		}
		return preflightResultNode(actor, map[string]any{
			"valid":   false,
			"error":   "SCHEMA_VALIDATION_FAILED",
			"details": validationErrors,
		})
	}

	// Derive content ID using the already-normalized payload
	id := concept.DeriveContentId(normalizedPayload)

	answer := map[string]any{
		"valid":    true,
		"id":       id,
		"warnings": []string{},
	}
	if _, says := readersSaid(concept.Name); !says || !auth.PlacesDecide() {
		answer["exists"] = e.checkNodeExists(ctx, conceptName, id)
		return preflightResultNode(actor, answer)
	}
	// Of a kind that says who reads it, whether a row is there is told to whoever is shown the
	// row. Without exists nobody can tell one that they are not shown from one that is not there.
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	row, existed, err := authorityRow(ctx, db, concept.Name, id)
	if err != nil {
		return nil, err
	}
	if existed && admitRowAuthzBuiltinResult(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), row) {
		answer["exists"] = true
	}
	return preflightResultNode(actor, answer)
}

// normalizePayloadForId clones the payload and strips reserved fields to match insert() behavior.
// This ensures contentId() and previewInsert() predict the same ID as insert().
func normalizePayloadForId(payload map[string]any) map[string]any {
	if len(payload) == 0 {
		return map[string]any{}
	}
	// Clone to avoid mutating input
	cloned := make(map[string]any, len(payload))
	for k, v := range payload {
		cloned[k] = v
	}
	// Strip reserved fields same as insert()
	return memorynodes.StripReservedPayloadFields(cloned)
}

// preflightResultNode creates a result node for preflight functions.
func preflightResultNode(actor string, payload map[string]any) ([]memorynodes.MemoryNode, error) {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	node := memorynodes.MemoryNode{
		ID:        "memql:preflight",
		Concept:   "memql:preflight",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		CreatedBy: actor,
		Payload:   payloadBytes,
	}

	return []memorynodes.MemoryNode{node}, nil
}

// checkNodeExists checks if a node with the given concept and ID exists.
