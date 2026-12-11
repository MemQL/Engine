package memql

import (
	"context"
	"log/slog"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageAst "github.com/MemQL/Engine/component/language/ast"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// The entry points the tests call. Each is one call into the runtime's own
// loaders and parsers with the arguments every test passes: the embedded tree,
// a slice with no file position, a client caller.

func tryParseNewFunctionSyntax(expectedName, expectedKind, content, origin string, registry memoryNodes.Registry) (*Function, error) {
	return tryParseFunctionSlice(expectedName, expectedKind, content, origin, registry, 0, 0)
}

func tryParseFunctionSlice(expectedName, expectedKind, content, origin string, registry memoryNodes.Registry, line, bodyOffset int) (*Function, error) {
	return tryParseFunctionSliceInNamespace(expectedName, expectedKind, content, origin, registry, line, bodyOffset, declaredNamespaceForOrigin(origin))
}

func dispatchPerConstructParser(slice FunctionSlice, origin string, conceptRegistry memoryNodes.Registry) (*Function, error) {
	return tryParseFunctionSlice(slice.Name, string(slice.Kind), slice.Source, origin, conceptRegistry, slice.Line, slice.BodyOffset)
}

func LoadUnifiedFunctions(logger *slog.Logger, registry *FunctionRegistry, conceptRegistry memoryNodes.Registry, report ...*LoadReport) (int, map[languageParser.FunctionType]int, error) {
	return loadUnifiedFunctionsFromTree(memqldsl.Tree(), logger, registry, conceptRegistry, report...)
}

func LoadUnifiedBuiltins(logger *slog.Logger, registry *FunctionRegistry, report ...*LoadReport) (int, error) {
	return loadUnifiedBuiltinsFromTree(memqldsl.Tree(), logger, registry, report...)
}

func LoadUnifiedSpecs(logger *slog.Logger, registry *SpecRegistry, report ...*LoadReport) (int, error) {
	return loadUnifiedSpecsFromTree(memqldsl.Tree(), logger, registry, report...)
}

func LoadUnifiedShapes(logger *slog.Logger, registry *ShapeRegistry, report ...*LoadReport) (int, error) {
	return loadUnifiedShapesFromTree(memqldsl.Tree(), logger, registry, report...)
}

func LoadUnifiedSeeds(logger *slog.Logger, registry *SeedRegistry, report ...*LoadReport) (int, error) {
	return loadUnifiedSeedsFromTree(memqldsl.Tree(), logger, registry, report...)
}

func resolvePlanFunctions(plan *QueryPlan, functions *FunctionRegistry, specs *SpecRegistry) error {
	return resolvePlanFunctionsWithAmbient(plan, functions, specs, auth.OriginClient, nil)
}

func specDeclToSpec(decl *languageParser.SpecDecl, origin string) (*Spec, error) {
	spec, disabled, err := convertSpecDecl(decl, origin)
	if err != nil || disabled {
		return nil, err
	}
	return spec, nil
}

func buildSpecCtx(ctx context.Context, engine *MemQLEngine) map[string]any {
	return buildAmbientEnvelope(ctx, engine)
}

func CursorFromContext(ctx context.Context) string { return cursorFromContext(ctx) }

func NewResultWithOutput(payload any) *ExecuteResult {
	r := newExecuteResult(nil)
	r.setOutput(payload)
	return r
}

func recordDeprecatedUses(report *LoadReport, files []baseloader.RawFile, logger *slog.Logger, release string) {
	recordDeprecatedUsesWithMetrics(report, files, logger, release, true)
}

func conceptSlices(source string) []languageParser.DeclarationSlice {
	return languageParser.ExtractDeclarationSlices(source, conceptHeaderRe)
}

func constructScopeForOrigin(origin string, uses []*languageAst.UseDeclaration) ConstructScope {
	return NewConstructScope(undecorateOrigin(origin), uses)
}

func validateBelongsToAcrossConcepts(all []*memoryNodes.Concept) []error {
	problems := belongsToProblems(all)
	if len(problems) == 0 {
		return nil
	}
	out := make([]error, 0, len(problems))
	for _, p := range problems {
		out = append(out, p.err)
	}
	return out
}

func GraphEdgeLabels() []string {
	return []string{
		GraphEdgeLabelChild,
		GraphEdgeLabelAlias,
		GraphEdgeLabelEquals,
		GraphEdgeLabelReferences,
		GraphEdgeLabelCreatedBy,
		GraphEdgeLabelContains,
		GraphEdgeLabelOwns,
	}
}

func TypeRuleCodes() []string {
	return []string{LowerCodeNotOrdered, LowerCodeMixedMembershipList}
}

func IsTypeRuleCode(code string) bool {
	for _, c := range TypeRuleCodes() {
		if c == code {
			return true
		}
	}
	return false
}
