package memql

// unified_functions_loader.go is the function-loader companion to
// unified_loader.go (concepts). It walks the domain-first DSL tree,
// extracts each function declaration from the consolidated files,
// parses each slice through the single-function pipeline
// (tryParseFunctionSliceInNamespace), and upserts the resulting
// Function into the engine's FunctionRegistry.

import (
	"fmt"
	"io/fs"
	"log/slog"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
)

func loadUnifiedFunctionsFromTree(tree fs.FS, logger *slog.Logger, registry *FunctionRegistry, conceptRegistry memoryNodes.Registry, report ...*LoadReport) (int, map[languageParser.FunctionType]int, error) {
	if registry == nil {
		return 0, nil, fmt.Errorf("function registry is nil")
	}
	rep := firstReport(report)

	counts := make(map[languageParser.FunctionType]int)
	total := 0
	var leftOut []string // mutations that only a declaration that was left out allowed, each with its file

	for _, raw := range baseloader.ReadAllFrom(tree, logger) {
		slices := ExtractFunctionSlices(raw.Content)
		if len(slices) == 0 {
			continue
		}

		for _, slice := range slices {
			fn, takesServerSet, parseErr := parsedInItsFolder(conceptRegistry, raw.Path, func(concepts memoryNodes.Registry) (*Function, error) {
				return tryParseFunctionSliceInNamespace(slice.Name, string(slice.Kind), slice.Source, "unified:"+raw.Path, concepts, slice.Line, slice.BodyOffset, declaredNamespaceForDomainFromTree(tree, NamespaceFromFilePath(raw.Path)))
			})
			if takesServerSet {
				leftOut = append(leftOut, QualifyConstruct(ConstructNamespaceForOrigin(raw.Path), slice.Name)+" in "+raw.Path)
				continue
			}
			if parseErr != nil {
				if logger != nil {
					logger.Warn("unified function loader: skipping slice that failed to parse",
						"component", "memql.unifiedFunctionLoader",
						"file", raw.Path,
						"function", slice.Name,
						"kind", slice.Kind,
						"error", parseErr)
				}
				rep.AddSkip(baseloader.SkipFor("memql.unifiedFunctionLoader", string(slice.Kind), slice.Name, raw.Path, "parse", parseErr))
				continue
			}
			if fn == nil {
				continue
			}

			// Nested-object advisory. A mutation that rebuilds a nested
			// object out of optional args destroys every leaf the call
			// did not pass, silently, on any write that read-merges.
			// Warned rather than refused: the remedy needs an author's
			// judgement per case (@mergeFields on an update, @required
			// leaves on an insert, or "wholesale replace is what this
			// field means"), and refusing boot would turn a latent
			// hazard in a loaded bundle into an outage. The
			// engine's own tree is gated by
			// TestNestedObjectFromOptionalArgs_InventoryIsPinned.
			if logger != nil {
				if warn := validateNestedObjectMergeSemantics(fn); warn != nil {
					logger.Warn("unified function loader: mutation rebuilds a nested object from optional args",
						"component", "memql.unifiedFunctionLoader",
						"file", raw.Path,
						"function", fn.Name,
						"detail", warn.Error())
				}
			}

			if upsertErr := registry.Upsert(fn); upsertErr != nil {
				if logger != nil {
					logger.Warn("unified function loader: upsert failed",
						"component", "memql.unifiedFunctionLoader",
						"file", raw.Path,
						"function", slice.Name,
						"error", upsertErr)
				}
				rep.AddSkip(baseloader.SkipFor("memql.unifiedFunctionLoader", string(slice.Kind), slice.Name, raw.Path, "register", upsertErr))
				continue
			}

			counts[slice.Kind]++
			total++
		}
	}
	rep.AddRegistered("functions", total)
	warnMutationsLeftOut(logger, leftOut)

	if logger != nil {
		logger.Info("unified function loader: registered functions",
			"component", "memql.unifiedFunctionLoader",
			"total", total,
			"counts", fmt.Sprintf("%v", counts))
	}

	return total, counts, nil
}
