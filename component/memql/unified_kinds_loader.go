package memql

// unified_kinds_loader.go bundles the unified loaders for the kinds with
// dedicated parsers (shape, builtin, seed). Each loader is a thin wrapper
// around baseloader; the only construct-specific bits are the parser fn and
// the registry callback.

import (
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
)

// extractAdapter bridges ExtractKeywordSlices to the
// baseloader.Slice contract.
func extractAdapter(content, keyword string) []baseloader.Slice {
	src := ExtractKeywordSlices(content, keyword)
	out := make([]baseloader.Slice, len(src))
	for i, s := range src {
		out[i] = baseloader.Slice{Name: s.Name, Source: s.Source}
	}
	return out
}

func loadUnifiedShapesFromTree(tree fs.FS, logger *slog.Logger, registry *ShapeRegistry, report ...*LoadReport) (int, error) {
	if registry == nil {
		return 0, fmt.Errorf("shape registry is nil")
	}
	sink := newBaseloaderSink()
	n, err := baseloader.LoadOne[ShapeDefinition](
		logger,
		"memql.unifiedShapeLoader",
		"shape",
		baseloader.ReadAllFrom(tree, logger),
		extractAdapter,
		func(origin string, raw []byte) (*ShapeDefinition, error) {
			decl, err := languageParser.ParseShapeDecl(string(raw))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", origin, err)
			}
			shape, err := shapeDeclToShapeDefinition(decl, origin)
			if err != nil {
				return nil, err
			}
			shape.Origin = strings.TrimSuffix(origin, ":"+shape.Name)
			shape.declaredNamespace = declaredNamespaceForDomainFromTree(tree, NamespaceFromFilePath(shape.Origin))
			return shape, nil
		},
		registry.Upsert,
		sink,
	)
	firstReport(report).FoldSink("shapes", n, sink)
	return n, err
}

func loadUnifiedBuiltinsFromTree(tree fs.FS, logger *slog.Logger, registry *FunctionRegistry, report ...*LoadReport) (int, error) {
	if registry == nil {
		return 0, fmt.Errorf("function registry is nil")
	}
	sink := newBaseloaderSink()
	n, err := baseloader.LoadOne[Function](
		logger,
		"memql.unifiedBuiltinLoader",
		"builtin",
		baseloader.ReadAllFrom(tree, logger),
		extractAdapter,
		func(origin string, raw []byte) (*Function, error) {
			decl, err := languageParser.ParseBuiltinDecl(string(raw))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", origin, err)
			}
			return builtinDeclToFunction(decl, origin)
		},
		registry.Upsert,
		sink,
	)
	firstReport(report).FoldSink("functions", n, sink)
	if err != nil {
		return n, err
	}
	if aliasErr := validateBuiltinAliases(registry); aliasErr != nil {
		return n, aliasErr
	}
	return n, nil
}

// validateBuiltinAliases rejects @alias collisions at load: two builtins
// claiming the same alias, or an alias shadowing a registered primary name.
// The meta-command shim resolves aliases at lookup, so an ambiguous
// alias would otherwise be settled silently by sorted-name order.
func validateBuiltinAliases(registry *FunctionRegistry) error {
	if registry == nil {
		return nil
	}
	primaries := map[string]bool{}
	registry.Range(func(name string, _ *Function) bool {
		primaries[strings.ToLower(name)] = true
		return true
	})
	claimed := map[string]string{}
	var err error
	registry.Range(func(name string, fn *Function) bool {
		if fn == nil || !fn.IsBuiltin() {
			return true
		}
		for _, alias := range fn.BuiltinAliases {
			key := strings.ToLower(strings.TrimSpace(alias))
			if key == "" {
				continue
			}
			if key == strings.ToLower(name) {
				continue
			}
			if primaries[key] {
				err = fmt.Errorf("builtin %q declares @alias(%q) which shadows a registered function name", name, alias)
				return false
			}
			if prev, dup := claimed[key]; dup && prev != name {
				err = fmt.Errorf("builtins %q and %q both declare @alias(%q); aliases must be unique", prev, name, alias)
				return false
			}
			claimed[key] = name
		}
		return true
	})
	return err
}

// extractFileTopPreamble returns every file-top `use ...` clause in
// the source -- both Form A (single-binding) and Form B
// (`path.{ names }`) shapes -- joined into a single preamble string
// that the loader re-prepends to each per-seed slice. Form B clauses
// can span multiple lines, so we scan with a small state machine
// rather than a per-line regex.
//
// Stops at the first non-comment, non-blank, non-`use` line --
// typically the first `seed`, `@`, or other construct keyword.
func extractFileTopPreamble(source string) string {
	var out []string
	i := 0
	for i < len(source) {
		// Find start of next logical line.
		lineStart := i
		// Skip leading whitespace within the line.
		for lineStart < len(source) && (source[lineStart] == ' ' || source[lineStart] == '\t') {
			lineStart++
		}
		if lineStart >= len(source) {
			break
		}
		// Detect blank line -- skip and continue.
		if source[lineStart] == '\n' || source[lineStart] == '\r' {
			// advance i past the newline
			for i < len(source) && source[i] != '\n' {
				i++
			}
			if i < len(source) {
				i++
			}
			continue
		}
		// Detect line comment -- skip and continue.
		if lineStart+1 < len(source) && source[lineStart] == '/' && source[lineStart+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			if i < len(source) {
				i++
			}
			continue
		}
		// `use` keyword followed by whitespace?
		if lineStart+4 <= len(source) && source[lineStart:lineStart+3] == "use" &&
			(source[lineStart+3] == ' ' || source[lineStart+3] == '\t') {
			// Walk to end of this use clause: either end-of-line for
			// Form A, or balanced closing `}` for Form B.
			j := lineStart
			braceDepth := 0
			seenBrace := false
			for j < len(source) {
				ch := source[j]
				if ch == '{' {
					braceDepth++
					seenBrace = true
				} else if ch == '}' {
					braceDepth--
					if seenBrace && braceDepth == 0 {
						j++
						break
					}
				} else if ch == '\n' && !seenBrace {
					break
				}
				j++
			}
			out = append(out, source[lineStart:j])
			// Advance past the terminating newline if present.
			i = j
			if i < len(source) && source[i] == '\n' {
				i++
			}
			continue
		}
		// Hit body / construct keyword. Stop.
		break
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

func loadUnifiedSeedsFromTree(tree fs.FS, logger *slog.Logger, registry *SeedRegistry, report ...*LoadReport) (int, error) {
	if registry == nil {
		return 0, fmt.Errorf("seed registry is nil")
	}
	rep := firstReport(report)
	total := 0
	for _, raw := range baseloader.ReadAllFrom(tree, logger) {
		// Extract the file-top preamble (every `use ...` clause,
		// both Form A and Form B) once per file. Each per-seed slice
		// doesn't include the file-top preamble (the
		// ExtractKeywordSlices preamble walk-back stops at the blank
		// line before the seed's annotation cluster), so we re-inject
		// it into every slice we parse.
		preamble := extractFileTopPreamble(raw.Content)

		for _, slice := range ExtractKeywordSlices(raw.Content, "seed") {
			origin := "unified:" + raw.Path + ":" + slice.Name
			source := preamble + slice.Source
			astDecl, err := languageParser.ParseSeedDecl(source)
			if err != nil {
				if logger != nil {
					logger.Warn("memql.unifiedSeedLoader: parse failed",
						"file", raw.Path, "seed", slice.Name, "error", err)
				}
				rep.AddSkip(baseloader.Skip{Component: "memql.unifiedSeedLoader", Keyword: "seed", Name: slice.Name, File: raw.Path, Phase: "parse", Err: err.Error()})
				continue
			}
			// A @disabled seed is skipped entirely (never materialised).
			// Not a LoadReport skip: disabling is intentional, not a load
			// failure.
			if astDecl.Disabled {
				if logger != nil {
					logger.Debug("memql.unifiedSeedLoader: skipping @disabled seed",
						"seed", slice.Name)
				}
				continue
			}
			decl, err := seedDeclASTToInternal(astDecl)
			if err != nil {
				if logger != nil {
					logger.Warn("memql.unifiedSeedLoader: convert failed",
						"file", raw.Path, "seed", slice.Name, "error", err)
				}
				rep.AddSkip(baseloader.Skip{Component: "memql.unifiedSeedLoader", Keyword: "seed", Name: slice.Name, File: raw.Path, Phase: "convert", Err: err.Error()})
				continue
			}
			def, err := compileSeedDecl(decl)
			if err != nil {
				if logger != nil {
					logger.Warn("memql.unifiedSeedLoader: compile failed",
						"file", raw.Path, "seed", slice.Name, "error", err)
				}
				rep.AddSkip(baseloader.Skip{Component: "memql.unifiedSeedLoader", Keyword: "seed", Name: slice.Name, File: raw.Path, Phase: "compile", Err: err.Error()})
				continue
			}
			def.Origin = origin

			if err := registry.Upsert(def); err != nil {
				if logger != nil {
					logger.Warn("memql.unifiedSeedLoader: registry upsert failed",
						"file", raw.Path, "seed", slice.Name, "error", err)
				}
				rep.AddSkip(baseloader.Skip{Component: "memql.unifiedSeedLoader", Keyword: "seed", Name: slice.Name, File: raw.Path, Phase: "register", Err: err.Error()})
				continue
			}
			total++
		}
	}
	rep.AddRegistered("seeds", total)
	if logger != nil {
		logger.Info("memql.unifiedSeedLoader: registered",
			"component", "memql.unifiedSeedLoader", "count", total)
	}
	return total, nil
}
