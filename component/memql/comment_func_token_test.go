package memql

import (
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
)

// A `func (Query)` / `func (Mutation)` token that only appears inside a
// `//` line comment or a `/* */` block comment is not a procedural
// header. Taken for one, it would make the per-construct loader mis-parse
// the FOLLOWING struct construct -- a struct query whose leading comment
// mentions `func (Query)` would fail with `query body must start with
// 'return'`. The loader blanks comment bytes (preserving offsets) before
// any header detection runs. These tests pin that a comment-embedded
// receiver token does not break the load.

func funcTokenRegistry(t *testing.T) memoryNodes.Registry {
	return newMemoryRegistry(map[string]*memoryNodes.Concept{
		"v1:catalog:item": fixtureConcept(t, "v1:catalog:item",
			"concept item {\n  name    string\n  status  string\n}\n"),
	})
}

func TestLoader_QueryWithFuncTokenInLineComment(t *testing.T) {
	registry := funcTokenRegistry(t)
	src := "use catalog.concepts.{ item }\n\n" +
		"// A struct query, not a `func (Query)` procedural form.\n" +
		"@description(\"recent active items\")\n" +
		"query item queryRecentItemsLine {\n" +
		"  filter  row => row.status == \"active\"\n" +
		"  shape   item\n" +
		"}"

	fn, err := tryParseNewFunctionSyntax("queryRecentItemsLine", "query", src, "catalog.queries.memql", registry)
	require.NoError(t, err, "struct query with `func (Query)` in a // comment must still load")
	require.NotNil(t, fn)
	require.Equal(t, "queryRecentItemsLine", fn.Name)
	require.Equal(t, "query", fn.FunctionKind)
}

func TestLoader_QueryWithFuncTokenInBlockComment(t *testing.T) {
	registry := funcTokenRegistry(t)
	src := "use catalog.concepts.{ item }\n\n" +
		"/*\n" +
		" * Not `func (Query) queryRecentItems(ctx any) (any, error)`.\n" +
		" * Struct form.\n" +
		" */\n" +
		"query item queryRecentItemsBlock {\n" +
		"  filter  row => row.status == \"active\"\n" +
		"  shape   item\n" +
		"}"

	fn, err := tryParseNewFunctionSyntax("queryRecentItemsBlock", "query", src, "catalog.queries.memql", registry)
	require.NoError(t, err, "struct query with `func (Query)` in a /* */ comment must still load")
	require.NotNil(t, fn)
	require.Equal(t, "queryRecentItemsBlock", fn.Name)
}

func TestLoader_MutationWithFuncTokenInLineComment(t *testing.T) {
	registry := funcTokenRegistry(t)
	src := "use catalog.concepts.{ item }\n\n" +
		"// Struct form, not the refused `func (Mutation)` author form.\n" +
		"@description(\"create an item\")\n" +
		"@actor\n" +
		"mutation item mutationCreateItemLineComment {\n" +
		"  args {\n" +
		"    partitionId  string  @required\n" +
		"    name     string  @required\n" +
		"  }\n" +
		"  insert {\n" +
		"    id:        args.partitionId\n" +
		"    name:      args.name\n" +
		"    status:    \"active\"\n" +
		"    createdAt: now\n" +
		"    createdBy: actor.userId\n" +
		"  }\n" +
		"}"

	fn, err := tryParseNewFunctionSyntax("mutationCreateItemLineComment", "mutation", src, "catalog.mutations.memql", registry)
	require.NoError(t, err, "struct mutation with `func (Mutation)` in a // comment must still load")
	require.NotNil(t, fn)
	require.Equal(t, "mutation", fn.FunctionKind)
}

func TestLoader_MutationWithFuncTokenInBlockComment(t *testing.T) {
	registry := funcTokenRegistry(t)
	src := "use catalog.concepts.{ item }\n\n" +
		"/* not: func (Mutation) mutationCreateItem(ctx any) error { ... } */\n" +
		"@actor\n" +
		"mutation item mutationCreateItemBlockComment {\n" +
		"  args {\n" +
		"    partitionId  string  @required\n" +
		"    name     string  @required\n" +
		"  }\n" +
		"  insert {\n" +
		"    id:        args.partitionId\n" +
		"    name:      args.name\n" +
		"    status:    \"active\"\n" +
		"    createdAt: now\n" +
		"    createdBy: actor.userId\n" +
		"  }\n" +
		"}"

	fn, err := tryParseNewFunctionSyntax("mutationCreateItemBlockComment", "mutation", src, "catalog.mutations.memql", registry)
	require.NoError(t, err, "struct mutation with `func (Mutation)` in a /* */ comment must still load")
	require.NotNil(t, fn)
	require.Equal(t, "mutation", fn.FunctionKind)
}

// The slicer must extract exactly the one real struct construct (0
// skips) even when a `func (Query)` token sits in a preceding comment.
func TestExtractFunctionSlices_IgnoresFuncTokenInComment(t *testing.T) {
	src := "use catalog.concepts.{ item }\n\n" +
		"// not a `func (Query)` procedural form\n" +
		"query item queryRecentItemsSlice {\n" +
		"  filter  row => row.status == \"active\"\n" +
		"  shape   item\n" +
		"}\n\n" +
		"/* func (Mutation) commentedWrite(ctx any) error */\n" +
		"mutation item mutationWriteItemSlice {\n" +
		"  args { partitionId string @required }\n" +
		"  insert { id: args.partitionId status: \"active\" createdAt: now createdBy: actor.userId }\n" +
		"}"

	slices := ExtractFunctionSlices(src)
	require.Len(t, slices, 2, "exactly the two real constructs must be sliced, not the comment tokens")

	names := []string{slices[0].Name, slices[1].Name}
	require.Contains(t, names, "queryRecentItemsSlice")
	require.Contains(t, names, "mutationWriteItemSlice")
}

// A genuine (non-comment) procedural function must still be detected:
// BlankComments only touches comment bytes, so the real `func (Builtin) ...`
// header is untouched and extracted.
func TestExtractFunctionSlices_RealProceduralStillParses(t *testing.T) {
	src := "func (Builtin) realBuiltinFn(ctx any) (any, error) {\n" +
		"  return concept==v1:catalog:item, nil\n" +
		"}"

	slices := ExtractFunctionSlices(src)
	require.Len(t, slices, 1, "a genuine procedural func must still be sliced")
	require.Equal(t, "realBuiltinFn", slices[0].Name)
	require.True(t, strings.HasPrefix(strings.TrimSpace(slices[0].Source), "func (Builtin)"))
}

// BlankComments unit coverage: comment markers inside string literals
// survive; comment content is blanked to spaces; byte length + line
// count are preserved; a real header outside any comment is untouched.
func TestBlankComments_Behaviour(t *testing.T) {
	in := "func (Query) foo() {\n" +
		"  // func (Mutation) not real\n" +
		"  x := \"// not a comment\"\n" +
		"  /* func (Logic) also not real */\n" +
		"}"
	out := languageParser.BlankComments(in)

	require.Equal(t, len(in), len(out), "byte length must be preserved")
	require.Equal(t, strings.Count(in, "\n"), strings.Count(out, "\n"), "newlines must be preserved")

	// The real header is outside any comment -> untouched.
	require.Contains(t, out, "func (Query) foo()")
	// The string literal's `// not a comment` survives.
	require.Contains(t, out, "\"// not a comment\"")
	// The commented-out receiver tokens are gone.
	require.NotContains(t, out, "func (Mutation)")
	require.NotContains(t, out, "func (Logic)")
}
