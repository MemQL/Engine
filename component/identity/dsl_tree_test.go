package identity

import (
	"errors"
	"io/fs"
	"testing"

	languageAst "github.com/MemQL/Engine/component/language/ast"
	languageCompiler "github.com/MemQL/Engine/component/language/compiler"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	"github.com/MemQL/Engine/dsl"
)

// parsedTree is the embedded tree as the engine reads it at boot: each file
// through the edition its domain declares, then the compiler's rewriters and
// the parser, keyed by its root-relative path. A file with no procedural
// construct (shapes, builtins) parses to nothing and is left out. Any other
// failure stops the test, so what a caller measures comes from the parsed tree
// and never from a file that failed to parse.
func parsedTree(t *testing.T) map[string]*languageAst.File {
	t.Helper()
	root := dsl.Tree()
	paths, err := dslfs.WalkMemqlFiles(root)
	if err != nil {
		t.Fatalf("walking the embedded tree: %v", err)
	}
	lines, problems := languageParser.ResolveLanguageLines(root, dsl.EmbeddedTree{})
	if len(problems) > 0 {
		t.Fatalf("the embedded tree's language lines: %v", problems)
	}
	files := make(map[string]*languageAst.File, len(paths))
	for _, p := range paths {
		content, err := fs.ReadFile(root, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		content, err = lines.Prepare(p, content)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		file, err := languageCompiler.ParseFileSource(string(content))
		if errors.Is(err, languageParser.ErrEmptyInput) {
			continue
		}
		if err != nil {
			t.Fatalf("%s did not parse, so nothing measured from the tree can be trusted: %v", p, err)
		}
		files[p] = file
	}
	return files
}
