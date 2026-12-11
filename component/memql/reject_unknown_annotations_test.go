package memql

import (
	"strings"
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// TestBuiltinDeclToFunction_RejectsUnknownAnnotation locks in that an unknown
// annotation on a builtin is refused -- at parse time, by the annotation
// registry, so the converter only ever sees a legal set.
func TestBuiltinDeclToFunction_RejectsUnknownAnnotation(t *testing.T) {
	src := "@executor(\"integration.probe.scoreRow\")\n@bogusBuiltinAnno\nbuiltin probeScore {\n}\n"

	_, err := languageParser.ParseBuiltinDecl(src)
	if err == nil {
		t.Fatalf("expected unknown annotation @bogusBuiltinAnno to be rejected")
	}
	if !strings.Contains(err.Error(), "unknown annotation @bogusBuiltinAnno on a builtin") || !strings.HasSuffix(err.Error(), "[annotation_unknown]") {
		t.Fatalf("expected the registry's unknown-annotation refusal naming @bogusBuiltinAnno, got: %v", err)
	}
}

// TestBuiltinDeclToFunction_AcceptsSupported guards against over-rejection.
func TestBuiltinDeclToFunction_AcceptsSupported(t *testing.T) {
	decl := &languageParser.BuiltinDecl{
		Name: "probeScore",
		Attributes: []*languageParser.Attribute{
			{Name: "description", Value: "score a row"},
			{Name: "executor", Value: "integration.probe.scoreRow"},
		},
	}

	if _, err := builtinDeclToFunction(decl, "dsl/probe/builtins.memql"); err != nil {
		t.Fatalf("builtinDeclToFunction: %v", err)
	}
}
