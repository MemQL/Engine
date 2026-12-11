package memql

// description_flip_kinds_test.go -- per-kind precedence pins: every
// converter resolves /// over @description, and falls back to @description
// when there is no ///.

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

func parseKind(t *testing.T, src string) *languageParser.File {
	t.Helper()
	normalised, err := languageParser.NormaliseAll(src)
	if err != nil {
		t.Fatalf("NormaliseAll: %v", err)
	}
	file, err := languageParser.ParseFile(normalised)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	return file
}
