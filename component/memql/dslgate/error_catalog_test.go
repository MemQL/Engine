package dslgate

import (
	"strings"
	"testing"
)

// TestErrorCatalogFunctionNeedsNoBuiltinImport: a call of the catalog function
// error() needs no import while no domain declares a builtin of that name.
func TestErrorCatalogFunctionNeedsNoBuiltinImport(t *testing.T) {
	files := map[string]string{
		"common/builtins.memql": "@executor(\"note\")\nbuiltin note {\n message string!\n}\n",
		"demo/logic.memql":      `logic requireValue { return error("value is required") }`,
	}
	if got := gateOn(t, files); len(got) != 0 {
		t.Fatalf("catalog error call needs no import: %v", got)
	}
	// Restoring the conflicting declaration must reproduce the import demand.
	files["common/builtins.memql"] += "\n@executor(\"error\")\nbuiltin error {\n message string!\n}\n"
	got := gateOn(t, files)
	if len(got) != 1 || !strings.Contains(got[0].Detail, "use common.builtins.{ error }") {
		t.Fatalf("restoring the duplicate builtin did not reproduce the import error: %v", got)
	}
}
