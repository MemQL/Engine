package memql

import (
	"testing"

	languageAst "github.com/MemQL/Engine/component/language/ast"
)

// TestSeedDeclASTToInternal_VersionDefault pins the default at the call
// site: a seedDeclASTToInternal that sets `version: decl.Version` must
// fail here, so the test goes through the converter rather than calling
// coalesceSeedVersion directly.
func TestSeedDeclASTToInternal_VersionDefault(t *testing.T) {
	absent := &languageAst.SeedDecl{Name: "probe"}
	got, err := seedDeclASTToInternal(absent)
	if err != nil {
		t.Fatalf("seedDeclASTToInternal without version: %v", err)
	}
	if got.version != "1.0.0" {
		t.Errorf("seed version = %q, want the 1.0.0 default", got.version)
	}

	explicit := &languageAst.SeedDecl{Name: "probe", Version: "2.0.0"}
	got, err = seedDeclASTToInternal(explicit)
	if err != nil {
		t.Fatalf("seedDeclASTToInternal with explicit version: %v", err)
	}
	if got.version != "2.0.0" {
		t.Errorf("seed version = %q, want the explicit 2.0.0", got.version)
	}
}
