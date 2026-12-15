package repo

import (
	"os"
	"strings"
	"testing"
)

// root is the repository's root, two folders up from this package.
const root = "../.."

// TestOnlyTheNodeProgramAtTheRoot holds this repository to its layout: a
// package's tests sit in its folder, the checks of the repository's own rules
// in tests/repo, and the only Go file at the repository root is main.go, the
// node program.
func TestOnlyTheNodeProgramAtTheRoot(t *testing.T) {
	if _, err := os.Stat(root + "/go.work"); err != nil {
		t.Fatalf("the repository root should be two folders up, with its go.work: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read the repository root: %v", err)
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && e.Name() != "main.go" {
			t.Errorf("%s is a Go file at the repository root: put it next to what it tests, or in tests/", e.Name())
		}
	}
}
