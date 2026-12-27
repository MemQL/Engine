package memql

// instance_owner_gate_test.go -- each test of the wall between accounts runs once more on an
// instance whose organization has an owner of its own (TestTheWallStandsWithTwoOwners). It needs no
// database: it reads the names of the tests in their files.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// wallTestsOnce is each test in those files that asks no instance, and what it asks about.
var wallTestsOnce = map[string]string{
	"TestTheStreamMemosChildLastsOneWindow":         "how long an answer is kept",
	"TestBoundaryMayJudgeIsTheJudgedTestWithNoRead": "what a caller brings along, before anything is read",
}

func TestEachTestOfTheWallIsRunWithTwoOwners(t *testing.T) {
	named := map[string]int{}
	for _, test := range wallTests {
		named[testName(test)]++
	}
	for name := range wallTestsOnce {
		named[name]++
	}
	files, err := filepath.Glob("client_boundary*_db_test.go")
	require.NoError(t, err)
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, declared := range parsed.Decls {
			fn, isFunc := declared.(*ast.FuncDecl)
			if !isFunc || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			if named[fn.Name.Name] != 1 {
				t.Errorf("%s: put %s into wallTests, once, or into wallTestsOnce if it asks no instance", file, fn.Name.Name)
			}
			delete(named, fn.Name.Name)
		}
	}
	require.Empty(t, named, "no test of %v has this name", files)
}
