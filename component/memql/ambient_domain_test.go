package memql

import (
	"testing"
)

// Constructs of a file's own domain are ambient -- in scope with no `use`
// line.

func TestDomainFromFilePath(t *testing.T) {
	cases := map[string]string{
		"catalog/queries.memql":                     "catalog",
		"probe/mutations.memql":                     "probe",
		"deployment/v1/x.memql":                     "deployment", // a version directory is skipped
		"queries.memql":                             "",
		"./identity/mutations.memql":                "identity",
		"a/b/catalog/queries.memql":                 "catalog",
		"unified:test/queries.memql:recordsForItem": "test",
		"dryrun:probe/automations.memql:bootstrap":  "probe",
		"test/queries.memql:recordsForItem":         "test",
	}
	for in, want := range cases {
		if got := DomainFromFilePath(in); got != want {
			t.Errorf("DomainFromFilePath(%q) = %q, want %q", in, got, want)
		}
	}
}
