package memql

import (
	"log/slog"
	"os"
	"testing"
	"testing/fstest"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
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

func TestResolveFileWithSignatureConcepts_AmbientDomain(t *testing.T) {
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	resolver := NewConceptResolver(memoryNodes.DefaultRegistry())

	// The resolver consumes only file.Uses + the signature-concept list,
	// so a bare File models "no imports" directly.
	// Without the domain the bare `account` signature is ambiguous
	// (v1:accounts:account and v1:identity:account).
	if err := resolver.ResolveFileWithSignatureConceptsInDomain(&languageParser.File{}, "v1", []string{"account"}, "", ""); err == nil {
		t.Error("ambiguous signature concept with no domain: want error, got nil")
	}
	// The ambient domain disambiguates. `accounts` carries no namespace.pin,
	// so its declared namespace IS the directory -- the two arguments coincide
	// for an unpinned domain, and the scope gate wants both stated.
	if err := resolver.ResolveFileWithSignatureConceptsInDomain(&languageParser.File{}, "v1", []string{"account"}, "accounts", "accounts"); err != nil {
		t.Errorf("ambient domain must disambiguate the signature concept: %v", err)
	}
}

// singleUseImportFixtureDomain lays out what the single-use-import binding
// must never apply to: files of SIGNATURE-bound queries and mutations whose
// only `use` line imports one concept of another domain
// (v1:platform:globalVariable). The queries file reads the imported concept
// in one query of its own, which is what such an import is for.
const singleUseImportFixtureDomain = "catalog"

const singleUseImportFixtureConcepts = `/// A catalog row.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept item {
  ownerUserId  string!  @description("The row's owner.")
  title        string!  @description("A display title.")
}

/// A row that hangs off an item.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept entry {
  itemId  string!  @description("The v1:catalog:item.id this entry belongs to.")
  note    string   @description("Free text.")
}
`

const singleUseImportFixtureQueries = `use platform.concepts.{ globalVariable }

/// The caller's items.
@actor
query item itemsForOwner {
  filter  row => row.ownerUserId == actor.userId
  paginate 50
}

/// Items with one title.
query item itemsByTitle {
  args {
    title  string!
  }
  filter  row => row.title == args.title
  paginate 50
}

/// The entries of one item.
query entry entriesForItem {
  args {
    itemId  string!
  }
  filter  row => row.itemId == args.itemId
  paginate 50
}

/// The global variables of one name: the query the import is for.
query globalVariable catalogVariablesNamed {
  args {
    name  string!
  }
  filter  row => row.name == args.name
  paginate 50
}
`

const singleUseImportFixtureMutations = `use platform.concepts.{ globalVariable }

/// Insert an item.
@actor
mutation item createCatalogItem {
  args {
    itemId  string!
    title   string!
  }
  insert {
    id: args.itemId
    args.title
    ownerUserId: actor.userId
  }
}

/// Update an entry's note.
mutation entry updateCatalogEntry {
  args {
    entryId  string!
    note     string
  }
  update {
    id: args.entryId
    args.note
  }
}
`

// mountSingleUseImportFixture mounts the fixture domain and restores the
// process-wide concept registry afterwards.
func mountSingleUseImportFixture(t *testing.T) {
	t.Helper()
	before := memoryNodes.All()
	memqldsl.RegisterTree(singleUseImportFixtureDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(singleUseImportFixtureConcepts)},
		"queries.memql":   {Data: []byte(singleUseImportFixtureQueries)},
		"mutations.memql": {Data: []byte(singleUseImportFixtureMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(singleUseImportFixtureDomain)
		memoryNodes.ReplaceAll(before)
	})
}

// TestSignatureBindingBeatsSingleUseImport pins the precedence rule: a
// construct whose binding lives in its SIGNATURE must never take the
// single-use-import binding, whatever use lines its file carries. In the
// fixture each file keeps exactly one (cross-domain) use line, so without the
// gate every query and mutation there would bind v1:platform:globalVariable
// -- and ensureBoundConceptFilter would inject that into the queries' row
// filters. The mutations pin the flip side: their BoundConcept matches the
// signature (the mutation executor writes MutationTemplate.Concept).
func TestSignatureBindingBeatsSingleUseImport(t *testing.T) {
	mountSingleUseImportFixture(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := LoadUnifiedConcepts(logger); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	registry := newFunctionRegistry()
	if _, _, err := LoadUnifiedFunctions(logger, registry, memoryNodes.DefaultRegistry()); err != nil {
		t.Fatalf("LoadUnifiedFunctions: %v", err)
	}

	for name, want := range map[string]string{
		"itemsForOwner":      "v1:catalog:item",
		"itemsByTitle":       "v1:catalog:item",
		"entriesForItem":     "v1:catalog:entry",
		"createCatalogItem":  "v1:catalog:item",
		"updateCatalogEntry": "v1:catalog:entry",
	} {
		fn, err := registry.Get(name)
		if err != nil {
			t.Errorf("%s: not registered: %v", name, err)
			continue
		}
		if fn.BoundConcept != want {
			t.Errorf("%s: BoundConcept=%q, want %q (signature must beat the single-use import)", name, fn.BoundConcept, want)
		}
	}

	// The single-use binding must also never bind a signatureless
	// non-query/mutation construct: the identity sweeps' logic file
	// keeps a single platform use line and stays unbound.
	fn, err := registry.Get("accountDeletionSweep")
	if err != nil {
		t.Fatalf("accountDeletionSweep: %v", err)
	}
	if fn.BoundConcept != "" {
		t.Errorf("accountDeletionSweep: BoundConcept=%q, want empty (the single-use binding is query/mutation-only)", fn.BoundConcept)
	}
}
