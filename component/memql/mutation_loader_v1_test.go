package memql

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// mutation_loader_v1_test.go -- the function loader building a mutation's
// template from its edition-2026 parse.
//
// The loader builds every mutation's template with newMutationTemplateV1 from
// the parsed nodes (MutationStmt.PayloadExpr and the four slots); nothing
// reads PayloadRaw's text. The fixture tree below covers every write-block
// shape, and mutation_tree_v1_db_test.go runs it against a real engine.

const v1TreeFixtureDomain = "mutvone"

// v1TreeFixtureConcepts is the fixture's one concept: scalars, a list, and a
// nested object, each row its writer's own, which every mutation below stamps.
const v1TreeFixtureConcepts = `
/// The row the edition-2026 mutation tests write.
@rowAuthz(owner="ownerUserId")
concept probe {
  ownerUserId  string!   @description("The caller, stamped from the actor.")
  title        string!   @description("A required field.")
  status       string    @description("An optional field.")
  note         string    @description("A field with a ?? default.")
  count        int       @description("A number with a ?? default.")
  done         bool      @description("A literal boolean.")
  tags         []string  @description("A list built from optional args.")
  ref          string    @description("A composed string.")
  label        string    @description("A conditional value.")
  details {
    source  string  @description("A nested value with a ?? default.")
    depth   int     @description("A nested literal.")
  }
}
`

// v1TreeFixtureMutations covers every write-block shape: a longhand insert
// with bare mirrors, `??`, a composite hashed id, a list and a nested object;
// accept/stamp nested in a write block and in the bare top-level form; an
// update read-merging the fields it names; and a payload splat re-stamped by
// its overlay.
const v1TreeFixtureMutations = `
/// A longhand insert.
@actor
mutation probe createProbe {
  args {
    probeId  string!
    title    string!
    status   string
    note     string
    count    int
    tagA     string
    tagB     string
    source   string
  }
  insert {
    id: "p-" + hash(args.probeId + ":" + args.title)
    args.title
    args.status
    note: args.note ?? "none"
    count: args.count ?? 0
    done: false
    tags: [args.tagA, args.tagB, "fixed"]
    details: { source: args.source ?? "import", depth: 1 }
    label: args.status == "active" ? "LIVE" : "IDLE"
    ref: "ref-" + args.probeId
    ownerUserId: actor.userId
  }
}

/// accept / stamp inside the write block.
@actor
mutation probe createProbeAccepted {
  args {
    probeId  string!
    title    string!
    status   string
    count    int
  }
  insert {
    accept { title, status, count }
    stamp {
      id: args.probeId
      ownerUserId: actor.userId
      note: args.status ?? "draft"
      done: true
    }
  }
}

/// The bare accept / stamp form: no write block, so an insert.
@actor
mutation probe createProbeBare {
  args {
    probeId  string!
    title    string!
  }
  accept { title }
  stamp {
    id: args.probeId
    ownerUserId: actor.userId
    status: "bare"
  }
}

/// An update: a read-merge write of the fields the call names.
@actor
@mergeFields("details")
mutation probe updateProbe {
  args {
    probeId  string!
    note     string
    status   string
  }
  update {
    id: args.probeId
    args.note
    status: args.status ?? "updated"
    details: { depth: 2 }
    ownerUserId: actor.userId
  }
}

/// A payload splat, re-stamped by its overlay.
@actor
mutation probe replaceProbe {
  args {
    probeId  string!
    payload  object!
  }
  update {
    id: args.probeId
    args.payload
    ownerUserId: actor.userId
  }
}
`

const v1TreeFixtureOrigin = "unified:" + v1TreeFixtureDomain + "/mutations.memql"

// mountV1TreeFixture registers the fixture domain's concept and restores the
// process-wide concept registry afterwards (see mountTraversalFixture for why
// both halves are needed). Only concepts.memql is mounted: the mutations are
// loaded by the test itself, once per grammar.
func mountV1TreeFixture(t *testing.T) {
	t.Helper()
	before := memorynodes.All()
	memqldsl.RegisterTree(v1TreeFixtureDomain, fstest.MapFS{
		"memql.toml":     languageLineFile(),
		"concepts.memql": {Data: []byte(v1TreeFixtureConcepts)},
	})
	t.Cleanup(func() {
		memqldsl.UnregisterTree(v1TreeFixtureDomain)
		memorynodes.ReplaceAll(before)
	})
}

// loadV1TreeMutations loads every mutation of src through the loader's own
// entry point (dispatchPerConstructParser, as LoadUnifiedFunctions does).
func loadV1TreeMutations(t *testing.T, src string, registry memorynodes.Registry) map[string]*Function {
	t.Helper()
	out := map[string]*Function{}
	for _, slice := range ExtractFunctionSlices(src) {
		if slice.Kind != languageParser.FunctionTypeMutation {
			continue
		}
		fn, err := dispatchPerConstructParser(slice, v1TreeFixtureOrigin, registry)
		require.NoErrorf(t, err, "load %s", slice.Name)
		require.NotNil(t, fn.MutationTemplate)
		out[slice.Name] = fn
	}
	require.Len(t, out, 5, "the fixture declares five mutations")
	return out
}

// TestV1TreeFixtureParses: the fixture parses -- each mutation's payload a v1
// map literal of explicit entries (the bare mirrors and accept names expanded
// by the rewriter) and its id a v1 node.
func TestV1TreeFixtureParses(t *testing.T) {
	for _, slice := range ExtractFunctionSlices(v1TreeFixtureMutations) {
		normalised, err := languageParser.NormaliseAll(slice.Source)
		require.NoError(t, err)
		file, err := languageParser.ParseFile(normalised)
		require.NoErrorf(t, err, "%s", slice.Name)
		fn := file.Definitions[0].(*languageParser.FunctionDef)
		stmt := fn.Body.(*languageParser.MutationStmt)
		payload, ok := stmt.PayloadExpr.(*ast.MapExpr)
		require.Truef(t, ok, "%s: payload is %T", slice.Name, stmt.PayloadExpr)
		for _, en := range payload.Entries {
			require.NotContainsf(t, en.Key, ".", "%s: a key-less mirror reached the map", slice.Name)
		}
		_, isNode := stmt.IDTemplate.(ast.ExpressionNode)
		require.Truef(t, isNode, "%s: the id slot is a v1 node", slice.Name)
	}
}

// TestLoaderRunsSensitiveFieldGateOnAV1Template: the sensitive-field gate
// refuses, at load, a mutation writing an @serverSet field from caller args.
func TestLoaderRunsSensitiveFieldGateOnAV1Template(t *testing.T) {
	concept := mustConcept(t, `
concept Item {
  name    string  @required
  status  string  @serverSet
}
`, "v1/catalog/item")
	registry := conceptRegistry(concept)
	src := `mutation item mutBad {
  args {
    name    string!
    status  string
  }
  insert {
    args.name
    args.status
  }
}`
	_, err := tryParseNewFunctionSyntax("mutBad", "mutation", src, "unified:catalog/mutations.memql", registry)
	require.Error(t, err)
	require.Contains(t, err.Error(), "@serverSet")
}

// TestLoaderRefusesAV1ValueAtLoad: a v1 mutation value the position cannot
// evaluate is a load error (a baseloader Skip strict boot refuses), not a
// failure on the first call.
func TestLoaderRefusesAV1ValueAtLoad(t *testing.T) {
	_, err := tryParseNewFunctionSyntax("mutUnbound", "mutation", `mutation item mutUnbound {
  args {
    name  string!
  }
  insert {
    name: args.name
    status: active
  }
}`, "unified:catalog/mutations.memql", conceptRegistry(mustConcept(t, "concept Item {\n  name string\n  status string\n}\n", "v1/catalog/item")))
	require.Error(t, err)
	require.Contains(t, err.Error(), "reads `active`, which it does not bind")
}

// TestCanonicalIdQuotedShortNameResolves: `canonicalId(x, "item")` -- the
// quoted spelling, because an edition-2026 expression resolves no bare name --
// resolves at load exactly as the bare `canonicalId(x, item)` does; a quoted
// canonical id is untouched; and a quoted short name the file cannot bind is
// the same load error the bare one is. Unresolved, a quoted short name would
// name nothing: the engine knows a concept by its canonical id.
func TestCanonicalIdQuotedShortNameResolves(t *testing.T) {
	registry := newMemoryRegistry(map[string]*memorynodes.Concept{
		"v1:catalog:item": {Name: "v1:catalog:item"},
	})
	r := NewConceptResolver(registry)
	header := "use catalog.concepts.{ item }\n"
	for _, tc := range []struct{ in, want string }{
		{`id: hash(canonicalId(args.c, item))`, `id: hash(canonicalId(args.c, "v1:catalog:item"))`},
		{`id: hash(canonicalId(args.c, "item"))`, `id: hash(canonicalId(args.c, "v1:catalog:item"))`},
		{`id: hash(canonicalId(args.c, "v1:catalog:item"))`, `id: hash(canonicalId(args.c, "v1:catalog:item"))`},
	} {
		got, err := r.ResolveCanonicalIdConceptRefsInNamespace(header+tc.in, "other", "other")
		require.NoError(t, err, tc.in)
		require.Equal(t, header+tc.want, got)
	}
	_, err := r.ResolveCanonicalIdConceptRefsInNamespace(header+`id: canonicalId(args.c, "itme")`, "other", "other")
	require.ErrorContains(t, err, `concept "itme" is neither imported nor a same-domain concept`)
}

// corpusFiles reads the tree the engine loads, as it is or as the codemod
// leaves it -- CollectPredicates over every file, then RewriteExpressions per
// file, which is what memqlmigrate --rewrite=expressions runs. The tree is
// migrated, so the rewrite is its idempotence check as much as anything.
func corpusFiles(t *testing.T, migrated bool) []baseloader.RawFile {
	t.Helper()
	files := baseloader.ReadAll(nil)
	require.NotEmpty(t, files, "the tree reads no .memql file")
	if !migrated {
		return files
	}
	byPath := make(map[string][]byte, len(files))
	for _, f := range files {
		byPath[f.Path] = []byte(f.Content)
	}
	preds, err := languageParser.CollectPredicates(byPath)
	require.NoError(t, err)
	for i, f := range files {
		out, err := languageParser.RewriteExpressions([]byte(f.Content), preds)
		require.NoErrorf(t, err, "the codemod refuses %s", f.Path)
		files[i].Content = string(out)
	}
	return files
}
