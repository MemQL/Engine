package automations

import (
	"reflect"
	"testing"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/baseregistry"
)

func newTestFunctionRegistry() *memql.FunctionRegistry {
	return &memql.FunctionRegistry{Registry: baseregistry.New[memql.Function]("function",
		func(f *memql.Function) *memql.Function { c := *f; return &c }, nil)}
}

func TestFunctionSourceResolvesNamesKindsAndNestedCalls(t *testing.T) {
	fns := newTestFunctionRegistry()
	for _, fn := range []*memql.Function{
		{Name: "lookup", FunctionKind: "query"},
		{Name: "notify", Type: memql.FunctionTypeBuiltin},
		{Name: "write", FunctionKind: "mutation", BoundConcept: "v1:t:thing"},
		{Name: "visit", FunctionKind: "logic", LogicBody: []map[string]any{
			{"function": map[string]any{"name": "lookup"}},
			{"forEach": map[string]any{"do": []map[string]any{{"parallel": map[string]any{"branches": []any{
				map[string]any{"block": map[string]any{"steps": []any{map[string]any{"function": map[string]any{"name": "write"}}}}},
			}}}}}},
		}},
	} {
		fn.Origin = "unified:harbor/functions.memql"
		if err := fns.Upsert(fn); err != nil {
			t.Fatal(err)
		}
	}
	reg := NewFunctionSource(fns).Registry()
	for name, kind := range map[string]string{"lookup": ConstructQuery, "notify": ConstructBuiltin, "write": ConstructMutation, "visit": ConstructLogic} {
		if reg[name].ConstructKind != kind || !reflect.DeepEqual(reg[name], reg["harbor."+name]) {
			t.Errorf("%s resolves to %+v and %+v", name, reg[name], reg["harbor."+name])
		}
	}
	if got := reg["visit"].Calls; !reflect.DeepEqual(got, []string{"lookup", "write"}) {
		t.Fatalf("nested calls: %v", got)
	}
	if reg["write"].Concept != "v1:t:thing" || reg["write"].Write != nil {
		t.Fatalf("unmodeled mutation: %+v", reg["write"])
	}
	if len(NewFunctionSource(nil).Registry()) != 0 {
		t.Fatal("nil function registry should have no resolved calls")
	}
}

func TestMutationTemplateWrites(t *testing.T) {
	arg, err := parser.ParseV1Expression("args.status")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &memql.FunctionMutationTemplate{PayloadTemplate: map[string]any{
		"status": arg, "label": "new", "count": 3, "note": nil,
	}, NoUnsetFields: []string{"note"}, CreateOnlyFields: []string{"label"}}
	want := &WriteSpec{Kind: "insert", NewRow: true, Fields: map[string]FieldValue{
		"status": {Arg: "status"}, "label": {Literal: "new", HasLiteral: true}, "count": {Literal: int64(3), HasLiteral: true}, "note": {HasLiteral: true},
	}}
	if got := writeSpecOf(tmpl, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("insert: %+v, want %+v", got, want)
	}
	tmpl.IDTemplate = arg
	c := &concept.Concept{Relationships: []concept.RelationshipDefinition{{Field: "status", Direction: "outgoing"}}}
	spec := writeSpecOf(tmpl, c)
	for _, k := range []string{"note", "label", "status"} {
		v, ok := spec.Fields[k]
		if !ok || v.HasLiteral || v.Arg != "" {
			t.Errorf("rewritten field %q = %+v (present %v)", k, v, ok)
		}
	}
	tmpl.ScrubPii = true
	if v := writeSpecOf(tmpl, nil).Fields["count"]; v.HasLiteral {
		t.Fatal("unknown PII fields retained a literal")
	}
	tmpl = &memql.FunctionMutationTemplate{PayloadTemplate: arg, PayloadOverlayTemplate: map[string]any{"status": arg}}
	if got := writeSpecOf(tmpl, nil); got.NewRow || got.Fields["status"].Arg != "status" {
		t.Fatalf("splat with overlay: %+v", got)
	}
}

type countingConcepts struct {
	concept.Registry
	reads int
}

func (c *countingConcepts) Get(name string) (*concept.Concept, error) {
	if name == "v1:t:thing" {
		c.reads++
	}
	return c.Registry.Get(name)
}

func TestLoadBuildsOneFunctionSourcePerPass(t *testing.T) {
	fns := newTestFunctionRegistry()
	err := fns.Upsert(&memql.Function{Name: "writeRow", FunctionKind: "mutation", BoundConcept: "v1:t:thing", Origin: "unified:harbor/mutations.memql"})
	if err != nil {
		t.Fatal(err)
	}
	concepts := &countingConcepts{Registry: concept.NewRegistry(nil)}
	l := NewLoader(LoaderOptions{Functions: fns, Registry: concepts})
	tree := loopTree(`@trigger(schedule="0 */10 * * * *")
automation first {
  value := "first"
}
@trigger(schedule="0 */20 * * * *")
automation second {
  value := "second"
}`)
	// The function source reads the mutation concept for each resolvable name.
	// The compiler and the loop check share this snapshot across the tree.
	for i := 1; i <= 2; i++ {
		loaded, err := l.LoadFromTree(tree)
		if err != nil || len(loaded) != 2 {
			t.Fatalf("load %d: %d automations, %v", i, len(loaded), err)
		}
		if want := i * len(fns.LookupIndex()); concepts.reads != want {
			t.Fatalf("load %d: read the mutation concept %d times, want %d", i, concepts.reads, want)
		}
	}
}
