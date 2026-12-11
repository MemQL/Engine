package automations

import (
	"strings"
	"testing"
)

func writesReg() Registry {
	return Registry{
		"advance": {ConstructKind: ConstructMutation, Concept: "v1:x:request", Write: &WriteSpec{
			Kind: "update", Fields: map[string]FieldValue{
				"status": {Arg: "status"},
				"stamp":  {Literal: "advance", HasLiteral: true},
			},
		}},
		"record": {ConstructKind: ConstructMutation, Concept: "v1:x:event", Write: &WriteSpec{Kind: "insert", NewRow: true}},
		"bare":   {ConstructKind: ConstructMutation, Concept: "v1:x:bare"},
		"orphan": {ConstructKind: ConstructMutation},
		"lookup": {ConstructKind: ConstructQuery},
		"send":   {ConstructKind: ConstructBuiltin},
		"route":  {ConstructKind: ConstructLogic, Calls: []string{"lookup", "advance", "send"}},
		"outer":  {ConstructKind: ConstructLogic, Calls: []string{"route", "record", "missing"}},
		"loopA":  {ConstructKind: ConstructLogic, Calls: []string{"loopB", "advance"}},
		"loopB":  {ConstructKind: ConstructLogic, Calls: []string{"loopA", "record"}},
	}
}

func writeKeys(ws []Write) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.Concept + " " + w.Mutation + " via " + strings.Join(w.Path, " -> ")
	}
	return out
}

func TestUnionWrites_ADirectMutationIsItsOwnPath(t *testing.T) {
	got := UnionWrites([]string{"advance"}, writesReg())
	if len(got) != 1 {
		t.Fatalf("writes = %v, want the one update", writeKeys(got))
	}
	w := got[0]
	if w.Concept != "v1:x:request" || w.Mutation != "advance" || strings.Join(w.Path, ",") != "advance" {
		t.Fatalf("write = %+v, want v1:x:request by advance with the path [advance]", w)
	}
	if w.Spec.Kind != "update" || w.Spec.Fields["status"].Arg != "status" || w.Spec.Fields["stamp"].Literal != "advance" {
		t.Errorf("spec = %+v, want the mutation's own write", w.Spec)
	}
}

func TestUnionWrites_ThroughLogicCarriesThePath(t *testing.T) {
	got := writeKeys(UnionWrites([]string{"outer"}, writesReg()))
	want := []string{
		"v1:x:event record via outer -> record",
		"v1:x:request advance via outer -> route -> advance",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("writes =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestUnionWrites_TerminatesOnALogicCycle(t *testing.T) {
	got := writeKeys(UnionWrites([]string{"loopA"}, writesReg()))
	want := []string{
		"v1:x:event record via loopA -> loopB -> record",
		"v1:x:request advance via loopA -> advance",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("a logic cycle must neither loop nor swallow a write:\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Each name reports the writes it reaches, so two names reaching one mutation
// give two paths, and the result is sorted whatever order the names came in:
// the graph built from it is printed in a refusal and must read the same on
// every boot.
func TestUnionWrites_SortedAndOrderIndependent(t *testing.T) {
	a := writeKeys(UnionWrites([]string{"route", "outer", "advance", "outer"}, writesReg()))
	b := writeKeys(UnionWrites([]string{"advance", "outer", "route"}, writesReg()))
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("the union depends on the order of the names:\n  %s\nvs\n  %s", strings.Join(a, "\n  "), strings.Join(b, "\n  "))
	}
	want := []string{
		"v1:x:event record via outer -> record",
		"v1:x:request advance via advance",
		"v1:x:request advance via outer -> route -> advance",
		"v1:x:request advance via route -> advance",
	}
	if strings.Join(a, "\n") != strings.Join(want, "\n") {
		t.Fatalf("writes =\n  %s\nwant\n  %s", strings.Join(a, "\n  "), strings.Join(want, "\n  "))
	}
}

// A mutation that declares no write is still a write of its concept -- the
// graph reads an empty spec as a write it knows nothing about -- while one
// with no concept writes nothing the graph can name.
func TestUnionWrites_AMutationWithoutASpecOrAConcept(t *testing.T) {
	got := UnionWrites([]string{"bare", "orphan", "lookup", "send", "missing"}, writesReg())
	if len(got) != 1 || got[0].Concept != "v1:x:bare" || got[0].Spec.Kind != "" || got[0].Spec.Fields != nil {
		t.Fatalf("writes = %+v, want only v1:x:bare, with an empty spec", got)
	}
}

// The spec a Write carries is a copy: a caller that refines it (the graph
// resolves Arg fields against a call site) must not rewrite the registry.
func TestUnionWrites_SpecIsACopy(t *testing.T) {
	reg := writesReg()
	got := UnionWrites([]string{"advance"}, reg)
	got[0].Spec.Fields["status"] = FieldValue{Literal: "done", HasLiteral: true}
	if reg["advance"].Write.Fields["status"].HasLiteral {
		t.Fatal("editing a Write's spec edited the registry's")
	}
}
