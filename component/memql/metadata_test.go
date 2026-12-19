package memql

import (
	"reflect"
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

func TestSignatureTranslationPreservesDocumentationAndLiterals(t *testing.T) {
	src := `/// Save a thing. Keep thing.name.
///
// More about thing.
@description("A thing. See \"thing.name\" on a
second line with thing.id.")
/* thing. */ thing.name + "thing.name" + otherthing.name + thing.id`
	want := `/// Save a thing. Keep thing.name.
///
// More about thing.
@description("A thing. See \"thing.name\" on a
second line with thing.id.")
/* thing. */ payload.name + "thing.name" + otherthing.name + payload.id`
	if got := translateSignatureConceptPathsToPayload(src, "thing"); got != want {
		t.Errorf("translated source:\n%s\nwant:\n%s", got, want)
	}
}

func TestLoadedMutationDocumentation(t *testing.T) {
	for _, tc := range []struct{ name, header, doc, description string }{
		{"attached", "/// Add a thing.\n///\n/// See thing.name.\n// Internal note.\n@description(\"Fallback.\")", "Add a thing.\nSee thing.name.", "Add a thing.\nSee thing.name."},
		{"detached", "/// Detached.\n\n@description(\"Register a thing.\")", "", "Register a thing."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.header + `
mutation thing createThing {
  args {
    /// Identifier for this thing.
    thingId string!
    /// Value of thing.name.
    name string!
  }
  insert {
    id: args.thingId
    name: args.name
  }
}`
			f, err := tryParseNewFunctionSyntax("createThing", "mutation", src, "common/mutations.memql", dotAccessLoadRegistry())
			if err != nil {
				t.Fatal(err)
			}
			if f.Description != tc.description || f.DocComment != tc.doc {
				t.Errorf("description %q, attached %q, want %q and %q", f.Description, f.DocComment, tc.description, tc.doc)
			}
			for _, a := range f.ArgsSchema.Fields {
				want := map[string]string{"thingId": "Identifier for this thing.", "name": "Value of thing.name."}[a.Name]
				if a.Description != want {
					t.Errorf("argument %s description = %q, want %q", a.Name, a.Description, want)
				}
			}
			if len(f.ArgsSchema.Fields) != 2 {
				t.Fatalf("missing arguments: %+v", f.ArgsSchema)
			}
		})
	}
}

func TestBuiltinInputMetadata(t *testing.T) {
	decl, err := languageParser.ParseBuiltinDecl(`/// Record a change.
@executor("integration.common.change")
builtin change {
  /// Choose a state.
  /// Keep the current order.
  // This instruction stays private.
  state enum("ready","active","paused")! @description("Fallback.")
  /// Ignore this detached block.

  reason string @enum("manual") @description("Change reason.")
  /// Scope of the change.
  scope string @enum("local","shared")
  /// Private input.
  credential string! @secret
}`)
	if err != nil {
		t.Fatal(err)
	}
	fn, err := builtinDeclToFunction(decl, "common/builtins.memql")
	if err != nil {
		t.Fatal(err)
	}
	if fn.Description != "Record a change." {
		t.Errorf("builtin description: %q", fn.Description)
	}
	fields := fn.clone().BuiltinArgs.Fields
	want := []struct {
		name, doc        string
		enum             []any
		optional, secret bool
	}{
		{"state", "Choose a state. Keep the current order.", []any{"ready", "active", "paused"}, false, false},
		{"reason", "Change reason.", []any{"manual"}, true, false},
		{"scope", "Scope of the change.", []any{"local", "shared"}, true, false},
		{"credential", "Private input.", nil, false, true},
	}
	if len(fields) != len(want) {
		t.Fatalf("got %d fields", len(fields))
	}
	for i, w := range want {
		f := fields[i]
		if f.Name != w.name || f.Description != w.doc || f.Type != "string" || f.Optional != w.optional || f.Secret != w.secret || !reflect.DeepEqual(f.Enum, w.enum) {
			t.Errorf("field %d = %+v, want %+v", i, f, w)
		}
	}
	if len(fields[0].Enum) > 0 {
		fields[0].Enum[0] = "changed"
		if fn.BuiltinArgs.Fields[0].Enum[0] != "ready" {
			t.Error("clone aliases choices")
		}
	}
}

func TestSignatureInDescriptionIsNotABinding(t *testing.T) {
	src := `@description("For example
mutation unrelated example {
}")
mutation thing createThing {
}`
	if got := extractAllSignatureConceptNames(src); !reflect.DeepEqual(got, []string{"thing"}) {
		t.Fatalf("signature bindings: %v", got)
	}
}
