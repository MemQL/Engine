package parser

import "testing"

func TestDocComment_FieldMetadata(t *testing.T) {
	f := parseNormalised(t, `/// Short record.
concept compact { key string }
/// Short operation.
builtin inspect { key string }
/// Inventory.
concept item {
  /// A title.
  // Internal notes.
  title string
  /// Detached.

  size int
  details {
    /// Weight.
    weight int
  }
  /// A category.
  @description("Fallback.")
  category string
}
/// Change an item.
builtin change {
  /// State.
  ///
  /// Allowed transitions only.
  state enum("pending","active")!
  // No documentation.
  note string
}`)
	first := f.Definitions[0].(*ConceptDecl)
	second := f.Definitions[1].(*BuiltinDecl)
	if first.DocComment != "Short record." || first.Properties[0].DocComment != "" ||
		second.DocComment != "Short operation." || second.Fields[0].DocComment != "" {
		t.Fatal("inline field stole the declaration's documentation")
	}
	props := f.Definitions[2].(*ConceptDecl).Properties
	if props[0].DocComment != "A title." || props[1].DocComment != "" || props[2].Nested[0].DocComment != "Weight." || props[3].DocComment != "A category." {
		t.Errorf("unexpected field documentation: %q, %q, %q, %q", props[0].DocComment, props[1].DocComment, props[2].Nested[0].DocComment, props[3].DocComment)
	}
	args := f.Definitions[3].(*BuiltinDecl).Fields
	if args[0].DocComment != "State.\nAllowed transitions only." || args[1].DocComment != "" {
		t.Errorf("unexpected input documentation: %q, %q", args[0].DocComment, args[1].DocComment)
	}
}
