package memql

// trait_spec_role.go — the filter-usage guard, a no-op.
//
// A query `filter` may reference either kind of predicate by bare name.
// Under the BINDING model:
//
//   - trait <name>        = the deliberately UNBOUND row predicate.
//   - spec <bound> <name> = signature-bound; a concept- / @row-shape
//     binding -> row-spec (SQL pushdown), an @actor-shape binding ->
//     context-spec (in-process; the engine inlines + substitutes the
//     auth envelope when such a predicate appears in a filter).
//
// Both kinds belong in a query `filter` (e.g. an approval queue gates the
// whole read on an @actor-bound caller predicate). So there is no
// bare-reference restriction: rejectAuthzSpecInFilter is a no-op kept only
// so the single call site (resolvePlanSpecs) and its test stay valid until
// they are removed.

// rejectAuthzSpecInFilter always returns nil; spec and trait references in
// a query filter are governed by the binding model + the spec resolver.
func rejectAuthzSpecInFilter(expr ExpressionNode, specs *SpecRegistry) error {
	_ = expr
	_ = specs
	return nil
}
