# DSL documentation and input metadata

The loader keeps a declaration's attached `///` documentation. Use consecutive
lines for a paragraph and a bare `///` for a paragraph break. An empty source
line detaches the block. An ordinary `//` line adds no text.

```memql
/// A record of an item.
concept item {
  /// The name used to identify the item.
  name string!
  /// State of the item.
  state enum("ready", "paused")
}
```

An attached block takes precedence over an inline `@description` where that
annotation is accepted. This applies to concept properties, nested properties
and builtin inputs. Ordinary `args` fields use `///` only. Place a field's
block inside its enclosing declaration.

Concept properties expose the effective description in the definition schema.
Builtin fields retain their description, ordered enum choices, required flag
and secret marker in the function registry. Both `enum("ready", "paused")` and
`string @enum("ready", "paused")` supply the same choices. These are internal
descriptions. Existing access, redaction and invocation checks still apply.

Run `make test` at the repository root with the workspace Go toolchain,
Docker and the test database image described in `AGENTS.md`. The tests cover
parser attachment, schema conversion, source rewriting and registry metadata.
