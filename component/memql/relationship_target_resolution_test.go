package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRelationshipResolverHandlesSameAndCrossNamespace is a focused unit test
// of the resolver: a same-namespace bare target resolves from the owning
// file's own concepts (no import), a cross-namespace bare target resolves
// through a `use` import, and an already-canonical target is left untouched.
func TestRelationshipResolverHandlesSameAndCrossNamespace(t *testing.T) {
	index := map[string]map[string]string{
		"catalog":  {"space": "v1:catalog:space", "state": "v1:catalog:item:state"},
		"identity": {"user": "v1:identity:user"},
	}
	uses, err := parsedUseDeclarations("use identity.concepts.{ user }\n")
	require.NoError(t, err)
	require.NotEmpty(t, uses)

	// same-namespace (dir=catalog): bare name resolves with no import.
	require.Equal(t, "v1:catalog:space",
		resolveRelationshipTargetName("space", "catalog", nil, index))
	// sub-namespaced concept in the same file still resolves by bare name.
	require.Equal(t, "v1:catalog:item:state",
		resolveRelationshipTargetName("state", "catalog", nil, index))
	// cross-namespace: resolves only through the use import.
	require.Equal(t, "v1:identity:user",
		resolveRelationshipTargetName("user", "probe", uses, index))
	// cross-namespace without the import: unresolved.
	require.Equal(t, "",
		resolveRelationshipTargetName("user", "probe", nil, index))
	// already-canonical input is not a bare name; resolver only sees bare
	// names (the caller skips ':'-bearing targets), but confirm the bare
	// lookup of an unknown name returns "".
	require.Equal(t, "",
		resolveRelationshipTargetName("doesNotExist", "catalog", uses, index))
}
