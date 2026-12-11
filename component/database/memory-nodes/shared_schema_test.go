package memoryNodes

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/uptrace/bun"
)

// A node whose database has been released hands its reads a nil *bun.DB, and
// HydrateSchemas takes it as a bun.IDB: an interface that is not nil and holds
// a nil pointer. That is the shape a read racing a node's shutdown sees, and it
// must answer "not configured" like an absent database, not dereference it.
func TestHydrateSchemasRefusesAReleasedDatabase(t *testing.T) {
	schema, err := json.Marshal(map[string]string{"$ref": schemaReferencePrefix + "a-shared-schema"})
	if err != nil {
		t.Fatal(err)
	}
	nodes := []MemoryNode{{Schema: schema}}

	var released *bun.DB
	if err := HydrateSchemas(context.Background(), released, nodes); !errors.Is(err, ErrBunNotConfigured) {
		t.Fatalf("HydrateSchemas over a released database = %v, want ErrBunNotConfigured", err)
	}
	if err := HydrateSchemas(context.Background(), nil, nodes); !errors.Is(err, ErrBunNotConfigured) {
		t.Fatalf("HydrateSchemas with no database = %v, want ErrBunNotConfigured", err)
	}
}
