package database_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestSharedRowSchemasPreserveVersionsAndDeduplicateAcrossTables writes three
// rows with two versions of one schema, across both node tables, into a new
// instance: each version is stored once, every row keeps a short reference to
// its own version, a read puts that exact version back, and a reference to a
// schema that was never stored is refused.
func TestSharedRowSchemasPreserveVersionsAndDeduplicateAcrossTables(t *testing.T) {
	dsn := scratchDatabase(t)
	bootScratch(t, dsn)
	db := openScratch(t, dsn)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	schemaID := fmt.Sprintf("schema6059-%d", time.Now().UnixNano())
	schemas := []string{
		fmt.Sprintf(`{"$id":%q,"type":"object","description":%q}`, schemaID, strings.Repeat("old schema ", 1000)),
		fmt.Sprintf(`{"$id":%q,"type":"object","description":"new schema"}`, schemaID),
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	for n := 0; n < 3; n++ {
		table := "MemoryNodes"
		if n == 2 {
			table = "SecretMemoryNodes"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ? (id,"createdAt","createdBy",concept,type,schema,payload,provenance) VALUES (?,?,?,'v1:test:schema','object',?::jsonb,'{}','{}')`,
			bun.Ident(table), schemaID, now.Add(time.Duration(n)*time.Microsecond), "test", schemas[min(n, 1)])
		if err != nil {
			t.Fatal(err)
		}
	}

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM memory_node_schemas WHERE document->>'$id'=?`, schemaID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("schema versions=%d, want two shared across three rows: %v", count, err)
	}
	var nodes []memorynodes.MemoryNode
	if err := tx.NewSelect().Model(&nodes).Where("id=?", schemaID).OrderExpr(`"createdAt"`).Scan(ctx); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("read %d rows of MemoryNodes, want 2", len(nodes))
	}
	for _, node := range nodes {
		if len(node.Schema) > 200 || !strings.Contains(string(node.Schema), "memql-schema:") || !strings.Contains(string(node.Schema), schemaID) {
			t.Fatalf("stored schema is not a compact version reference: %s", node.Schema)
		}
	}
	if err := memorynodes.HydrateSchemas(ctx, tx, nodes); err != nil {
		t.Fatal(err)
	}
	for n, node := range nodes {
		var got, want any
		if err := json.Unmarshal(node.Schema, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(schemas[n]), &want); err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Fatal("historical schema was replaced by current schema")
		}
	}

	// An unresolved reference cannot silently enter either row table.
	for _, table := range []string{"MemoryNodes", "SecretMemoryNodes"} {
		if _, err := tx.ExecContext(ctx, `SAVEPOINT missing_ref`); err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ? (id,"createdAt","createdBy",concept,type,schema,payload,provenance) VALUES (?,now(),'test','v1:test:schema','object','{"$ref":"memql-schema:missing"}','{}','{}')`,
			bun.Ident(table), schemaID+"-missing")
		if err == nil {
			t.Fatalf("%s accepted a reference to a schema that was never stored", table)
		}
		if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT missing_ref`); err != nil {
			t.Fatal(err)
		}
	}
}
