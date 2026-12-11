package database_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// TestReadinessRefusesAMissingNodeStoreTable starts the node store on a new
// instance, sees it ready, then takes away each table it needs in turn: readiness
// names the missing table, and is ready again once the table is back.
func TestReadinessRefusesAMissingNodeStoreTable(t *testing.T) {
	dsn := scratchDatabase(t)
	bootScratch(t, dsn)
	db := openScratch(t, dsn)

	var options database.Database
	service, err := memoryNodes.NewMemoryNodesDatabase(database.WithDSN(dsn), options.WithMigrateOnStart(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	service.Start(ctx)
	defer service.Stop(context.Background())
	select {
	case <-service.Ready():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	if err := service.AssertCriticalSchema(ctx); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{`"MemoryNodes"`, `"SecretMemoryNodes"`, "memory_node_schemas", "automation_execution_claims"} {
		execScratch(t, db, `ALTER TABLE `+table+` RENAME TO test_missing_table`)
		if err := service.AssertCriticalSchema(ctx); err == nil || !strings.Contains(err.Error(), table) {
			t.Errorf("readiness with %s missing: %v, want an error naming it", table, err)
		}
		execScratch(t, db, `ALTER TABLE test_missing_table RENAME TO `+table)
		if err := service.AssertCriticalSchema(ctx); err != nil {
			t.Fatalf("readiness after %s came back: %v", table, err)
		}
	}
}
