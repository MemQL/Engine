package database

import (
	"context"
	"errors"
	"testing"
)

// A MIGRATION SESSION NEVER OPENS A SECOND CONNECTION. The lock is held by the
// session's backend, so a pool that reconnected would run the attempt's next
// statement on a backend holding nothing while another replica took the lock.
func TestAMigrationSessionNeverOpensASecondConnection(t *testing.T) {
	c := &migrationSessionConnector{inner: pingableConnector{}}
	first, err := c.Connect(context.Background())
	if err != nil {
		t.Fatalf("the session's first connection: %v", err)
	}
	defer first.Close()
	if _, err := c.Connect(context.Background()); !errors.Is(err, errMigrationSessionEnded) {
		t.Fatalf("a second connection was opened, or refused for another reason: %v", err)
	}
	// What a refusal means to the migrations that read it: their statement may
	// still be running on the lost connection's backend.
	if !migrationMayStillBeRunning(errMigrationSessionEnded) {
		t.Fatal("a lost migration session does not read as a statement that may still be running")
	}
}
