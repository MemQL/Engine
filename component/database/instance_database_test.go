package database_test

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/database"
)

// unreachableServer points at port 1, which nothing listens on, so a call that
// reaches for the server fails at once with a connection error.
const unreachableServer = "postgres://memql:memql_dev@127.0.0.1:1/memql?sslmode=disable"

// TestAnInstanceDatabaseNameIsCheckedBeforeTheServerIsReached: a name the rule
// refuses is refused before any connection is made, so a bad name never reaches
// a server, and the error says what a name may be.
func TestAnInstanceDatabaseNameIsCheckedBeforeTheServerIsReached(t *testing.T) {
	for _, name := range []string{
		"",
		"Orders",
		"orders-sandbox",
		"1orders",
		"_orders",
		"orders sandbox",
		`orders"; DROP DATABASE memql; --`,
		strings.Repeat("a", 64),
	} {
		_, err := database.CreateInstanceDatabase(context.Background(), unreachableServer, name)
		if err == nil {
			t.Errorf("the name %q was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "lower-case letters, digits and underscores") {
			t.Errorf("the name %q: the error does not say what a name may be: %v", name, err)
		}
		if strings.Contains(err.Error(), "127.0.0.1:1") {
			t.Errorf("the name %q reached the server before it was checked: %v", name, err)
		}
	}
}

// TestAGoodNameGoesOnToTheServer: 63 characters is the longest name PostgreSQL
// keeps whole, and such a name is accepted and taken to the server.
func TestAGoodNameGoesOnToTheServer(t *testing.T) {
	for _, name := range []string{"orders", "orders_sandbox_2", strings.Repeat("a", 63)} {
		_, err := database.CreateInstanceDatabase(context.Background(), unreachableServer, name)
		if err == nil {
			t.Fatalf("the name %q: a server on port 1 answered", name)
		}
		if !strings.Contains(err.Error(), "127.0.0.1:1") {
			t.Errorf("the name %q was not taken to the server: %v", name, err)
		}
		if strings.Contains(err.Error(), "memql_dev") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

// TestTheServerMustBeNamedByAPostgresURL: the DSN of the new database is the
// server's DSN with the new name as its path, so the server must be named by a
// postgres:// URL.
func TestTheServerMustBeNamedByAPostgresURL(t *testing.T) {
	for _, server := range []string{"", "host=127.0.0.1 port=1 user=memql", "mysql://127.0.0.1:1/memql"} {
		if _, err := database.CreateInstanceDatabase(context.Background(), server, "orders"); err == nil ||
			!strings.Contains(err.Error(), "postgres:// URL") {
			t.Errorf("the server %q: want an error asking for a postgres:// URL, got %v", server, err)
		}
	}
}
