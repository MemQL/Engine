// Package testdb tells the test suite whether the database it needs answers.
//
// MEMQL_DATABASE_DSN names the database. MEMQL_REQUIRE_DB=1, which `make test`
// sets, turns a missing database into a failure instead of a skip.
package testdb

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// RequireDBEnv, when set, makes the database tests fail rather than skip
	// when no database answers.
	RequireDBEnv = "MEMQL_REQUIRE_DB"
	// DSNEnv names the database the tests run against, as a postgres:// URL.
	DSNEnv = "MEMQL_DATABASE_DSN"
)

// Required reports whether MEMQL_REQUIRE_DB asks for a database.
func Required() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(RequireDBEnv))) {
	case "", "0", "false", "no":
		return false
	}
	return true
}

// sslRequestMessage opens a PostgreSQL connection that may use TLS: the length, 8, and
// the request code 80877103. A server answers it before any sign-in, with one
// byte, S or N, so the check needs no driver and no password.
var sslRequestMessage = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

// Answers returns nil when a PostgreSQL server answers at the host and port
// that dsn, a postgres:// URL, names. Its errors show the address, never the
// password.
func Answers(dsn string, timeout time.Duration) error {
	u, err := url.Parse(strings.TrimSpace(dsn))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return fmt.Errorf("%s must be a postgres:// URL", DSNEnv)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%s names no host", DSNEnv)
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	addr := net.JoinHostPort(u.Hostname(), port)

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return fmt.Errorf("no database answers at %s: %w", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("no database answers at %s: %w", addr, err)
	}
	if _, err := conn.Write(sslRequestMessage); err != nil {
		return fmt.Errorf("no database answers at %s: %w", addr, err)
	}
	reply := make([]byte, 1)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("no database answers at %s: %w", addr, err)
	}
	if reply[0] != 'S' && reply[0] != 'N' {
		return fmt.Errorf("something answers at %s, but not PostgreSQL", addr)
	}
	return nil
}
