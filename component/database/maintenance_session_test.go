package database

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/core/common"
)

// maintenance_session_test.go -- what the maintenance session is opened with and
// on which endpoint (maintenance_session.go). The db-gated half,
// maintenance_session_db_test.go, says what PostgreSQL then gives it.

// TestMaintenanceConnParams: no statement_timeout from the connection, so a
// rewrite of a large chunk is not cancelled at the request deadline, and the idle
// limits kept, so a session whose process died is still reaped by the server.
func TestMaintenanceConnParams(t *testing.T) {
	t.Setenv(envDBIdleInTxTimeoutMs, "")
	t.Setenv(envDBStatementTimeoutMs, "")
	t.Setenv(envDBIdleSessionTimeoutMs, "")

	params := maintenanceConnParams()
	if _, ok := params["statement_timeout"]; ok {
		t.Errorf("a maintenance session inherits the request deadline: statement_timeout=%v", params["statement_timeout"])
	}
	if got := params["idle_in_transaction_session_timeout"]; got != "60000" {
		t.Errorf("idle_in_transaction_session_timeout = %v, want the request pool's 60000", got)
	}
	if got := params["idle_session_timeout"]; got != "300000" {
		t.Errorf("idle_session_timeout = %v, want the request pool's 300000", got)
	}

	// Lowering the request pool's statement timeout must not reach it either.
	t.Setenv(envDBStatementTimeoutMs, "50")
	if _, ok := maintenanceConnParams()["statement_timeout"]; ok {
		t.Error("MEMQL_DB_STATEMENT_TIMEOUT_MS reached the maintenance session")
	}
}

// recordingOpener records the DSN it was asked to open and returns a pool that
// cannot connect, which is all the endpoint choice needs.
func recordingOpener(dsn *string) SQLOpener {
	return func(_ string, got string) (*sql.DB, error) {
		*dsn = got
		return sql.OpenDB(stubConnector{}), nil
	}
}

// TestTheMaintenanceSessionPrefersTheDirectEndpoint: its statements are
// session-shaped (SETs that must persist, a session advisory lock, a statement
// that refuses a transaction block), which a transaction pooler would break, so
// it opens on DIRECT_DSN when there is one and on the main DSN otherwise. The
// main session is on the main DSN whatever else is configured.
func TestTheMaintenanceSessionPrefersTheDirectEndpoint(t *testing.T) {
	const main = "postgres://localhost:5432/main?sslmode=disable"
	for _, tc := range []struct {
		name   string
		args   []DatabaseArg
		wanted string
	}{
		{"direct configured", []DatabaseArg{WithDirectDSN("postgres://localhost:5432/direct?sslmode=disable")}, "postgres://localhost:5432/direct?sslmode=disable"},
		{"main only", nil, main},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opens int
			d := newDirectTestDB(t, fakeOpener(&opens), tc.args...)
			var dsn string
			d.config.maintenanceOpener = recordingOpener(&dsn)

			_, _, err := d.OpenMaintenanceSession(context.Background())
			if err == nil {
				t.Fatal("the stub connector connected; the test cannot tell what it opened")
			}
			if dsn != tc.wanted {
				t.Errorf("the maintenance session opened on %q, want %q", dsn, tc.wanted)
			}
			if _, _, err := d.OpenMainSession(context.Background()); err == nil || dsn != main {
				t.Errorf("the main session opened on %q (%v), want %q", dsn, err, main)
			}
		})
	}
}

// unreadableDSNs is what somebody may have typed. Each holds the same user, the
// same password and a server, all of them made up.
var unreadableDSNs = map[string]string{
	"a slash in the password":     "postgres://somebody:the/password/to/it@tables.example/main",
	"a percent sign in it":        "postgres://somebody:the%password@tables.example/main",
	"a mode that does not exist":  "postgres://somebody:the-password@tables.example/main?sslmode=disabled",
	"a socket without its path":   "unix://somebody:the-password@tables.example",
	"no scheme":                   "somebody:the-password@tables.example/main",
	"the driver's other notation": "host=tables.example user=somebody password=the-password dbname=main",

	// The URL parser finds nothing wrong with these. The password is a part of the server
	// or its port, or of the name of the user or the database, and whoever cannot find that
	// quotes it: the dial, or the server.
	"no @":                                    "postgres://somebody:the-passwordtables.example:5432/main",
	"another character for the @":             "postgres://somebody:the-password'tables.example:5432/main",
	"a colon for the @":                       "postgres://somebody:the-password:tables.example:5432/main",
	"the : and the @ have changed places":     "postgres://somebody@the-password:tables.example:5432/main",
	"no server, and no @":                     "postgres://somebody:the-password:5432/main",
	"no server, and : and @ changed places":   "postgres://somebody@the-password:/main",
	"no server, and digits for a password":    "postgres://somebody:47110815/main",
	"the same, for a socket":                  "unix://somebody:47110815/nowhere/.s.PGSQL.1",
	"a socket, and : and @ changed places":    "unix://somebody@the-password:/nowhere/.s.PGSQL.1",
	"the server is wrong as a parameter":      "postgres://somebody@/main?host=the-password:tables.example:5432",
	"the parameters before the server":        "postgres://user=somebody&password=the-password@127.0.0.1:1/main",
	"no ? behind the server":                  "postgres://somebody@127.0.0.1&password=the-password/main",
	"no ? behind the database":                "postgres://somebody@127.0.0.1:1/main&password=the-password",
	"no ? behind the database of a socket":    "unix://somebody@main&password=the-password/nowhere/.s.PGSQL.1",
	"another parameter in that of the server": "postgres://somebody@/main?host=127.0.0.1:1 password=the-password",
	"another parameter in that of a socket":   "postgres://somebody@/main?host=/nowhere Password=the-password",
}

// partsOfADSN is what nobody may be told of them.
var partsOfADSN = []string{"somebody", "password", "tables.example", "47110815"}

// TestADSNWithNoMistakeIsRead: these look like one of the mistakes and are none, so a pool
// is opened on each. Where only the port is missing, the driver adds it or the dial says so.
func TestADSNWithNoMistakeIsRead(t *testing.T) {
	for name, dsn := range map[string]string{
		"no port":                            "postgres://somebody:the-password@tables.example/main",
		"no server":                          "postgres://somebody:the-password@/main",
		"no server, and a port":              "postgres://somebody:the-password@:5432/main",
		"an IPv6 address":                    "postgres://somebody:the-password@[::1]:5432/main",
		"an IPv6 address with no port":       "postgres://somebody:the-password@[::1]/main",
		"an IPv6 address as a parameter":     "postgres://somebody:the-password@/main?host=[::1]:5432",
		"a server as a parameter, no port":   "postgres://somebody:the-password@/main?host=tables.example",
		"a port by its name":                 "postgres://somebody:the-password@/main?host=tables.example:http",
		"a socket with colons in its path":   "postgres://somebody:the-password@/main?host=/nowhere/a:b:c",
		"a socket, and an empty server":      "postgres://somebody:the-password@:/main?host=/nowhere",
		"two servers, the last one counts":   "postgres://somebody:the-password@/main?host=a:b:c&host=tables.example:5432",
		"a password that is like the others": "postgres://somebody:password=it:1:2@tables.example/main",
		"the other notation of a socket":     "unix://somebody:the-password@main/nowhere/a:b:c",
		"a server that such a one ignores":   "unix://somebody:the-password@main/nowhere/.s.PGSQL.1?host=a:b:c",
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := readDSN(maintenanceSQLOpener(), "bun:pg", dsn) // connects nothing
			if err != nil {
				t.Fatal(err)
			}
			pool.Close()
		})
	}
}

// TestTheCertificateIsCheckedForAServer: a DSN can name the server in its place and another
// one as a parameter, which is dialled. The certificate is checked for the one in its place.
// When none stands there, because somebody wrote the DSN wrongly, it is checked for the one
// that is dialled: what stands there can hold the password, and the server would be greeted by
// that name, and the error quote it.
func TestTheCertificateIsCheckedForAServer(t *testing.T) {
	example := httptest.NewTLSServer(nil) // its certificate is good for example.com and for 127.0.0.1
	example.Close()
	trusted := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trusted, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: example.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		dsn   string // up to the port of the server
		taken bool   // the certificate
		not   string // the name that the error says it is not good for
	}{
		"a server in its place":                 {"postgres://somebody:the-password@example.com:5432/main?host=127.0.0.1", true, ""},
		"another server in its place":           {"postgres://somebody:the-password@tables.example:5432/main?host=127.0.0.1", false, "tables.example"},
		"no server in its place":                {"postgres://somebody:the-password@/main?host=127.0.0.1", true, ""},
		"no @":                                  {"postgres://somebody:the-passwordtables.example:5432/main?host=127.0.0.1", true, ""},
		"no @, and another server's":            {"postgres://somebody:the-passwordtables.example:5432/main?host=localhost", false, "localhost"},
		"no @, and a port alone as a parameter": {"postgres://somebody:the-passwordtables.example:5432/main?host=", false, ""},
		"no @ and no server":                    {"postgres://somebody:the-password:5432/main?host=127.0.0.1", true, ""},
		"the : and the @ have changed places":   {"postgres://somebody@the-password:tables.example:5432/main?host=127.0.0.1", true, ""},
		"the same, and no server":               {"postgres://somebody@the-password:/main?host=127.0.0.1", true, ""},
		"no ? behind the server":                {"postgres://somebody@tables.example&password=the-password/main?host=127.0.0.1", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			server, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			greeted, taken, over := "", false, make(chan struct{})
			go func() {
				defer close(over)
				conn, err := server.Accept()
				if err != nil {
					return
				}
				defer conn.Close() // there is no database behind the certificate
				config := example.TLS.Clone()
				config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					greeted = hello.ServerName
					return nil, nil
				}
				_, _ = io.CopyN(io.Discard, conn, 8) // the driver asks for TLS
				_, _ = conn.Write([]byte("S"))
				taken = tls.Server(conn, config).HandshakeContext(ctx) == nil
			}()
			port := strings.TrimPrefix(server.Addr().String(), "127.0.0.1")
			_, _, err = OpenMaintenanceSessionDSN(ctx, c.dsn+port+"&sslmode=verify-full&sslrootcert="+url.QueryEscape(trusted))
			cancel()
			server.Close()
			<-over
			if taken != c.taken {
				t.Errorf("the certificate is taken: %v, want %v", taken, c.taken)
			}
			if strings.Contains(greeted, "password") {
				t.Error("the server is greeted by the password")
			}
			if err == nil || strings.Contains(err.Error(), "password") {
				t.Error("there is no error, or it quotes the password")
			} else if !strings.HasSuffix(err.Error(), c.not) {
				t.Errorf("the error says %v; want that the certificate is not good for %s", err, c.not)
			}
		})
	}
}

// TestADSNThatCannotBeReadIsNotToldBack: the URL parser quotes what it cannot
// read, and the driver panics at it. Both can hold the password, and the caller
// logs the error or prints it. Nor may a line of the log that names it show it.
func TestADSNThatCannotBeReadIsNotToldBack(t *testing.T) {
	for name, dsn := range unreadableDSNs {
		t.Run(name, func(t *testing.T) {
			var opens int
			d := newDirectTestDB(t, fakeOpener(&opens), WithDirectDSN(dsn))
			d.config.maintenanceOpener = maintenanceSQLOpener()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, closeSession, err := d.OpenMaintenanceSession(ctx)
			shown := sanitizeDSN(dsn)
			if shown != unshownDSN && (strings.Contains(shown, "password") || strings.Contains(shown, "47110815")) {
				t.Error("a line of the log that names the DSN shows the password")
			}
			if !errors.Is(err, ErrUnreadableDSN) || conn != nil || closeSession != nil {
				t.Fatalf("conn=%v err=%v, want ErrUnreadableDSN", conn, err)
			}
			for _, part := range partsOfADSN {
				if strings.Contains(err.Error(), part) {
					t.Errorf("the error quotes the DSN (%s): %v", part, err)
				}
			}
		})
	}
}

// TestANodeTellsNoDSNItCannotRead: the same for what a node opens for itself, its
// main pool, its direct one, that of its write gates and the session of its
// migrations, one by one and at its start. It neither panics nor shows any of the
// DSN, in its answer or its log, and says that it cannot read it.
func TestANodeTellsNoDSNItCannotRead(t *testing.T) {
	asMain := func(dsn string) []DatabaseArg { return []DatabaseArg{WithDSN(dsn)} }
	asDirect := func(dsn string) []DatabaseArg {
		return []DatabaseArg{WithDSN("postgres://localhost:1/main?sslmode=disable"), WithDirectDSN(dsn)}
	}
	start := func(ctx context.Context, d *Database) error {
		_, cancel, err := d.prepareForRun(ctx)
		if err != nil {
			return err
		}
		cancel()
		d.cleanupAfterRun()
		return d.MigrationError()
	}
	for what, c := range map[string]struct {
		with func(dsn string) []DatabaseArg
		open func(context.Context, *Database) error
	}{
		"the main pool":   {asMain, func(_ context.Context, d *Database) error { _, err := d.openSQL(); return err }},
		"the direct pool": {asDirect, func(_ context.Context, d *Database) error { _, err := d.openDirectSQL(); return err }},
		"the write gates' pool": {asMain, func(_ context.Context, d *Database) error {
			d.openGatePool() // logs why there is none
			_, err := NewGatePool(*d.config.dsn, 0)
			return err
		}},
		"the migrations' session":         {asDirect, func(ctx context.Context, d *Database) error { _, err := d.openMigrationSession(ctx); return err }},
		"a start":                         {asMain, start},
		"a start with it as a direct one": {asDirect, start},
	} {
		for name, dsn := range unreadableDSNs {
			t.Run(what+"/"+name, func(t *testing.T) {
				var base Database
				var log bytes.Buffer
				d, err := NewDatabase(common.ComponentName("test-unreadable"), append(c.with(dsn), base.WithLoggerWriter(&log))...)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				said := ""
				func() {
					defer func() {
						if fault := recover(); fault != nil {
							t.Error("it panics")
							said = fmt.Sprint(fault)
						}
					}()
					if err := c.open(ctx, d); !errors.Is(err, ErrUnreadableDSN) {
						t.Error("it does not say that it cannot read the DSN")
						said = fmt.Sprint(err)
					}
				}()
				for where, text := range map[string]string{"its answer": said, "its log": log.String()} {
					for _, part := range partsOfADSN {
						if strings.Contains(text, part) {
							t.Errorf("%s quotes the DSN (%s)", where, part)
						}
					}
				}
			})
		}
	}
}

// TestACustomSQLOpenerLeavesNoMaintenanceSession: an opener a test supplies
// stands for the whole database, as it does for the migration and gate pools; a
// real session beside it would dial a server the test never meant to reach, and
// the request pool is not a substitute (its limits are the reason the session
// exists).
func TestACustomSQLOpenerLeavesNoMaintenanceSession(t *testing.T) {
	var opens int
	d := newDirectTestDB(t, fakeOpener(&opens))
	for _, open := range []func(context.Context) (*sql.Conn, func(), error){d.OpenMaintenanceSession, d.OpenMainSession} {
		conn, closeSession, err := open(context.Background())
		if !errors.Is(err, ErrMaintenanceSessionUnavailable) || conn != nil || closeSession != nil {
			t.Fatalf("a custom opener left a maintenance session: conn=%v err=%v", conn, err)
		}
	}
	if opens != 0 {
		t.Fatalf("asking for a maintenance session opened the request pool %d times", opens)
	}
}
