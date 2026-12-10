package testdb

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestTheDatabaseAnswers makes the test command fail when its database is
// missing. Under MEMQL_REQUIRE_DB=1, which `make test` sets, a PostgreSQL server
// must answer at MEMQL_DATABASE_DSN. Without it the test skips, as every
// database test does.
func TestTheDatabaseAnswers(t *testing.T) {
	if !Required() {
		t.Skipf("%s is not set; `make test` sets it", RequireDBEnv)
	}
	dsn := strings.TrimSpace(os.Getenv(DSNEnv))
	if dsn == "" {
		t.Fatalf("%s asks for a database, but %s names none", RequireDBEnv, DSNEnv)
	}
	if err := Answers(dsn, 5*time.Second); err != nil {
		t.Fatalf("%s asks for a database: %v", RequireDBEnv, err)
	}
}

func TestRequired(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "0": false, "false": false, "no": false, "FALSE": false, " no ": false,
		"1": true, "true": true, "yes": true,
	} {
		t.Setenv(RequireDBEnv, value)
		if got := Required(); got != want {
			t.Errorf("%s=%q: Required() = %v, want %v", RequireDBEnv, value, got, want)
		}
	}
}

// sslRequest is what a client sends first to ask a PostgreSQL server for TLS:
// the message length, 8, then the request code 1234<<16 | 5679.
func sslRequest() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], 8)
	binary.BigEndian.PutUint32(b[4:8], 1234<<16|5679)
	return b
}

// fakeServer replies with reply to each connection that opens with an SSL
// request, and closes the others without a word. It returns a DSN naming it.
func fakeServer(t *testing.T, reply []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			got := make([]byte, 8)
			if _, err := io.ReadFull(conn, got); err == nil && string(got) == string(sslRequest()) {
				conn.Write(reply)
			}
			conn.Close()
		}
	}()
	return "postgres://memql:secret-password@" + ln.Addr().String() + "/memql?sslmode=disable"
}

func TestAnswersAcceptsBothRepliesOfPostgreSQL(t *testing.T) {
	for _, reply := range []string{"S", "N"} {
		if err := Answers(fakeServer(t, []byte(reply)), time.Second); err != nil {
			t.Errorf("a server that replies %q to the SSL request: %v", reply, err)
		}
	}
}

func TestAnswersRefusesAServerThatIsNotPostgreSQL(t *testing.T) {
	if err := Answers(fakeServer(t, []byte("HTTP/1.1 400 Bad Request")), time.Second); err == nil {
		t.Error("a server that does not reply S or N was taken for PostgreSQL")
	}
}

func TestAnswersFailsWhenNothingListens(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	err = Answers("postgres://memql:secret-password@"+addr+"/memql", time.Second)
	if err == nil {
		t.Fatal("a closed port was taken for a database")
	}
	if strings.Contains(err.Error(), "secret-password") {
		t.Errorf("the error shows the password: %v", err)
	}
}

func TestAnswersGivesUpWhenNoReplyComes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	held := make(chan net.Conn, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			held <- conn
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		select {
		case conn := <-held:
			conn.Close()
		default:
		}
	})
	start := time.Now()
	if err := Answers("postgres://"+ln.Addr().String()+"/memql", 200*time.Millisecond); err == nil {
		t.Fatal("a server that never replies was taken for a database")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("gave up after %v, want about the 200ms timeout", elapsed)
	}
}

func TestAnswersRefusesADSNThatIsNotAPostgresURL(t *testing.T) {
	for _, dsn := range []string{
		"host=localhost port=5432 user=memql",
		"mysql://memql@localhost/memql",
		"postgres:///memql",
		"::not a url",
	} {
		if err := Answers(dsn, time.Second); err == nil {
			t.Errorf("Answers(%q) = nil, want an error", dsn)
		}
	}
}
