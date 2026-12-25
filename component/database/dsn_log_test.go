package database_test

// dsn_log_test.go -- what a start writes into the log about the DSNs it was given.
// An operator reads there which database a node connects to. The log is stored and
// shown on pages as well, so nothing of a password may get in, whichever way it was
// written into the DSN.

import (
	"context"
	"encoding/json"
	"fmt"
	stdlog "log"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun/migrate"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/core/common"
)

// The made-up passwords of these tests hold these two words, or one of them.
var passwordWords = []string{"marmot", "heron"}

const notShown = "not shown: a password may stand where none belongs"

// dsnsWithAPassword is how a password gets into a DSN, each time with what the log
// may show of it. All of them can be read, and nothing listens where they lead.
var dsnsWithAPassword = map[string]struct{ dsn, shown string }{
	"in its place": {
		"postgres://somebody:marmot-heron@localhost:1/main?sslmode=disable",
		"postgres://somebody:********@localhost:1/main?sslmode=disable"},
	"with an @": {
		"postgres://somebody:marmot@heron@localhost:1/main?sslmode=disable",
		"postgres://somebody:********@localhost:1/main?sslmode=disable"},
	"with an escaped @": {
		"postgres://somebody:marmot%40heron@localhost:1/main?sslmode=disable",
		"postgres://somebody:********@localhost:1/main?sslmode=disable"},
	"with a colon": {
		"postgres://somebody:marmot:heron@localhost:1/main?sslmode=disable",
		"postgres://somebody:********@localhost:1/main?sslmode=disable"},
	"for a socket": {
		"unix://somebody:marmot@heron@main/nowhere/.s.PGSQL.1",
		"unix://somebody:********@main/nowhere/.s.PGSQL.1"},
	"for a server that is a parameter": {
		"postgres://somebody:marmot@heron@/main?host=/nowhere&host=localhost:1&sslmode=disable",
		"postgres://somebody:********@/main?host=localhost%3A1&sslmode=disable"},
	"as a parameter": {
		"postgres://somebody@localhost:1/main?password=marmot-heron&sslmode=disable",
		"postgres://somebody@localhost:1/main?sslmode=disable"},
	"as a parameter beside another one": {
		"postgres://somebody:marmot@localhost:1/main?sslmode=disable&password=heron",
		"postgres://somebody:********@localhost:1/main?sslmode=disable"},
	"as a parameter with an &": {
		"postgres://somebody@localhost:1/main?password=marmot&heron&sslmode=disable",
		"postgres://somebody@localhost:1/main?sslmode=disable"},
	"as a parameter of another name": {
		"postgres://somebody@localhost:1/main?sslmode=disable&sslpassword=marmot-heron",
		"postgres://somebody@localhost:1/main?sslmode=disable"},
	"behind a #": {
		"postgres://somebody@localhost:1/main?sslmode=disable#password=marmot-heron",
		"postgres://somebody@localhost:1/main?sslmode=disable"},
	// The driver takes the parameter for the server, and not what stands in its place.
	"for the server, which is a parameter": {
		"postgres://somebody@marmot-heron:/main?host=localhost:1&sslmode=disable",
		"postgres://somebody@/main?host=localhost%3A1&sslmode=disable"},
	"for the server, which is a parameter, with no @": {
		"postgres://somebody:marmot-heron:/main?host=localhost:1&sslmode=disable",
		"postgres:///main?host=localhost%3A1&sslmode=disable"},
	"as a parameter before the server":        {"postgres://user=somebody&pass=marmot-heron@localhost:1/main", notShown},
	"maybe as a parameter behind a socket":    {"postgres://somebody@/main?host=/nowhere/a=b&sslmode=disable", notShown},
	"maybe as a parameter after the database": {"postgres://somebody@localhost:1/main&a=b", notShown},
	"escaped as one with the user":            {"postgres://somebody%3Amarmot%40heron@localhost:1/main", notShown},
	"without the slashes in front":            {"postgres:somebody:marmot-heron@localhost:1/main", notShown},
	// The user is localhost and the password begins with 1. Read as it stands, that is
	// a server and its port, and the rest of the password is a database, a parameter
	// or a fragment.
	"with a slash": {"postgres://localhost:1/marmot@heron@localhost:1/main?sslmode=disable", notShown},
	"with a ?":     {"postgres://localhost:1?marmot@heron@localhost:1/main", notShown},
	"with a #":     {"postgres://localhost:1#marmot@heron@localhost:1/main", notShown},
}

// logLine is what these tests read of a line in the log.
type logLine struct{ Msg, DSN string }

// logOfAStart starts a database and stops it again. It returns what was logged on the
// way, as it stands and line by line: the database's own lines, and those of its
// connections, which go to the program's log.
func logOfAStart(t *testing.T, args ...database.DatabaseArg) (log string, lines []logLine) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	program, plain, flags := slog.Default(), stdlog.Writer(), stdlog.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(file, nil)))
	defer func() {
		slog.SetDefault(program)
		stdlog.SetOutput(plain)
		stdlog.SetFlags(flags)
	}()

	var base database.Database
	db, err := database.NewDatabase(common.ComponentName("dsn-log-test"),
		append(args, base.WithLoggerWriter(file), base.WithMaxConnRetries(1))...)
	if err != nil {
		t.Fatal(err)
	}
	db.Start(context.Background())
	select {
	case <-db.Ready():
	case <-time.After(time.Minute):
		t.Error("the start did not end within a minute")
	}
	db.Stop(context.Background())

	written, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range strings.Split(strings.TrimSpace(string(written)), "\n") {
		var line logLine
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatalf("a line of the log is no JSON: %v", err)
		}
		lines = append(lines, line)
	}
	return string(written), lines
}

// showsNoPassword fails the test for each word of a password that is in the log.
func showsNoPassword(t *testing.T, log string) {
	t.Helper()
	for _, word := range passwordWords {
		if strings.Contains(log, word) {
			t.Errorf("the log of the start shows %q of the password", word)
		}
	}
}

// namesTheDSN fails the test unless the log holds this line, with the DSN shown so.
func namesTheDSN(t *testing.T, lines []logLine, msg, shown string) {
	t.Helper()
	for _, line := range lines {
		if line.Msg == msg {
			if line.DSN != shown {
				t.Errorf("%q names the DSN %q, want %q", msg, line.DSN, shown)
			}
			return
		}
	}
	t.Errorf("the log of the start does not say %q", msg)
}

// TestTheLogOfAStartShowsNoPassword starts a database with each of the DSNs, once for
// everything it opens and once as the direct endpoint, which the migrations use too. No
// server answers, so the log also holds what the connections say of that.
func TestTheLogOfAStartShowsNoPassword(t *testing.T) {
	// Where a DSN names no server, the driver takes the one these name.
	t.Setenv("PGHOST", "localhost")
	t.Setenv("PGPORT", "1")
	for how, c := range dsnsWithAPassword {
		for as, start := range map[string]struct {
			with []database.DatabaseArg
			says []string // the lines that name the DSN
		}{
			"the only one": {
				[]database.DatabaseArg{database.WithDSN(c.dsn)},
				[]string{"ping failed, attempting reconnect", "startup ping failed; monitoring will retry"}},
			"the direct one": {
				[]database.DatabaseArg{database.WithDSN("postgres://localhost:1/main?sslmode=disable"), database.WithDirectDSN(c.dsn)},
				[]string{"direct (non-pooled) DB endpoint opened"}},
		} {
			t.Run(how+"/"+as, func(t *testing.T) {
				log, lines := logOfAStart(t, start.with...)
				showsNoPassword(t, log)
				for _, msg := range start.says {
					namesTheDSN(t, lines, msg, c.shown)
				}
				namesTheDSN(t, lines, "failed to open the migration session", "")
			})
		}
	}
}

// TestTheLogOfAStartWithAnAtSignInThePassword: a DSN in which nobody escaped the @ of
// the password works, because the driver splits it at the last one. So the log of a
// start that goes well may show nothing of such a password either.
func TestTheLogOfAStartWithAnAtSignInThePassword(t *testing.T) {
	server := instanceServer(t)
	admin := openScratch(t, server)
	role := fmt.Sprintf("somebody_%d", time.Now().UnixNano())
	execScratch(t, admin, `CREATE ROLE `+role+` LOGIN PASSWORD 'marmot@heron'`)
	t.Cleanup(func() { execScratch(t, admin, `DROP ROLE `+role) })
	name, dsn := newInstance(t, server)
	execScratch(t, admin, `ALTER DATABASE `+name+` OWNER TO `+role)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("the DSN of the new database cannot be read")
	}
	dsn = fmt.Sprintf("postgres://%s:marmot@heron@%s/%s?sslmode=disable", role, u.Host, name)

	migrated := false
	migrations := migrate.NewMigrations()
	migrations.Add(migrate.Migration{Name: "20260925000000", Up: func(context.Context, *migrate.Migrator, *migrate.Migration) error {
		migrated = true
		return nil
	}})
	var base database.Database
	log, lines := logOfAStart(t, database.WithDSN(dsn), database.WithDirectDSN(dsn), base.WithMigrations(migrations))
	showsNoPassword(t, log)
	if !migrated {
		t.Error("the migrations did not run")
	}
	shown := fmt.Sprintf("postgres://%s:********@%s/%s?sslmode=disable", role, u.Host, name)
	namesTheDSN(t, lines, "startup ping succeeded", shown)
	namesTheDSN(t, lines, "direct (non-pooled) DB endpoint opened", shown)
}
