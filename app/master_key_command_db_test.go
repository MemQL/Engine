package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
)

// THE COMMAND TELLS AND LOOKS, AND NEVER STARTS ANYTHING. What it answers is its
// exit status and what stands on standard output, alone. It is run as a process
// of its own, beside a node that holds both keys and is at work. Whatever it is
// asked, nothing of a key is in what it prints, of what one sealed, or of the way
// into the instance's tables.
func TestTheCommandLooksAndNeverStarts(t *testing.T) {
	keepProcessState(t)
	db := signInNodeAlone(t, "the master key's command")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	store := func(statement string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, statement, args...)
		require.NoError(t, err)
	}

	const words = "a password of this test"
	old, new := madeUpKey(t), madeUpKey(t)
	t.Setenv(secret.EnvMasterKey, old)
	t.Setenv(secret.EnvSecondMasterKey, "")
	sealed, _, err := secret.Encrypt(words)
	require.NoError(t, err)
	t.Setenv(secret.EnvMasterKey, new)
	t.Setenv(secret.EnvSecondMasterKey, old)
	keys, err := secret.NewReplacement()
	require.NoError(t, err)
	n, err := Start(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, n.Stop(context.Background())) })
	require.NoError(t, n.SeedsDone(ctx))

	type answer struct {
		code      int
		out, errs string
	}
	hidden := []string{old, new, sealed, words}
	run := func(settings map[string]string, args ...string) (a answer) {
		t.Helper()
		var out, errs bytes.Buffer
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"master-key"}, args...)...)
		cmd.Env = append(os.Environ(), nodeProgramEnv+"=1")
		shown := hidden
		for name, value := range settings {
			cmd.Env = append(cmd.Env, name+"="+value)
			shown = append(shown, value)
		}
		cmd.Stdout, cmd.Stderr = &out, &errs
		var ended *exec.ExitError
		if err := cmd.Run(); err != nil && !errors.As(err, &ended) {
			require.NoError(t, err)
		}
		for _, value := range shown {
			require.False(t, showsPartOf(out.String()+errs.String(), value, 12), "%v shows a part of what nobody may see", args)
		}
		return answer{cmd.ProcessState.ExitCode(), out.String(), errs.String()}
	}
	status := func(settings map[string]string) (s masterkey.Status) {
		t.Helper()
		a := run(settings, "status")
		require.Equal(t, 0, a.code, a.errs)
		require.Empty(t, a.errs)
		is := json.NewDecoder(bytes.NewBufferString(a.out))
		is.DisallowUnknownFields()
		require.NoError(t, is.Decode(&s), a.out)
		_, err := is.Token()
		require.ErrorIs(t, err, io.EOF, "there is more than the answer on standard output:\n%s", a.out)
		return s
	}
	until := func(what string, is func() bool) {
		t.Helper()
		for since := time.Now(); !is(); time.Sleep(100 * time.Millisecond) {
			require.Less(t, time.Since(since), 2*time.Minute, what)
		}
	}
	one := map[string]string{secret.EnvSecondMasterKey: ""}

	// Nothing is stored that the second key opens.
	until("the node does not say that it holds both keys", func() bool { return status(nil).State == "ready" })
	assert.Equal(t, answer{0, "The second key opens nothing here.\n", ""}, run(nil, "check"))
	assert.Equal(t, "ready", status(one).State, "what the nodes hold counts, and not what is in the command's own settings")
	assert.Equal(t, nodesIdentityOrigin+"/master-key", status(nil).Page, "it does not say where an owner starts")

	// Then there is something.
	const kind, name = "v1:platform:globalSecret", "A_PASSWORD_OF_THIS_TEST"
	store(`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
		VALUES (? || ':1', now(), 'somebody', ?, 'object', '{}', jsonb_build_object('name', ?::text, 'encryptedValue', ?::text, 'fingerprint', '...est'))`, kind, kind, name, sealed)
	store(`CREATE TABLE app_notes AS SELECT n AS id, ?::text AS note FROM generate_series(1, 2) AS n`, sealed)
	assert.Equal(t, answer{1, "The second key still opens something here:\n  \"MemoryNodes\": 1\n  app_notes: 2\n", ""}, run(nil, "check"))

	// It could not look, which is no better than having found something. An address
	// that cannot be read is told by the names of the two settings it can stand in.
	const first, direct = "MEMQL_DATABASE_DSN", "MEMORY_NODES_DATABASE_DIRECT_DSN"
	elsewhere := dbtest.EmptyDatabase(t, "a place that is no instance")
	pool := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(elsewhere)))
	defer pool.Close()
	_, err = pool.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS timescaledb`)
	require.NoError(t, err)
	// For this role alone the database is set for a restore, and not for the node.
	restoring, err := url.Parse(os.Getenv(first))
	require.NoError(t, err)
	role, password := "restoring_"+madeUpKey(t)[:12], madeUpKey(t)
	restoring.User = url.UserPassword(role, password)
	store(`CREATE ROLE ? LOGIN SUPERUSER PASSWORD ?`, bun.Ident(role), password)
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DROP ROLE ?`, bun.Ident(role)) })
	store(`ALTER ROLE ? SET timescaledb.restoring = 'on'`, bun.Ident(role))
	for why, c := range map[string]struct {
		settings map[string]string
		says     []string
	}{
		"there is no second key":                  {one, []string{secret.EnvSecondMasterKey}},
		"the second key is the first":             {map[string]string{secret.EnvSecondMasterKey: new}, []string{secret.EnvSecondMasterKey}},
		"the second key cannot be used":           {map[string]string{secret.EnvSecondMasterKey: "no key " + old[8:]}, []string{secret.EnvSecondMasterKey}},
		"there is no first key":                   {map[string]string{secret.EnvMasterKey: ""}, []string{secret.EnvMasterKey}},
		"nobody is at the address":                {map[string]string{first: "postgres://somebody:the-password-to-it@127.0.0.1:1/tables?sslmode=disable"}, []string{"127.0.0.1:1"}},
		"the address is none":                     {map[string]string{first: "postgres://somebody:the/password/to/it@127.0.0.1/tables"}, []string{first, direct}},
		"the direct address is none":              {map[string]string{direct: "postgres://somebody:the/password/to/it@127.0.0.1/tables"}, []string{first, direct}},
		"there is no such mode":                   {map[string]string{first: "postgres://somebody:the-password-to-it@127.0.0.1:1/tables?sslmode=disabled"}, []string{first, direct}},
		"there is no such mode, directly":         {map[string]string{direct: "postgres://somebody:the-password-to-it@127.0.0.1:1/tables?sslmode=disabled"}, []string{first, direct}},
		"the address of a socket has no path":     {map[string]string{first: "unix://somebody:the-password-to-it@tables"}, []string{first, direct}},
		"the address has no scheme":               {map[string]string{direct: "somebody:the-password-to-it@127.0.0.1:1/tables"}, []string{first, direct}},
		"the address has no @":                    {map[string]string{first: "postgres://somebody:the-password-to-it127.0.0.1:1/tables?sslmode=disable"}, []string{first, direct}},
		"the direct address has no @":             {map[string]string{direct: "postgres://somebody:the-password-to-it127.0.0.1:1/tables?sslmode=disable"}, []string{first, direct}},
		"there is no address":                     {map[string]string{first: ""}, []string{"dsn is required"}},
		"no instance is at the address":           {map[string]string{first: elsewhere}, []string{`"MemoryNodes"`, first, direct}},
		"no instance is there, and none directly": {map[string]string{first: elsewhere, direct: elsewhere}, []string{`"MemoryNodes"`, first, direct}},
		"no instance is at the direct address":    {map[string]string{direct: elsewhere}, []string{`"MemoryNodes"`, first, direct}},
		"not every row is shown to it":            {map[string]string{direct: restoring.String()}, []string{"the database is still set for a restore", "timescaledb_post_restore()", "the nodes have to be restarted"}},
	} {
		a := run(c.settings, "check")
		assert.Equal(t, 1, a.code, why)
		assert.Empty(t, a.out, why)
		for _, name := range c.says {
			assert.Contains(t, a.errs, name, why)
		}
		assert.Equal(t, 1, strings.Count(a.errs, "\n"), "%s: want one sentence and nothing else:\n%s", why, a.errs)
	}

	// Where things stand is asked at the first address, and that one is not shown either.
	a := run(map[string]string{first: "postgres://somebody:the-password-to-it127.0.0.1:1/tables?sslmode=disable"}, "status")
	assert.Equal(t, answer{1, "", "master-key status: an address cannot be read: the one in " + first + ", or the one in " + direct + "\n"}, a)

	// There is no argument that starts, and it takes no other one either.
	for _, args := range [][]string{{"start"}, {}, {"check", "now"}} {
		assert.Equal(t, answer{2, "", "usage: master-key status|check\n"}, run(nil, args...), "%v", args)
	}
	stands := func() (replacements int, value string) {
		t.Helper()
		require.NoError(t, db.NewRaw(`SELECT (SELECT count(*) FROM master_key_replacement), payload->>'encryptedValue' FROM "MemoryNodes" WHERE id = ? || ':1'`, kind).Scan(ctx, &replacements, &value))
		return replacements, value
	}
	replacements, value := stands()
	require.Zero(t, replacements, "the command has started a replacement")
	require.True(t, value == sealed, "the command has changed what is stored")

	// An owner starts, and the command looks while the node is at work. What the
	// node has not ended yet, the command does not end.
	require.NoError(t, n.app.masterKey.Start(ctx, "an owner"))
	until("the node does not do its work", func() bool {
		var left int
		require.NoError(t, db.NewRaw(`SELECT count(*) FROM app_notes WHERE note = ?`, sealed).Scan(ctx, &left))
		_, value := stands()
		return left == 0 && value != sealed
	})
	assert.Equal(t, answer{0, "The second key opens nothing here.\n", ""}, run(nil, "check"))
	is := status(nil)
	assert.Equal(t, []string{"running", keys.From(), keys.To()}, []string{is.State, is.From, is.To})
	assert.Equal(t, []masterkey.Credential{{Kind: kind, Name: name}}, is.Credentials)
	assert.Nil(t, is.FinishedAt)

	// Its look can go to another place than the nodes work at, and what it finds
	// there says nothing. Where things stand is asked where the nodes ask it.
	away := map[string]string{direct: elsewhere}
	a = run(away, "check")
	assert.Equal(t, 1, a.code)
	assert.Empty(t, a.out)
	assert.Contains(t, a.errs, first)
	assert.Contains(t, a.errs, direct)
	assert.Equal(t, keys.From(), status(away).From)

	// A node has stored a row over a connection from a restore, and the server shows it to
	// nobody. That is not nothing.
	store(`CREATE TABLE app_letters ("at" timestamptz NOT NULL, envelope text)`)
	store(`SELECT create_hypertable('app_letters', 'at')`)
	store(`BEGIN; SET LOCAL timescaledb.restoring = on; INSERT INTO app_letters VALUES (now(), ?); COMMIT`, sealed)
	a = run(nil, "check")
	assert.Equal(t, 1, a.code)
	assert.Empty(t, a.out)
	assert.Contains(t, a.errs, "app_letters may have rows that the server shows to nobody")
	assert.Equal(t, 1, strings.Count(a.errs, "\n"), "want one line and nothing else:\n%s", a.errs)

	// Somebody has a table in their hands for as long as it looks. What it could
	// not read is named, and it says of nothing that there is nothing.
	theirs, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = theirs.Rollback() }()
	_, err = theirs.ExecContext(ctx, `LOCK TABLE app_notes`)
	require.NoError(t, err)
	a = run(nil, "check")
	assert.Equal(t, 1, a.code)
	assert.Empty(t, a.out)
	assert.Contains(t, a.errs, "app_notes")
}
