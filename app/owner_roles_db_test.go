package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/driver/pgdriver"
)

// nodesShellOrigin is the origin of the shell in these tests, where an owner
// confirms a handover.
const nodesShellOrigin = "https://os.test"

// nodeProgramEnv makes this test program the node program (TestMain).
const nodeProgramEnv = "MEMQL_TEST_NODE_PROGRAM"

// programRun is how a run of the node program ended, and what it wrote.
type programRun struct {
	code   int
	output string
}

// runNodeProgram runs the node program as a process of its own, beside the
// nodes the test runs, with the environment the test has set.
func runNodeProgram(ctx context.Context, args ...string) programRun {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = append(os.Environ(), nodeProgramEnv+"=1")
	output, err := cmd.CombinedOutput()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		return programRun{code: -1, output: err.Error()}
	}
	return programRun{code: cmd.ProcessState.ExitCode(), output: string(output)}
}

// ownerInvitations turns owner invitations on or off for the nodes started
// next. Off, the owner's details of the earlier claim are set, as before.
func ownerInvitations(t *testing.T, on bool) {
	t.Helper()
	mode, email, first, last := "", "owner@example.test", "Instance", "Owner"
	if on {
		mode, email, first, last = "invitation", "", "", ""
	}
	t.Setenv("MEMQL_IDENTITY_FIRST_OWNER", mode)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_OWNER_EMAIL", email)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_OWNER_FIRST_NAME", first)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_OWNER_LAST_NAME", last)
}

// olderInstance is a hosted instance whose owner claimed it before owner
// invitations, on a sign-in node that keeps running. It returns that node's
// address and the owner's passkey.
func olderInstance(t *testing.T, ctx context.Context) (address string, passkey *nodesPasskey, handle string) {
	t.Helper()
	mail := hostedInstance(t, "an instance claimed before owner invitations")
	t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
	address = loopbackAddress(t)
	nodeEnv(t, "identity", address)
	signIn := startNode(t, ctx, "sign-in", buildSignInNode)
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+address)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api := startNode(t, ctx, "API", buildAPINode)
	for _, n := range []*App{signIn, api} {
		require.NoError(t, n.engine.ReloadCapabilityCatalog(ctx))
	}
	waitForStartupRow(t, ctx, signIn.BunDB(), "v1:accounts:account", "self")

	status, body := postToNode(t, address, "/setup/claim", "", map[string]string{"code": claimCode(t, mail)})
	require.Equal(t, http.StatusOK, status)
	var setup identityhttp.SetupResponse
	require.NoError(t, json.Unmarshal(body, &setup))
	passkey, id := completeOwnerPasskey(t, address, setup.BootstrapToken)
	nodeEnv(t, "identity", loopbackAddress(t))
	return address, passkey, string(id)
}

// ownershipOnNode asks a sign-in node for the ownership page's answer, as the
// shell asks it.
func ownershipOnNode(t *testing.T, address, token string, request any) (int, []byte) {
	t.Helper()
	return shellAsksNode(t, address, "/auth/ownership", token, request)
}

// shellAsksNode posts to a sign-in node, as the shell does on its own origin.
func shellAsksNode(t *testing.T, address, path, token string, request any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(request)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "http://"+address+path, bytes.NewReader(raw))
	require.NoError(t, err)
	asBehindTheProxy(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", nodesShellOrigin)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return sendToNode(t, req)
}

// AN INSTANCE CLAIMED BEFORE OWNER INVITATIONS GETS ITS OWNERSHIP PAGE WITH
// ONE COMMAND, AND GOES BACK WITH ITS UNDO. Where roles decide, the command
// separates its two owner roles for that.
//
// The command is the node program itself, run once beside the nodes with the
// sign-in node's environment. Its order with the setting is what the test
// holds: the setting first stops a start and says what to do, rather than
// refusing everybody at sign-in, and the undo comes after the setting is off.
func TestAnOlderInstanceSeparatesItsOwnerRolesAndGoesBack(t *testing.T) {
	bothWays(t, anOlderInstanceSeparatesItsOwnerRolesAndGoesBack)
}

func anOlderInstanceSeparatesItsOwnerRolesAndGoesBack(t *testing.T) {
	notYet, already := "the two owner roles are not separate", "the two owner roles are already separate"
	if auth.PlacesDecide() {
		notYet, already = "the ownership page is not open", "the ownership page is already open"
	}
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	running, passkey, handle := olderInstance(t, ctx)
	separate := func() programRun { return runNodeProgram(ctx, "owner-roles", "separate") }
	undo := func() programRun { return runNodeProgram(ctx, "owner-roles", "undo") }
	refused := func(t *testing.T, run programRun, why string) {
		t.Helper()
		require.Equal(t, 1, run.code, run.output)
		require.Contains(t, run.output, why)
	}
	settingRefused := func(t *testing.T) {
		t.Helper()
		run := runNodeProgram(ctx)
		refused(t, run, "claimed before owner invitations")
		require.Contains(t, run.output, "owner-roles separate", "the refusal names the command")
	}

	t.Run("the setting before the command stops the start", func(t *testing.T) {
		ownerInvitations(t, true)
		settingRefused(t)
	})
	t.Run("the setting beside the earlier claim's owner stops the start", func(t *testing.T) {
		t.Setenv("MEMQL_IDENTITY_FIRST_OWNER", "invitation")
		refused(t, runNodeProgram(ctx), "unset the MEMQL_IDENTITY_BOOTSTRAP_OWNER_ settings")
	})
	t.Run("the command refuses what it cannot do", func(t *testing.T) {
		for _, args := range [][]string{{"owner-roles"}, {"owner-roles", "apart"}, {"owner-roles", "separate", "now"}} {
			run := runNodeProgram(ctx, args...)
			require.Equal(t, 2, run.code, run.output)
			require.Contains(t, run.output, "owner-roles separate|undo")
		}
		refused(t, undo(), notYet)
		for setting, value := range map[string]string{
			"MEMQL_NODE_TYPE":                            "bff",
			"MEMQL_IDENTITY_FIRST_OWNER":                 "invitation",
			"MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS":        "https://elsewhere.test",
			"MEMQL_IDENTITY_BRAND_NAME":                  "",
			"MEMQL_IDENTITY_BASE_URL":                    "https://sign-in.test",
			"MEMQL_IDENTITY_BOOTSTRAP_REGISTRATION_MODE": "open",
		} {
			t.Run(setting, func(t *testing.T) {
				t.Setenv(setting, value)
				refused(t, separate(), setting)
			})
		}
	})
	if t.Failed() {
		return
	}

	// Two installers at once: one does it, and the other hears that it is done.
	runs := make(chan programRun, 2)
	for range 2 {
		go func() { runs <- separate() }()
	}
	done, second := <-runs, <-runs
	if done.code != 0 {
		done, second = second, done
	}
	require.Equal(t, 0, done.code, done.output)
	refused(t, second, already)

	// The node that was running all along still signs the owner in.
	passkeySignIn(t, ctx, running, passkey, handle, "separated")

	t.Run("the setting after the command", func(t *testing.T) {
		ownerInvitations(t, true)
		for _, name := range []string{"one", "two"} {
			address := loopbackAddress(t)
			nodeEnv(t, "identity", address)
			t.Setenv("MEMQL_NODE_ID", "invitations-"+name)
			startNode(t, ctx, "invitations "+name, buildSignInNode)
			tokens := passkeySignIn(t, ctx, address, passkey, handle, name)
			status, body := ownershipOnNode(t, address, tokens.AccessToken, map[string]string{"action": "read"})
			require.Equal(t, http.StatusOK, status, string(body))
			var roles struct{ Instance, Organization bool }
			require.NoError(t, json.Unmarshal(body, &roles))
			require.True(t, roles.Instance && roles.Organization, "the owner owns both: %s", body)
		}
		refused(t, undo(), "MEMQL_IDENTITY_FIRST_OWNER")
	})

	run := undo()
	require.Equal(t, 0, run.code, run.output)
	passkeySignIn(t, ctx, running, passkey, handle, "undone")
	t.Run("the setting after the undo stops the start", func(t *testing.T) {
		ownerInvitations(t, true)
		settingRefused(t)
	})
	run = separate()
	require.Equal(t, 0, run.code, run.output)
}

// THE COMMAND LEAVES NO DEAD END, whatever MEMQL_PLACES was at each run of it: after every order of
// the four commands the page can be opened and closed, with either setting.
func TestTheOwnershipPageOpensAndClosesAfterEveryOrder(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	olderInstance(t, ctx)
	db := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(os.Getenv("MEMQL_DATABASE_DSN"))))
	defer func() { require.NoError(t, db.Close()) }()
	run := func(places, act string) programRun {
		t.Helper()
		t.Setenv(auth.PlacesEnv, places)
		return runNodeProgram(ctx, "owner-roles", act)
	}
	done := func(places, act, after string) {
		t.Helper()
		got := run(places, act)
		require.Equal(t, 0, got.code, "MEMQL_PLACES=%s %s, after %s: %s", places, act, after, got.output)
	}
	// stored is what the command has left: whether the claim names its address, which rows the
	// page has, and whether the two roles are apart.
	stored := func() (is string) {
		t.Helper()
		require.NoError(t, db.QueryRowContext(ctx, `SELECT concat_ws(' ',
			(SELECT 'named' FROM identity_bootstrap_enrollment WHERE reserved AND payload->>'FirstOwnerOrigin' IS NOT NULL),
			(SELECT string_agg(account_id, ' ' ORDER BY account_id) FROM identity_ownership),
			(SELECT 'apart' FROM (SELECT payload FROM "MemoryNodes" WHERE concept = 'v1:accounts:account' AND id LIKE '%:self' ORDER BY "createdAt" DESC LIMIT 1) a
				WHERE payload->>'separateOwnership' = 'true'))`).Scan(&is))
		return is
	}
	opensAndCloses := func(after string) {
		t.Helper()
		for _, places := range []string{"on", "off"} {
			if is := stored(); is != "" {
				require.Contains(t, is, "named", "after %s", after)
				done(places, "undo", after)
			}
			require.Empty(t, stored(), "after %s", after)
			done(places, "separate", after)
			require.Contains(t, stored(), "named", "after %s", after)
			done(places, "undo", after)
			require.Empty(t, stored(), "after %s", after)
		}
	}

	// Opened where places decide, then separated and undone where roles do.
	for _, step := range [][2]string{{"on", "separate"}, {"off", "separate"}, {"off", "undo"}, {"on", "separate"}, {"on", "undo"}} {
		done(step[0], step[1], "the one before")
	}

	// What a command does goes by what is stored, so each is run once from everything that the
	// others can leave.
	type step struct{ places, act string }
	four := []step{{"on", "separate"}, {"off", "separate"}, {"on", "undo"}, {"off", "undo"}}
	seen := map[string]bool{}
	var orders func(before []step)
	orders = func(before []step) {
		for _, next := range four {
			for _, one := range before {
				run(one.places, one.act)
			}
			run(next.places, next.act)
			path, is := append(slices.Clone(before), next), stored()
			require.Equal(t, next.act == "undo", is == "", "after %v: %s", path, is)
			if seen[is] {
				run("on", "undo")
				require.Empty(t, stored(), "after %v", path)
				continue
			}
			seen[is] = true
			opensAndCloses(fmt.Sprint(path))
			orders(path)
		}
	}
	orders(nil)
	require.Len(t, seen, 4, "%v", seen)

	// The program of v1.0.0-alpha.10 knows no row but "self": its undo leaves the one Owner's
	// page there, with a claim that names no address. Separating with either setting mends it.
	for _, places := range []string{"on", "off"} {
		olderUndo := "the undo of an earlier version, and then MEMQL_PLACES=" + places
		done("on", "separate", "the one before")
		done("off", "separate", "the one before")
		for _, statement := range []string{
			`DELETE FROM identity_ownership WHERE account_id = 'self'`,
			`UPDATE identity_bootstrap_enrollment SET payload = payload - 'FirstOwnerOrigin'`,
			`UPDATE "MemoryNodes" SET payload = payload - 'separateOwnership' WHERE concept = 'v1:accounts:account' AND id LIKE '%:self'`,
		} {
			_, err := db.ExecContext(ctx, statement)
			require.NoError(t, err, statement)
		}
		require.Equal(t, "instance", stored())
		done(places, "separate", olderUndo)
		require.Contains(t, stored(), "named instance", olderUndo)
		if places == "on" {
			again := run(places, "separate")
			require.Equal(t, 1, again.code, again.output)
			require.Contains(t, again.output, "the ownership page is already open")
		}
		opensAndCloses(olderUndo)
	}
}
