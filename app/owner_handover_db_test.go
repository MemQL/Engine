package app

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
)

// A HANDOVER THAT CANNOT BE STORED IS NO REFUSAL, AND AN INSTANCE OWNER HAS A RECOVERY KEY.
//
// Whoever takes an owner role over reads that the invitation is wrong only when it is. When
// the node could not read or store something on the way, nothing has changed, the answer says
// to try again, and the node's log has the cause. When the answer of the commit was lost, the
// node looks what is stored and says that, or that it could not look. And a handover ends the recovery key that the program
// made for whoever takes the role over, so the program makes the Instance Owner another one
// right after it. That is no part of the handover: when it fails, the role is theirs all the
// same.
//
// Where places decide there is one owner, and the organization goes with the instance.
func TestAHandoverSaysWhatBecameOfItAndLeavesARecoveryKey(t *testing.T) {
	bothWays(t, aHandoverSaysWhatBecameOfItAndLeavesARecoveryKey)
}

func aHandoverSaysWhatBecameOfItAndLeavesARecoveryKey(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	_, passkey, handle := olderInstance(t, ctx)
	run := runNodeProgram(ctx, "owner-roles", "separate")
	require.Equal(t, 0, run.code, run.output)
	ownerInvitations(t, true)
	withoutClaimMailbox(t)
	signInSender(t, "invitationMailer")
	address := loopbackAddress(t)
	nodeEnv(t, "identity", address)
	t.Setenv("MEMQL_NODE_ID", "handovers")
	node, log := startNodeLogging(t, ctx, "sign-in", buildSignInNode)

	type person struct {
		name, email, handle string
		passkey             *nodesPasskey
	}
	first := &person{"first", "owner@example.test", handle, passkey}
	next := &person{"next", "next@example.test", "", newNodesPasskey(t)}

	// offers has somebody offer a role of theirs, and returns what the letter's link proves.
	offers := func(from *person, scope string, to *person) (proof string) {
		t.Helper()
		session := passkeySignIn(t, ctx, address, from.passkey, from.handle, from.name)
		confirmOwnership(t, address, session.AccessToken, from.passkey, from.handle, map[string]any{"action": "invite", "scope": scope, "email": to.email})
		select {
		case letter := <-mailedInvitations:
			_, proof, _ = strings.Cut(letter.Link, "#handoff=")
		case <-time.After(5 * time.Second):
			t.Fatal("the invitation did not reach the sign-in sender")
		}
		return proof
	}
	accepts := func(who *person, proof string) (status int, code string) {
		t.Helper()
		var body []byte
		who.handle, status, body = answerOwnership(t, address, "", who.passkey, who.handle, map[string]any{"action": "accept", "proof": proof, "name": "Next Owner"})
		var said struct{ ErrorCode string }
		if status != http.StatusForbidden { // a refusal is plain text
			require.NoError(t, json.Unmarshal(body, &said), string(body))
		}
		return status, said.ErrorCode
	}
	owns := func(who *person) (roles struct{ Instance, Organization bool }) {
		t.Helper()
		session := passkeySignIn(t, ctx, address, who.passkey, who.handle, who.name)
		status, body := ownershipOnNode(t, address, session.AccessToken, map[string]string{"action": "read"})
		if status == http.StatusOK {
			require.NoError(t, json.Unmarshal(body, &roles))
		}
		return roles
	}
	recoveryKeys := func(who *person) (good []string) {
		t.Helper()
		require.NoError(t, node.BunDB().NewRaw(`SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = 'v1:identity:identity'
			ORDER BY id, "createdAt" DESC) newest WHERE payload->>'identityType' = 'recovery_key' AND payload->>'active' = 'true'
			AND payload->>'userId' IN (?, ?)`, who.handle, "v1:identity:user:"+who.handle).Scan(ctx, &good))
		return good
	}
	// while runs something while the database takes no row that a condition holds for. The
	// node's own work writes rows at any moment, so the trigger comes and goes under the lock
	// that it needs in the end.
	while := func(condition string, does func()) {
		t.Helper()
		const alone = `LOCK TABLE "MemoryNodes" IN ACCESS EXCLUSIVE MODE; `
		for _, statement := range []string{
			`CREATE FUNCTION takes_none() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the disk is full'; END $$`,
			`CREATE TRIGGER takes_none BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (` + condition + `) EXECUTE FUNCTION takes_none()`,
		} {
			_, err := node.BunDB().ExecContext(ctx, alone+statement)
			require.NoError(t, err)
		}
		defer func() {
			_, err := node.BunDB().ExecContext(ctx, alone+`DROP FUNCTION takes_none() CASCADE`)
			require.NoError(t, err)
		}()
		does()
	}

	// through runs something while the engine reaches the database through a connector that a test
	// decides on.
	through := func(before func(statement string) error, commits func(last string, commit func() error) error, does func()) {
		t.Helper()
		pool := bun.NewDB(sql.OpenDB(&dbtest.WatchedCommits{
			Connector: pgdriver.NewConnector(pgdriver.WithDSN(os.Getenv("MEMQL_DATABASE_DSN"))), Before: before, Commit: commits,
		}), pgdialect.New())
		t.Cleanup(func() { _ = pool.Close() })
		node.engine.SetDatabaseGetter(func() *bun.DB { return pool })
		defer node.engine.SetDatabaseGetter(node.BunDB)
		does()
	}
	// unread is through while no statement is answered that holds some words.
	unread := func(words string, does func()) {
		t.Helper()
		through(func(statement string) error {
			if strings.Contains(statement, words) {
				return errors.New("the database is away")
			}
			return nil
		}, func(_ string, commit func() error) error { return commit() }, does)
	}
	// losing is through while the commit of an owner role's change gives an error. The change may
	// be stored all the same, and the database may be away after it.
	losing := func(stored, away bool, does func()) {
		t.Helper()
		var lost atomic.Bool
		through(func(statement string) error {
			if away && lost.Load() && strings.Contains(statement, "pg_advisory_xact_lock") {
				return errors.New("the database is away")
			}
			return nil
		}, func(last string, commit func() error) error {
			if !strings.HasPrefix(last, "INSERT INTO identity_ownership") {
				return commit()
			}
			if stored {
				if err := commit(); err != nil {
					return err
				}
			}
			lost.Store(true)
			return errors.New("the connection broke")
		}, does)
		require.True(t, lost.Load())
	}

	var proof string // of the invitation that is open
	namesNobody := func(line string) {
		t.Helper()
		require.NotContains(t, line, proof)
		for _, who := range []*person{first, next} {
			require.NotContains(t, line, who.email)
			require.NotContains(t, line, who.handle)
		}
	}
	// notChanged is the answer when something stood in the way. The log has one more line for it,
	// with the cause.
	told := 0
	notChanged := func(status int, code, cause string) {
		t.Helper()
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.Equal(t, "ownership_not_changed", code)
		lines := log.linesWith("ownership_not_changed")
		told++
		require.Len(t, lines, told)
		require.Contains(t, lines[told-1], cause)
		namesNobody(lines[told-1])
	}
	reviews := func(proof string) (status int, code string) {
		t.Helper()
		status, body := ownershipOnNode(t, address, "", map[string]any{"action": "review", "proof": proof})
		var said struct{ ErrorCode string }
		if status != http.StatusForbidden {
			require.NoError(t, json.Unmarshal(body, &said), string(body))
		}
		return status, said.ErrorCode
	}

	atFirst := recoveryKeys(first)
	require.Len(t, atFirst, 1)
	scope := "organization"
	if auth.PlacesDecide() {
		scope = "instance"
	}
	proof = offers(first, scope, next)
	fails := func(cause string) func() {
		return func() {
			t.Helper()
			status, code := accepts(next, proof)
			notChanged(status, code, cause)
		}
	}
	// The passkey of somebody new is stored first, then the person, then the handover. Once the
	// person is there, the use of their passkey comes first.
	while(`true`, fails("the disk is full"))
	while(`NEW.payload->>'action' = 'ownership_accept'`, fails("the disk is full"))
	if auth.PlacesDecide() { // their passkey is stored, and nobody is there whom it signs in
		var kept, given int
		require.NoError(t, node.BunDB().NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND payload->>'identityType' = 'passkey'
			AND payload->>'userId' IN (?, ?)`, next.handle, "v1:identity:user:"+next.handle).Scan(ctx, &kept))
		require.Equal(t, 1, kept)
		for arm, ask := range map[string]identityhttp.WebAuthnLoginBeginRequest{
			"for a client":    {ClientId: "example-client", RedirectURI: nodesRedirectURI, State: "s", CodeChallenge: helperChallenge, CodeChallengeMethod: "S256"},
			"for the browser": {FirstParty: true},
		} {
			status, body := touchFor(t, address, next.passkey, next.handle, ask)
			require.NotEqual(t, http.StatusOK, status, "%s: %s", arm, body)
		}
		require.NoError(t, node.BunDB().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept IN ('v1:identity:authCode', 'v1:identity:authSession')
			AND payload->>'userId' IN (?, ?)`, next.handle, "v1:identity:user:"+next.handle).Scan(ctx, &given))
		require.Zero(t, given, "no code and no session")
	}
	while(`true`, fails("the disk is full"))
	unread(base64.RawURLEncoding.EncodeToString(next.passkey.credentialID), fails("the database is away"))
	for _, words := range []string{"identity_ownership", next.email} {
		unread(words, func() {
			status, code := reviews(proof)
			notChanged(status, code, "the database is away")
		})
	}
	session := passkeySignIn(t, ctx, address, first.passkey, first.handle, first.name)
	unread("identity_ownership", func() {
		status, body := ownershipOnNode(t, address, session.AccessToken, map[string]string{"action": "read"})
		var said struct{ ErrorCode string }
		require.NoError(t, json.Unmarshal(body, &said), string(body))
		notChanged(status, said.ErrorCode, "the database is away")
	})
	require.True(t, owns(first).Instance && owns(first).Organization, "the owner stays who they were")

	status, _ := accepts(next, proof)
	require.Equal(t, http.StatusOK, status, "the invitation is still good")
	require.True(t, owns(next).Organization)
	if scope == "instance" {
		require.True(t, owns(next).Instance)
		require.Empty(t, recoveryKeys(first), "whoever hands the instance on has none left")
		require.Len(t, recoveryKeys(next), 1, "the new owner has one")
		require.False(t, owns(first).Instance || owns(first).Organization)
	} else {
		require.Equal(t, atFirst, recoveryKeys(first), "whoever hands the organization on keeps theirs")
		require.Empty(t, recoveryKeys(next), "the Organization Owner has none of the program's")
	}
	status, _ = reviews(proof)
	require.Equal(t, http.StatusForbidden, status, "a used invitation is refused")

	// The first one takes it back, which ends the key that they had.
	status, _ = accepts(first, offers(next, scope, first))
	require.Equal(t, http.StatusOK, status)
	again := recoveryKeys(first)
	require.Len(t, again, 1)
	require.NotEqual(t, atFirst, again)

	proof = offers(first, "instance", next)
	while(`NEW.payload->>'identityType' = 'recovery_key' AND NEW.payload->>'active' = 'true'`, func() {
		status, _ := accepts(next, proof)
		require.Equal(t, http.StatusOK, status, "the handover is over, whatever becomes of the next key")
	})
	require.True(t, owns(next).Instance)
	require.Empty(t, recoveryKeys(next))
	require.Empty(t, recoveryKeys(first), "whoever hands the instance on has none left")
	require.NotEmpty(t, log.linesWith("recovery-key invariant did not complete"))

	proof = offers(next, "instance", first)
	losing(true, false, func() {
		status, _ := accepts(first, proof)
		require.Equal(t, http.StatusOK, status, "the handover is stored")
	})
	require.True(t, owns(first).Instance)
	require.Len(t, recoveryKeys(first), 1)
	require.NotEqual(t, again, recoveryKeys(first), "the one from before ended, and there is another")

	proof = offers(first, "instance", next)
	losing(false, false, fails("the connection broke"))
	require.True(t, owns(first).Instance)
	losing(true, true, func() {
		status, code := accepts(next, proof)
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.Equal(t, "ownership_uncertain", code)
	})
	lines := log.linesWith("ownership_uncertain")
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "the connection broke")
	require.Contains(t, lines[0], "the database is away")
	namesNobody(lines[0])
	require.True(t, owns(next).Instance)
}
