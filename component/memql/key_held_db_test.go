package memql

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// holdsVersions keeps the versions of a row still until release, as somebody who is about to
// write it does.
func holdsVersions(t *testing.T, db *bun.DB, concept, id string) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, lockRowVersions(context.Background(), tx, concept, id))
	return func() { require.NoError(t, tx.Commit()) }
}

// waitUntilQueued waits until as many writers wait for the versions of these rows.
func waitUntilQueued(t *testing.T, db *bun.DB, want int, rows ...string) {
	t.Helper()
	require.Eventually(t, func() bool {
		waiting := 0
		require.NoError(t, db.NewRaw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND classid = 1296387415
			AND objid IN (SELECT (hashtext(id)::bigint & 4294967295)::oid FROM unnest(ARRAY[?]::text[]) AS id)`, bun.In(rows)).Scan(context.Background(), &waiting))
		return waiting == want
	}, 10*time.Second, 5*time.Millisecond, "nobody waits for %v", rows)
}

func systemKeyWriter() context.Context {
	claims := map[string]any{"sub": "system:identity-credential", "role": "system"}
	return auth.ContextWithInternalOrigin(auth.ContextWithToken(auth.ContextWithClaims(context.Background(), claims), auth.BuildTokenInfo(claims)))
}

// A KEY THAT HAS ENDED STAYS ENDED, WHOEVER IS USING IT.
//
// Every use of a key is written on its row, and so are its name and what else changes. One of
// those is under way, and has read the key while it was good, when the person's address is
// shown. The key ends first. What was read before that is not written over it, for a key that
// an administrator made as for any other.
func TestAKeyInUseEndsWhenAnAddressIsShown(t *testing.T) {
	e := boundaryCast(t)
	const stamp = `lastUsedAt: "2026-12-24T10:00:00Z"`
	for name, use := range map[string]struct {
		kind, statement string
		credentials     map[string]any
		dropped         bool // one more use, which nobody has to know of
	}{
		"a token's use":     {"api_key", `mutation bumpPATLastUsedAt(identityId: %q, ` + stamp + `)`, map[string]any{"keyHash": "h"}, true},
		"a badge's use":     {"badge", `mutation touchBadgeLastUsed(identityId: %q, credentials: {keyHash: "h", registeredBy: "adm", ` + stamp + `})`, map[string]any{"keyHash": "h", "registeredBy": "adm"}, true},
		"a passkey's use":   {"passkey", `mutation recordPasskeyAssertion(identityId: %q, credentialId: "c", publicKey: "k", signCount: 1, aaguid: "", transports: [], backupEligible: true, backupState: true, registeredBy: "invited", ` + stamp + `)`, map[string]any{"credentialId": "c", "publicKey": "k", "registeredBy": "invited"}, false},
		"a passkey's name":  {"passkey", `mutation renamePasskeyIdentity(identityId: %q, label: "another")`, map[string]any{"credentialId": "c", "publicKey": "k", "registeredBy": "invited"}, false},
		"a recovery key":    {"recovery_key", `mutation claimRecoveryKey(identityId: %q, claimedAt: "2026-12-24T10:00:00Z", claimedFromIP: "")`, map[string]any{"keyHash": "h", "boundOwnerUserId": "invited", "mintedBy": "system:identity-svc"}, false},
		"any part of a key": {"api_key", `mutation updateIdentity(identityId: %q, payload: {label: "another"})`, map[string]any{"keyHash": "h"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			letInByLink(t, e, "invited", nil)
			key := uniqueSuffix("in-use")
			forgets(t, e, key)
			seedAuthorityFixture(t, e, conceptIdentityIdentity, key, map[string]any{"active": true, "userId": "invited", "identityType": use.kind, "label": "a key", "credentials": use.credentials})
			row := conceptIdentityIdentity + ":" + key
			release := holdsVersions(t, e.database(), conceptIdentityIdentity, key)
			shown, used := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := e.AddressShown(context.Background(), "invited", fromLetter)
				shown <- err
			}()
			waitUntilQueued(t, e.database(), 1, row)
			go func() {
				_, err := e.Execute(systemKeyWriter(), fmt.Sprintf(use.statement, key))
				used <- err
			}()
			waitUntilQueued(t, e.database(), 2, row)
			release()
			require.NoError(t, <-shown)
			if err := <-used; use.dropped {
				require.True(t, IsRowVersionChanged(err), "%v", err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, key)["active"], "the key is good again")
		})
	}
}

// A key is named by a node whose clock is ahead, after it was found and before its lock was had.
// It ends as it is by then: with that name, and later than it by whichever clock.
func TestAKeyThatChangedMeanwhileEndsAsItIs(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	key := uniqueSuffix("in-use")
	forgets(t, e, key)
	payload := map[string]any{"active": true, "userId": "invited", "identityType": "api_key", "label": "a key", "credentials": map[string]any{"keyHash": "h"}}
	seedAuthorityFixture(t, e, conceptIdentityIdentity, key, payload)
	release := holdsVersions(t, e.database(), conceptIdentityIdentity, key)
	shown := make(chan error, 1)
	go func() {
		_, err := e.AddressShown(context.Background(), "invited", fromLetter)
		shown <- err
	}()
	waitUntilQueued(t, e.database(), 1, conceptIdentityIdentity+":"+key)
	_, err := e.database().ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept)
		SELECT id, now() + interval '1 minute', "createdBy", schema, payload || '{"label": "another"}', concept FROM "MemoryNodes" WHERE id = ?`, conceptIdentityIdentity+":"+key)
	require.NoError(t, err)
	release()
	require.NoError(t, <-shown)
	ended := shownRow(t, e, conceptIdentityIdentity, key)
	require.Equal(t, false, ended["active"], "the key is good again")
	require.Equal(t, "another", ended["label"])
}

// Somebody signs in with a passkey at the moment when their address is shown: the use of it is
// held to the person as well as to the key. Neither waits for the other for good.
func TestAUseHeldToThePersonAndAnAddressBeingShownBothEnd(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	key := uniqueSuffix("in-use")
	forgets(t, e, key)
	seedAuthorityFixture(t, e, conceptIdentityIdentity, key, map[string]any{"active": true, "userId": "invited", "identityType": "passkey", "label": "a key",
		"credentials": map[string]any{"credentialId": "c", "publicKey": "k", "registeredBy": "invited"}})
	person, _, err := authorityRow(context.Background(), e.database(), conceptIdentityUser, "invited")
	require.NoError(t, err)
	row := conceptIdentityIdentity + ":" + key
	release := holdsVersions(t, e.database(), conceptIdentityIdentity, key)
	shown, used := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := e.Execute(ContextWithRowVersionFence(systemKeyWriter(), conceptIdentityUser, "invited", person.CreatedAt),
			fmt.Sprintf(`mutation renamePasskeyIdentity(identityId: %q, label: "another")`, key))
		used <- err
	}()
	waitUntilQueued(t, e.database(), 1, row)
	go func() {
		_, err := e.AddressShown(context.Background(), "invited", fromLetter)
		shown <- err
	}()
	waitUntilQueued(t, e.database(), 2, row, conceptIdentityUser+":invited")
	release()
	require.NoError(t, <-used)
	require.NoError(t, <-shown)
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, key)["active"])
}

// Whoever ends a key ends it, however busy it is, and a name that is given it is kept.
func TestAKeyInUseIsEndedAndNamedByItsPerson(t *testing.T) {
	e := boundaryCast(t)
	key := uniqueSuffix("busy")
	forgets(t, e, key)
	seedAuthorityFixture(t, e, conceptIdentityIdentity, key, map[string]any{"active": true, "userId": "member", "identityType": "api_key", "label": "a script", "credentials": map[string]any{"keyHash": "h"}})
	ctx, stop := context.WithCancel(systemKeyWriter())
	defer stop()
	var users sync.WaitGroup
	for range 3 {
		users.Add(1)
		go func() {
			defer users.Done()
			for ctx.Err() == nil {
				_, err := e.Execute(ctx, fmt.Sprintf(`mutation bumpPATLastUsedAt(identityId: %q, lastUsedAt: %q)`, key, time.Now().UTC().Format(time.RFC3339Nano)))
				if err != nil && ctx.Err() == nil && !IsRowVersionChanged(err) {
					t.Errorf("a use: %v", err)
					return
				}
			}
		}()
	}
	for i := range 10 {
		name := fmt.Sprintf("name %d", i)
		_, err := e.Execute(systemKeyWriter(), fmt.Sprintf(`mutation updateIdentity(identityId: %q, payload: {label: %q})`, key, name))
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond)
		require.Equal(t, name, shownRow(t, e, conceptIdentityIdentity, key)["label"], "a use wrote the name of before over it")
	}
	_, err := e.Execute(systemKeyWriter(), fmt.Sprintf(`mutation revokePATIdentity(identityId: %q)`, key))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	stop()
	users.Wait()
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, key)["active"])
}

// WHOEVER HOLDS A WRITE THEMSELVES IS TOLD AT ONCE that what they read has changed: the key, or
// the person whom it is written for. Reading the key again would not make that good.
func TestAWriteOfAKeyThatItsCallerHoldsIsAnsweredAtOnce(t *testing.T) {
	e := boundaryCast(t)
	key := uniqueSuffix("held")
	forgets(t, e, key)
	seedAuthorityFixture(t, e, conceptIdentityIdentity, key, map[string]any{"active": true, "userId": "member", "identityType": "api_key", "label": "a script", "credentials": map[string]any{"keyHash": "h"}})
	for concept, id := range map[string]string{conceptIdentityIdentity: key, conceptIdentityUser: "member"} {
		began := time.Now()
		_, err := e.Execute(ContextWithRowVersionFence(systemKeyWriter(), concept, id, time.Now().Add(-time.Hour)), fmt.Sprintf(`mutation revokePATIdentity(identityId: %q)`, key))
		require.ErrorIs(t, err, ErrRowVersionChanged, concept)
		require.Less(t, time.Since(began), keyRereadFor/2, concept)
	}
	require.Equal(t, true, shownRow(t, e, conceptIdentityIdentity, key)["active"])
}
