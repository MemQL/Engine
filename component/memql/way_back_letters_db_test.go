package memql

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// writesOfLetters is, by hand, each write by which somebody could keep the letters from the Owner
// or have them: the settings of the connection in all four kinds, by a new row, over the one that
// is there, by another name, switched off or deleted, and the address of the Owner. Whoever adds
// a way to write one of them adds it here.
var writesOfLetters = map[string]string{
	"the endpoint":                  `mutation setGlobalSecret(id: "endpoint", name: "EMAIL_ACS_ENDPOINT", encryptedValue: "x", fingerprint: "...x")`,
	"the endpoint beside it":        `mutation setGlobalSecret(id: "another", name: "EMAIL_ACS_ENDPOINT", encryptedValue: "x", fingerprint: "...x")`,
	"the endpoint in small letters": `mutation setGlobalSecret(id: "small", name: " email_acs_endpoint", encryptedValue: "x", fingerprint: "...x")`,
	"the endpoint by another name":  `mutation setGlobalSecret(id: "endpoint", name: "SOMETHING", encryptedValue: "x", fingerprint: "...x")`,
	"the key":                       `mutation setGlobalSecret(id: "key", name: "EMAIL_ACS_ACCESS_KEY", encryptedValue: "x", fingerprint: "...x")`,
	"the receiver of reports":       `mutation setGlobalSecret(id: "feedback", name: "EMAIL_ACS_FEEDBACK", encryptedValue: "x", fingerprint: "...x")`,
	"the endpoint of a partition":   `mutation setPartitionSecret(id: "theirs", name: "EMAIL_ACS_ENDPOINT", encryptedValue: "x", fingerprint: "...x")`,
	"a variable of that name":       `mutation setGlobalVariable(id: "v", name: "EMAIL_ACS_ENDPOINT", value: "x")`,
	"one of a partition":            `mutation setPartitionVariable(id: "v", name: "EMAIL_ACS_ENDPOINT", value: "x")`,
	"the endpoint switched off":     `insert("v1:platform:globalSecret", id="endpoint", payload={"active": false})`,
	"the Owner's address":           `mutation updateUser(userId: "v1:identity:user:operator", payload: {"primaryEmail": "elsewhere@example.test"})`,
	"the Owner written anew":        `mutation createUser(userId: "operator", displayName: "O", primaryEmail: "elsewhere@example.test", role: "owner")`,
}

// others go on: what is no setting of the letters, somebody else's address, and what a sign-in
// writes on the Owner's row.
var writesBesides = map[string]string{
	"another secret":     `mutation setGlobalSecret(id: "other", name: "EMAIL_LINK_KEY", encryptedValue: "x", fingerprint: "...x")`,
	"another variable":   `mutation setGlobalVariable(id: "other", name: "SHOWN", value: "x")`,
	"another address":    `mutation updateUser(userId: "v1:identity:user:staff", payload: {"primaryEmail": "staff.elsewhere@example.test"})`,
	"the Owner was seen": `mutation updateUser(userId: "v1:identity:user:operator", payload: {"displayName": "Seen"})`,
}

func byTheServer() context.Context {
	return auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "a-test"))
}

func connected(t *testing.T, e *MemQLEngine) {
	t.Helper()
	for id, name := range map[string]string{"endpoint": "EMAIL_ACS_ENDPOINT", "key": "EMAIL_ACS_ACCESS_KEY"} {
		_, err := e.Execute(byTheServer(), fmt.Sprintf(`mutation setGlobalSecret(id: %q, name: %q, encryptedValue: "sealed", fingerprint: "...d")`, id, name))
		require.NoError(t, err)
	}
}

// WHAT THE LETTERS NEED CAN'T BE CHANGED MEANWHILE, by nobody but the Owner: not by a Manager,
// nor by the server or whoever installed the instance. Once the way is over it can.
func TestWhatTheLettersNeedCantBeChangedMeanwhile(t *testing.T) {
	ctx := context.Background()
	for name, starts := range map[string]func(t *testing.T, e *MemQLEngine) (ends func()){
		"a link": func(t *testing.T, e *MemQLEngine) func() {
			_, err := e.StartWayBack(ctx, helps("manager", time.Now()))
			require.NoError(t, err)
			return func() { require.NoError(t, e.EndWayBack(ctx, helps("manager", time.Now()))) }
		},
		"the instance": func(t *testing.T, e *MemQLEngine) func() {
			seedPasskey(t, e, "manager", "theirs")
			_, err := e.StartWayBack(ctx, asksFor(time.Now()))
			require.NoError(t, err)
			return func() { // a sign-in at a node that knows of no such way
				seedAuthorityFixture(t, e, conceptIdentityIdentity, "lost", map[string]any{"active": true, "userId": userRef("operator"), "identityType": "passkey",
					"credentials": map[string]any{"credentialId": "credential-lost", "lastUsedAt": storedTime(time.Now())}})
			}
		},
		"the recovery key": func(t *testing.T, e *MemQLEngine) func() {
			seedRecoveryKey(t, e, "operator", "the-key", nil)
			use := recoveryAt(time.Now())
			use.Letters = true
			_, err := e.AskToUseRecoveryKey(ctx, use)
			require.NoError(t, err)
			return func() {
				require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "operator", How: "letter", Now: time.Now()}))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := managedInstance(t)
			connected(t, e)
			ends := starts(t, e)
			installer := auth.ContextWithInternalOrigin(rankActorCtx("system:operator", auth.RoleOwner))
			for what, write := range writesOfLetters {
				for who, as := range map[string]context.Context{"the server": byTheServer(), "whoever installed it": installer} {
					_, err := e.Execute(as, write)
					require.ErrorIs(t, err, ErrLettersAreKept, "%s by %s: %v", what, who, err)
				}
				_, err := e.Execute(request(e, signedInOn(t, e, "manager")), write)
				require.Error(t, err, "%s by the Manager", what)
			}
			for what, write := range writesBesides {
				_, err := e.Execute(byTheServer(), write)
				require.NoError(t, err, what)
			}
			owner := auth.ContextWithInternalOrigin(request(e, signedInOn(t, e, "operator")))
			for _, what := range []string{"the endpoint", "the key", "the endpoint of a partition", "a variable of that name", "the Owner's address"} {
				_, err := e.Execute(owner, writesOfLetters[what])
				require.NoError(t, err, "%s by the Owner", what)
			}
			ends()
			for _, what := range []string{"the endpoint", "the key", "a variable of that name", "the Owner's address"} {
				_, err := e.Execute(byTheServer(), writesOfLetters[what])
				require.NoError(t, err, "%s once it is over", what)
			}
		})
	}
}

// Before a way starts the Manager has no hand on the Owner's address or on a secret either.
func TestAManagerNeverHasTheOwnersAddress(t *testing.T) {
	e, _ := managedInstance(t)
	connected(t, e)
	for _, what := range []string{"the endpoint", "the endpoint switched off", "the endpoint of a partition", "the Owner's address", "the Owner written anew"} {
		_, err := e.Execute(request(e, signedInOn(t, e, "manager")), writesOfLetters[what])
		require.Error(t, err, what)
	}
	require.Equal(t, "operator@example.test", shownRow(t, e, conceptIdentityUser, "operator")["primaryEmail"])
}

// TWO AT ONCE: a way that is being started is stored before the write is judged.
func TestAWriteWaitsForAWayBackThatIsBeingStarted(t *testing.T) {
	e, other := managedInstance(t)
	connected(t, e)
	wrote := make(chan error, 1)
	require.NoError(t, e.database().RunInTx(context.Background(), nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		go func() {
			_, err := other.Execute(byTheServer(), writesOfLetters["the endpoint"])
			wrote <- err
		}()
		select {
		case err := <-wrote:
			t.Errorf("the write did not wait: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO identity_way_back (id, kind, owner_user_id, manager_user_id, asked_at) VALUES ('w', 'link', 'operator', 'manager', now())`)
		return err
	}))
	require.ErrorIs(t, <-wrote, ErrLettersAreKept)
}
