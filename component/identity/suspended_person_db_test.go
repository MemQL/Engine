package identity_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// suspended_person_db_test.go -- whose an address is.
//
// It is one person's, while they are active and while they are suspended. Nobody new is made
// for it, however it is written, because a suspended person comes back when the suspension is
// lifted, and somebody new would be a second person behind one address. An address that only
// contains theirs is somebody else's, and an account that is deleted leaves its address to
// whoever comes next. Over a real engine and real rows, because the engine narrows what the
// store compares.

func TestAnAddressIsOnePersons(t *testing.T) {
	engine, db := signInEngine(t)
	store := &identity.Store{Engine: engine, Logger: engine.Logger}
	mark := id.NewShortId()
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id LIKE ?`, "%"+mark+"%")
		require.NoError(t, err)
	})
	server := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	const kind = "v1:identity:user:"
	person, address := kind+"person-"+mark, "person-"+mark+"@example.test"
	made := 0
	comesIn := func(address string) (string, error) {
		made++
		somebody := fmt.Sprintf("%scomes-in-%d-%s", kind, made, mark)
		return somebody, authtest.FromBefore(func() error {
			return store.CreateUserOnFirstLogin(server, somebody, "Somebody", address, "reader", false, identity.UserProfileSeed{})
		})
	}
	isMade := func(somebody string) bool {
		t.Helper()
		row, err := (&identity.Store{Engine: engine}).LookupUserById(server, somebody)
		require.NoError(t, err)
		return row != nil
	}
	isTheirs := func(refusal error, code string) {
		t.Helper()
		for _, written := range []string{address, strings.ToUpper(address), " " + address + " "} {
			holder, err := store.HolderOfAddress(server, written)
			require.NoError(t, err)
			require.NotNil(t, holder, "%q", written)
			require.Equal(t, person, holder.ID, "%q", written)
			said, why := holder.AddressRefusal()
			require.Equal(t, code, said)
			require.ErrorIs(t, why, refusal)
			somebody, err := comesIn(written)
			require.ErrorIs(t, err, refusal, "%q", written)
			require.False(t, isMade(somebody), "%q: somebody new is made", written)
		}
	}
	change := func(fields map[string]any) {
		t.Helper()
		require.NoError(t, write(server, engine, "updateUser", map[string]any{"userId": person, "payload": fields}))
	}
	suspend := func() {
		t.Helper()
		change(map[string]any{"active": false, "suspendedAt": time.Now().UTC().Format(time.RFC3339Nano), "suspendedReason": "left"})
	}

	holder, err := store.HolderOfAddress(server, address)
	require.NoError(t, err)
	require.Nil(t, holder, "nobody has the address yet")
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(server, person, "Person", address, "developer", false, identity.UserProfileSeed{})
	}))
	isTheirs(identity.ErrAddressInUse, "address_in_use")
	suspend()
	isTheirs(identity.ErrPersonSuspended, "account_suspended")

	// More people than one page holds have an address that contains theirs, and each of
	// them is newer than all that is on record of the person.
	for i := range 55 {
		_, err := comesIn(fmt.Sprintf("n%d-%s", i, address))
		require.NoError(t, err)
	}
	isTheirs(identity.ErrPersonSuspended, "account_suspended")
	_, err = comesIn(address + ".example")
	require.NoError(t, err, "an address that contains theirs is somebody else's")

	// Nobody is made while nobody can say whose the address is.
	store.Engine = engineThatCannotSayWhose{engine}
	somebody, err := comesIn("nobody-has-" + mark + "@example.test")
	require.ErrorContains(t, err, "statement timeout")
	require.False(t, isMade(somebody))
	store.Engine = engine

	// So is the address of whoever was taken off the team, until their data is erased.
	change(map[string]any{"suspendedAt": "", "removedAt": time.Now().UTC().Format(time.RFC3339Nano)})
	isTheirs(identity.ErrPersonRemoved, "person_removed")
	change(map[string]any{"removedAt": ""})

	// Whoever is inactive and was never suspended has no suspension that anybody could
	// lift, so they keep nobody out. Somebody active has the address then, whoever had it
	// before.
	change(map[string]any{"suspendedAt": ""})
	holder, err = store.HolderOfAddress(server, address)
	require.NoError(t, err)
	require.Nil(t, holder)
	somebody, err = comesIn(address)
	require.NoError(t, err)
	suspend()
	holder, err = store.HolderOfAddress(server, address)
	require.NoError(t, err)
	require.NotNil(t, holder)
	require.Equal(t, somebody, holder.ID)
	require.NoError(t, write(server, engine, "deleteUserHard", map[string]any{"userId": somebody}))

	require.NoError(t, write(server, engine, "deleteUserHard", map[string]any{"userId": person}))
	somebody, err = comesIn(address)
	require.NoError(t, err, "a deleted account leaves its address to whoever comes next")
	now, err := store.LookupUserByEmail(server, address)
	require.NoError(t, err)
	require.NotNil(t, now)
	require.Equal(t, somebody, now.ID)

	people, err := store.UsersByEmailIncludingInactive(server, "")
	require.NoError(t, err)
	require.Empty(t, people, "no address is nobody's")
}

// engineThatCannotSayWhose fails to read who has an address.
type engineThatCannotSayWhose struct{ identity.EngineExecutor }

func (e engineThatCannotSayWhose) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(q, "query usersByEmailIncludingInactive(") {
		return nil, errors.New("statement timeout")
	}
	return e.EngineExecutor.Execute(ctx, q)
}
