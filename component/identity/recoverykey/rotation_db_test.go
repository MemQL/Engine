package recoverykey_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/recoverykey"
)

// auditTrail keeps the events an operation records.
type auditTrail []identity.AuditEvent

func (a *auditTrail) Log(_ context.Context, event identity.AuditEvent) { *a = append(*a, event) }

// Two keys can be live at once: two replacements at the same moment leave two,
// and so does one that breaks off half-way. The next replacement leaves its own
// key alone and turns off every older one.
//
// The operation is adminops', whose own tests drive an engine double. A double
// answers with a key's row alone. The engine's answer also holds the records
// that row refers to, and a key refers to its owner, who has to exist here.
func TestReplacingTheRecoveryKeyTurnsOffEveryOlderOne(t *testing.T) {
	eng, _ := recoverykey.RealEngine(t)
	system := identity.ContextWithSystemCredentialActor(context.Background())

	// Digits only: the id goes through short-id canonicalization.
	name := "rk-owner-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	require.NoError(t, authtest.FromBefore(func() error {
		return (&identity.Store{Engine: eng}).CreateUserOnFirstLogin(system, name, name, name+"@example.test", "owner", false, identity.UserProfileSeed{})
	}))
	owner := "v1:identity:user:" + name

	keys := &recoverykey.Store{Engine: eng}
	var older []string
	for range 2 {
		plain, hash, err := recoverykey.Mint()
		require.NoError(t, err)
		id, err := recoverykey.NewId()
		require.NoError(t, err)
		require.NoError(t, keys.Create(system, id, owner, hash, owner, "", recoverykey.DefaultLabel))
		older = append(older, plain)
	}

	var trail auditTrail
	svc, err := adminops.New(&adminops.Service{Engine: eng, Audit: &trail})
	require.NoError(t, err)
	replaced := svc.RotateRecoveryKey(auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: owner, PrimaryEmail: name + "@example.test", Role: auth.RoleOwner,
	}), &auth.TokenInfo{Subject: owner}), owner)

	assert.True(t, replaced.OK, "the key was replaced, and the answer is a failure: %s", replaced.ErrorMessage)
	if assert.Len(t, trail, 1) {
		assert.Equal(t, identity.AuditOutcomeSuccess, trail[0].Outcome, "the audit trail calls it a failure")
	}
	for i, want := range []recoverykey.State{recoverykey.StateDeactivated, recoverykey.StateDeactivated, recoverykey.StateValid} {
		_, state, err := keys.Resolve(system, append(older, replaced.RecoveryKey)[i])
		require.NoError(t, err)
		assert.Equal(t, want, state, "key %d of 3, oldest first", i+1)
	}
}
