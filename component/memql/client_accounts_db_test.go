package memql

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// Being in a client account (client approval design, "Being in a client
// account"): a primary person is in a client account only when that account
// admitted them. These tests hold the two forms of the answer --
// accountAccessState.inAccount over the loaded state and
// MemQLEngine.clientAccountRoles from rows per request -- to the rule and to
// each other.

// membershipRow is the stored newest membership row's payload, or nil.
func membershipRow(t *testing.T, e *MemQLEngine, group, user string) map[string]any {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), conceptIdentityGroupMembership, group+"-"+user)
	require.NoError(t, err)
	if !found {
		return nil
	}
	return accountRowPayload(row)
}

// accessChange runs one accountAccessUpdate against the account's current
// revision, so a test reads as the sequence of decisions it makes.
func accessChange(t *testing.T, e *MemQLEngine, user string, role auth.Role, account string, args map[string]any) (map[string]any, error) {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), conceptAccount, account)
	require.NoError(t, err)
	require.True(t, found)
	args["revision"] = stringFromAny(accountRowPayload(row)["accessRevision"])
	return hierarchyCall(t, e, user, role, account, args)
}

const clientOwnerRole = auth.Role("viewer")

// An approval is the account's decision and lasts until somebody removes the
// person. Push A let an edit by someone outside the account (the cluster owner
// or a standing staff role) through and made it neither end nor widen the
// approval (fix round 1 of Task A1). Task B4 refuses the edit itself: nobody
// outside a client account changes its people, so the stored row is exactly
// what the account approved.
