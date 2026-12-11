package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A CLIENT ACCOUNT'S GROUP BINDS A PRIMARY PERSON ONLY IN A DECISION ABOUT THAT
// ACCOUNT (client approval design, "Decisions made while building"; the rule
// is graphGrantSource.GroupsBinding in rbac_grants.go, asked by
// auth.readGrants for a decision that names no account).
//
// Putting a primary person in a client account's group must not change what
// they may do anywhere else. A group grant replaces the role's answer for
// every member, so without the rule a client's `deny` on its own group bars
// the cluster owner from an app on the whole cluster the moment he is placed
// in it, and an `allow` hands a primary admin an app their role does not hold.
// Inside the account nothing changes: the group binds them there as it binds
// the client's own people, which is how a client keeps somebody out of its
// organization's data.
//
// Everything below is written through engine A and decided on engine B, which
// is installed as the cluster's grant and membership source: the two share one
// Postgres and nothing else, so B answers from rows.

// admit has the client account's owner place a primary person in the account,
// through engine a: the account's own decision, recorded on the membership.
func admit(t *testing.T, a *MemQLEngine, user string) {
	t.Helper()
	_, err := accessChange(t, a, "client-owner", clientOwnerRole, "client", map[string]any{"operation": "members", "userIds": []string{user}, "role": "developer"})
	require.NoError(t, err)
	require.Equal(t, "client-owner", membershipRow(t, a, "acct-client", user)["clientApprovedBy"])
}
