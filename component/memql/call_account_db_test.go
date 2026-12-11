package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// THE CALL'S ACCOUNT, RESOLVED.
//
// CallAccount answers "which account does this call act in". A row records
// that answer when neither its parent nor the write itself names an account,
// and an update carries a recorded account forward with nothing to change it
// afterwards. So a wrong answer here is meant to last, and each test below
// holds one way of getting it wrong.
//
// The first two tests need no database, and say so by not asking for one: what
// an entry point stated, who is plainly an operator, and who is plainly nobody
// are decided from the context alone. The rest resolve a person against real
// membership rows, real group rows and the real principal table, because every
// claim about "the account they belong to" is a claim about those reads.
// Postgres-gated like their neighbours; `make test` sets MEMQL_REQUIRE_DB=1,
// so a skip there is a failure rather than a green.

// TestTheCallAccountKeyAgreesWithBareShortId holds component/auth's own spelling
// of "the bare id" to BareShortId's.
//
// auth cannot import this package, so auth.ContextWithCallAccount restates the
// rule (auth's bareAccountId says why it does not reach for core/id either).
// Two statements of one rule drift, and this drift would be quiet: the key
// would hold one spelling of an account, every reader here would compare it
// against the other, and a row would record an account that matches nothing.
func TestTheCallAccountKeyAgreesWithBareShortId(t *testing.T) {
	for _, spelling := range []string{
		"acme",
		"self",
		"  acme ",
		"v1:accounts:account:acme",
		"v1:accounts:account:self",
		" v1:accounts:account:acme\n",
		// The identity file's own `account` concept, and any other prefix.
		"v1:identity:account:acme",
		"v2:accounts:account:acme",
		"v12:accounts:account:acct-0f3a",
		// A short id that carries colons of its own keeps them.
		"v1:accounts:account:a:b",
		// Segments ahead of the version segment are not part of the short id.
		"beta:v1:accounts:account:acme",
		// Not decomposable, so returned as it came by both.
		"v1:accounts:account",
		"v1:accounts:account:",
		"v1:accounts",
		"v1",
		"v:accounts:account:acme",
		"vx:accounts:account:acme",
		"acme:beta",
		"acct_0f3a-9",
	} {
		want := BareShortId(spelling)
		got, ok := auth.CallAccountFromContext(auth.ContextWithCallAccount(context.Background(), spelling))
		require.True(t, ok, "%q stated no account", spelling)
		require.Equal(t, want, got, "auth stores %q as %q, and BareShortId answers %q", spelling, got, want)
	}
}

// TestCallAccountFromTheContextAlone is everything CallAccount decides without
// reading a row, on an engine that has no database to read one from.
func TestCallAccountFromTheContextAlone(t *testing.T) {
	engine := newQuietEngine(t)

	owner := rankActorCtx("call-account-owner", auth.RoleOwner)
	member := rankActorCtx("call-account-member", auth.RoleWriter)
	system := auth.ContextWithSystemActor(context.Background(), "edge")
	connector := auth.ContextWithConnectorActor(context.Background(), "acme")
	automation := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "system:automation:indexRecordOnCreate", Role: auth.RoleReader, Unranked: true, Synthetic: true,
	})
	maintenance := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "system:maintenance:sweep", Role: auth.RoleOwner, Unranked: true, Synthetic: true,
	})
	anonymous := auth.ContextWithAnonymousActor(context.Background())

	t.Run("an account an entry point stated is the answer, whoever the actor is", func(t *testing.T) {
		for name, ctx := range map[string]context.Context{
			"nobody":        context.Background(),
			"an operator":   owner,
			"a person":      member,
			"the cluster":   system,
			"an automation": automation,
			"a connector":   connector,
			"anonymous":     anonymous,
			"a borrowed person, as a public form runs": auth.ContextWithUserActor(context.Background(), "call-account-site-owner"),
		} {
			stated := auth.ContextWithCallAccount(ctx, "v1:accounts:account:acme")
			require.Equal(t, "acme", engine.CallAccount(stated), "%s: the stated account was not the answer", name)
		}
		// And a nil engine still reads the key: nothing about it needs one.
		var none *MemQLEngine
		require.Equal(t, "acme", none.CallAccount(auth.ContextWithCallAccount(context.Background(), "acme")))
	})

	t.Run("a cluster operator acts in the primary account", func(t *testing.T) {
		for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin} {
			require.Equal(t, "self", engine.CallAccount(rankActorCtx("call-account-operator", role)),
				"%s is a cluster operator and acts in the primary account", role)
		}
	})

	t.Run("the cluster acting for itself acts in no account", func(t *testing.T) {
		for name, ctx := range map[string]context.Context{
			"no actor at all":           context.Background(),
			"a nil context":             nil,
			"the system actor":          system,
			"an automation's own actor": automation,
			// RoleOwner, like the seed materializer: the role buys the
			// cluster-owner escape and is not a person's rung, so it must not
			// read as "an operator, therefore the primary account".
			"a maintenance sweep": maintenance,
			// The same without the unranked flag. Every synthetic actor in the
			// tree carries both today, and it is the SYNTHETIC one that says
			// the cluster is acting: with only the role to go on, this is an
			// owner and would answer the primary account.
			"the cluster under a ranked owner role": auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:maintenance", Role: auth.RoleOwner, Synthetic: true}),
			"a connector":                           connector,
			"the anonymous actor":                   anonymous,
			"an actor with no id":                   auth.ContextWithAccess(context.Background(), &auth.AccessContext{Role: auth.RoleOwner}),
			// A malformed half of either named actor is still not a person,
			// whatever role sits beside it.
			"the anonymous flag on another role": auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "x", Role: auth.RoleOwner, IsAnonymous: true}),
			"a connector name on another role":   auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "x", Role: auth.RoleOwner, ConnectorName: "acme"}),
		} {
			require.Empty(t, engine.CallAccount(ctx), "%s acts in no account", name)
		}
	})

	t.Run("with no database a person is not guessed into the primary account", func(t *testing.T) {
		// "In no group" is an answer only a read can give, and an engine that
		// cannot make the read states nothing rather than the primary account.
		require.Empty(t, engine.CallAccount(member))
		require.Empty(t, engine.CallAccount(auth.ContextWithUserActor(context.Background(), "call-account-member")))
	})
}
