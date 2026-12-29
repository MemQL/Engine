package memql

import (
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/stretchr/testify/require"
)

// query_predicate_audit_db_test.go holds the real-engine guards for query
// predicates that must say exactly what the query's contract says.
//
// Every case seeds BOTH a row that must match the query's documented contract
// AND a row that must NOT, then asserts the inclusion half (matching row
// returned) AND the exclusion half (non-matching row omitted). A single-sided
// assertion would pass against a too-broad filter (returns everything) just as
// happily as against a correct one, so both halves are mandatory.
//
// The cases:
//   an optional equality guard -- an omitted optional arg must not narrow the
//                                 read, and a supplied one must still narrow.
//   usersScheduledForDeletion / usersInDeletionCooldown -- must return
//                                 ONLY users with deletionScheduledAt set, not
//                                 every active user.
//   expiredConsumedAuthCodes   -- the name says Consumed; the filter gates on
//                                 consumedAt!="" so unspent-but-expired codes are
//                                 excluded.
//
// Postgres-gated: skips when no DB is reachable, reusing sharedReadMergeEngine
// (component/memql/executor_mutation_readmerge_db_test.go), or booting its own
// engine where the case mounts a fixture domain.

// --- an optional equality guard neither narrows when omitted ----------------
// --- nor stops narrowing when supplied ---------------------------------------

// optionalGuardDomain mounts the owned rows the optional guard is read over.
const optionalGuardDomain = "probe"

const optionalGuardConcepts = `use identity.concepts.{ user }

/// An owned row with a completion flag.
@rowAuthz(owner="ownerUserId")
@belongsTo(account)
concept item {
  ownerUserId  string!
  title        string!
  done         bool
  accountId    string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`

const optionalGuardMutations = `/// Create an open item for the caller. ownerUserId is stamped from actor.userId.
@actor
mutation item createProbeItem {
  args {
    itemId  string!
    title   string!
  }
  insert {
    accept { title }
    stamp {
      id: args.itemId
      ownerUserId: actor.userId
      done: false
    }
  }
}

/// Write a new version of the caller's item from the supplied payload.
@actor
mutation item completeProbeItem {
  args {
    itemId   string!
    payload  object!
  }
  insert {
    id: args.itemId
    ownerUserId: actor.userId
    args.payload
  }
}
`

const optionalGuardQueries = `/// The caller's items, optionally narrowed by their completion flag.
@actor
query item probeItems {
  args {
    done  bool
  }
  filter  row => row.ownerUserId == actor.userId && (args.done == nil || row.done == args.done)
  sort     "row.createdAt", "desc"
  paginate 50
}
`

// TestQueryOptionalDoneFilterNotHardcoded holds a filter of two parts -- one
// unconditional conjunct ANDed with an optional equality guard,
// `(args.done == nil || row.done == args.done)` -- to the three answers it owes:
//
//   - omitted, the guard drops and BOTH values of the discriminator come back
//     (a hardcoded value would return only one of them);
//   - supplied, it still narrows, in both directions;
//   - the unconditional conjunct keeps applying either way, so a row it
//     excludes is never admitted by the optional half being absent.
//
// The exclusion control is an item belonging to somebody ELSE: it is refused
// by the filter's ownerUserId conjunct AND, independently, by the concept's
// @rowAuthz(owner="ownerUserId") tier. Both halves have to fail for it to
// appear, and either failing is a bug worth this test.
//
// A present `false` is deliberately one of the cases: the guard drops on
// ABSENCE and keeps a present false, so `probeItems(done: false)` must NARROW
// to the open item rather than widen to everything.
func TestQueryOptionalDoneFilterNotHardcoded(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	before := memorynodes.All()
	memqldsl.RegisterTree(optionalGuardDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(optionalGuardConcepts)},
		"mutations.memql": {Data: []byte(optionalGuardMutations)},
		"queries.memql":   {Data: []byte(optionalGuardQueries)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(optionalGuardDomain)
		memorynodes.ReplaceAll(before)
	})
	eng, _, _ := readMergeTestEngine(t)
	sfx := uniqueSuffix("item-optional")
	ctx := clusterOwnerCtx("u-item-" + sfx)
	strangerCtx := clusterOwnerCtx("u-item-other-" + sfx)

	openID := runMutation(t, ctx, eng, "createProbeItem", map[string]any{
		"itemId": fmt.Sprintf("v1:probe:item:open-%s", sfx), "title": "Still open",
	})
	doneID := runMutation(t, ctx, eng, "createProbeItem", map[string]any{
		"itemId": fmt.Sprintf("v1:probe:item:done-%s", sfx), "title": "Already done",
	})
	// completeProbeItem is authored as a partial insert{}, so the engine
	// read-merge carries title forward and only `done` changes.
	runMutation(t, ctx, eng, "completeProbeItem", map[string]any{
		"itemId": doneID, "payload": map[string]any{"done": true},
	})
	strangerID := runMutation(t, strangerCtx, eng, "createProbeItem", map[string]any{
		"itemId": fmt.Sprintf("v1:probe:item:stranger-%s", sfx), "title": "Not yours",
	})

	// Default (no done arg): every item the caller owns, whatever its state.
	// The completed item is the one a hardcoded predicate would silently drop.
	all := queryIds(t, ctx, eng, "probeItems()")
	require.True(t, contains(all, openID), "the open item MUST be listed, got %v", all)
	require.True(t, contains(all, doneID),
		"the completed item MUST be listed -- an omitted optional arg drops its guard and must "+
			"not narrow the read, got %v", all)
	require.False(t, contains(all, strangerID),
		"another user's item MUST be excluded -- the unconditional ownerUserId conjunct still "+
			"applies when the optional guard drops, got %v", all)

	// Supplied, the guard still narrows -- in both directions.
	doneOnly := queryIds(t, ctx, eng, "probeItems(done: true)")
	require.True(t, contains(doneOnly, doneID), "done=true MUST include the completed item, got %v", doneOnly)
	require.False(t, contains(doneOnly, openID), "done=true MUST exclude the open item, got %v", doneOnly)
	require.False(t, contains(doneOnly, strangerID), "done=true MUST exclude another user's item, got %v", doneOnly)

	openOnly := queryIds(t, ctx, eng, "probeItems(done: false)")
	require.True(t, contains(openOnly, openID), "done=false MUST include the open item, got %v", openOnly)
	require.False(t, contains(openOnly, doneID), "done=false MUST exclude the completed item, got %v", openOnly)
	require.False(t, contains(openOnly, strangerID), "done=false MUST exclude another user's item, got %v", openOnly)
}

// --- user-deletion queries gate on deletionScheduledAt ----------------------

func TestQueryUsersScheduledForDeletion_OnlyScheduled(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	eng, _, _ := sharedReadMergeEngine(t)
	ctx := clusterOwnerCtx("u-deldel")
	sfx := uniqueSuffix("deldel")

	scheduledID := fmt.Sprintf("v1:identity:user:sched-%s", sfx)
	plainID := fmt.Sprintf("v1:identity:user:plain-%s", sfx)

	for i, id := range []string{scheduledID, plainID} {
		runServerMutation(t, ctx, eng, "createUser", map[string]any{
			"userId": id, "displayName": fmt.Sprintf("Del %d", i),
			"primaryEmail": fmt.Sprintf("del-%d-%s@example.com", i, sfx),
		})
	}
	// Only the first gets a pending deletion.
	runServerMutation(t, ctx, eng, "scheduleAccountDeletion", map[string]any{"userId": scheduledID})

	// Both queries are @serverOnly: they take no required args and project
	// userFull, so a client-originated call would return every cooling-off
	// user's full row. The read is stamped the way its real callers reach it:
	// the deletion-sweep logics run as automation steps, stamped with internal
	// origin.
	sweepCtx := auth.ContextWithInternalOrigin(ctx)

	for _, q := range []string{"usersScheduledForDeletion()", "usersInDeletionCooldown()"} {
		got := queryIds(t, sweepCtx, eng, q)
		require.True(t, contains(got, scheduledID),
			"%s MUST return the user with deletionScheduledAt set, got %v", q, got)
		require.False(t, contains(got, plainID),
			"%s MUST exclude an active user with NO deletionScheduledAt -- it must not return every active user, got %v", q, got)

		// The origin gate, asserted here because this is the only place these
		// two run against a real engine with real rows: a CLIENT call must be
		// refused outright rather than quietly returning the set above. A
		// cluster OWNER is used deliberately -- the gate is ORIGIN, not role, so
		// even the most privileged wire caller is refused.
		_, err := eng.Execute(ctx, q)
		require.Error(t, err, "%s must refuse a client-originated call", q)
		require.Contains(t, err.Error(), "server-only",
			"%s refused a client call for the wrong reason: %v", q, err)
	}
}

// --- expiredConsumedAuthCodes gates on consumedAt ---------------------

func TestQueryExpiredConsumedAuthCodes_OnlyConsumed(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	// Codes are written and read by the server alone.
	ctx := auth.ContextWithInternalOrigin(clusterOwnerCtx("u-authcode"))
	sfx := uniqueSuffix("authcode")

	consumedID := fmt.Sprintf("v1:identity:authCode:consumed-%s", sfx)
	unconsumedID := fmt.Sprintf("v1:identity:authCode:unconsumed-%s", sfx)

	seedCode := func(id string) {
		runMutation(t, ctx, eng, "createAuthCode", map[string]any{
			"codeId": id, "code": "plain-" + id, "codeHash": "hash-" + id,
			"clientId": "client-1", "redirectURI": "https://app.example.com/cb",
			"userId": "u-authcode", "identityId": "v1:identity:identity:i-" + sfx,
			"magicLinkRequestId": "v1:identity:magicLinkRequest:ml-" + sfx,
			// Both codes are expired (well in the past) so expiry alone never
			// distinguishes them -- only consumedAt does.
			"expiresAt": "2020-01-01T00:00:00Z",
		})
	}
	seedCode(consumedID)
	seedCode(unconsumedID)

	// Spend exactly one of the two expired codes.
	runMutation(t, ctx, eng, "consumeAuthCode", map[string]any{"codeId": consumedID})

	got := queryIds(t, ctx, eng, `expiredConsumedAuthCodes(asOf:"2026-06-18T00:00:00Z")`)
	require.True(t, contains(got, consumedID),
		"an expired AND consumed auth code MUST be returned, got %v", got)
	require.False(t, contains(got, unconsumedID),
		"an expired-but-UNCONSUMED auth code MUST be excluded -- the name says Consumed, got %v", got)
}
