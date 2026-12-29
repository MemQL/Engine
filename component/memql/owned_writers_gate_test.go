package memql

// owned_writers_gate_test.go -- a mutation that stores a row of an owned concept
// writes its caller as the owner, or says who may call it (owned_writers.go). It
// needs no database: it reads declarations, and starts an engine over none.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// ownerMutations are mutations over the memo that differ in what they do with its
// owner, beside those of memoMutations. A block is what the mutation writes, as an
// author would write it.
var ownerMutations = func() map[string]string {
	out := map[string]string{}
	add := func(gate, name, args, block string) {
		out[name] = fmt.Sprintf("/// %s.\n%smutation memo %s {\nargs {\nmemoId string!\n%s\n}\n%s\n}\n\n", name, gate, name, args, block)
	}
	const (
		admins = "@requiresRank(\"admin\")\n"
		actor  = "@actor\n"
		owner  = "ownerUserId string!"
		whole  = "payload object!"
	)
	add("", "giveMemo", owner, "update { accept { ownerUserId } stamp { id: args.memoId } }")
	add(admins, "giveMemoAsAdmin", owner, "update { accept { ownerUserId } stamp { id: args.memoId } }")
	add("@requiresRank(\"reader\")\n", "giveMemoAsAnybody", owner, "update { accept { ownerUserId } stamp { id: args.memoId } }")
	add("@serverOnly\n", "giveMemoInternally", owner, "update { accept { ownerUserId } stamp { id: args.memoId } }")
	add("", "freeMemo", "", "update { stamp { id: args.memoId\nownerUserId: \"\" } }")
	add(actor, "takeMemo", "", "update { stamp { id: args.memoId\nownerUserId: actor.userId } }")
	add(actor, "addMemoForOrMine", "ownerUserId string", "insert { stamp { id: args.memoId\ntext: \"new\"\nownerUserId: args.ownerUserId ?? actor.userId } }")
	add("", "addWholeMemo", whole, "insert { id: args.memoId\nargs.payload }")
	add(actor, "addWholeMemoAsMine", whole, "insert { id: args.memoId\nargs.payload\nownerUserId: actor.userId }")
	add("", "changeWholeMemo", whole, "update { id: args.memoId\nargs.payload }")
	add(actor, "changeWholeMemoAsMine", whole, "update { id: args.memoId\nargs.payload\nownerUserId: actor.userId }")
	out["addMemoAtMyId"] = "/// addMemoAtMyId.\n@actor\nmutation memo addMemoAtMyId {\nargs {\ntext string!\nownerUserId string!\n}\ninsert { accept { text, ownerUserId } stamp { id: actor.userId } }\n}\n\n"
	for name, body := range memoMutations {
		out[name] = body
	}
	return out
}()

// ownerCases is each of them over a memo its owner reads and changes, with what the
// load says to it, or nothing.
var ownerCases = []struct{ mutation, says string }{
	// A new memo is its caller's, or the mutation says who may name another.
	{"addMyMemo", ""},
	{"addMemoAsAdmin", ""},
	{"addMemoAsManager", ""},
	{"addMemoInternally", ""},
	{"addMemo", `stores a new row of "v1:fixture:memo"`},
	{"addMemoFor", `stores a new row of "v1:fixture:memo"`},
	{"addMemoForOrMine", "stores a new row"},
	{"addMemoAtMyId", "stores a new row"},
	{"addMemoAsAnybody", "stores a new row"},
	{"addWholeMemo", "stores a new row"},
	{"addWholeMemoAsMine", ""},
	// A change of a memo leaves the owner alone, for the tier compares the stored
	// one with the caller, or is held to the same.
	{"rewordMemo", ""},
	{"setMyMemo", ""},
	{"takeMemo", ""},
	{"giveMemoAsAdmin", ""},
	{"giveMemoInternally", ""},
	{"giveMemo", `can give a row of "v1:fixture:memo" to another person`},
	{"giveMemoAsAnybody", "can give a row"},
	{"freeMemo", "can give a row"},
	{"changeWholeMemo", "can give a row"},
	{"changeWholeMemoAsMine", ""},
}

func ownerBundle(tier string, mutations ...string) map[string]string {
	files := map[string]string{"concepts.memql": memoConcepts(tier)}
	for _, name := range mutations {
		files["mutations.memql"] += ownerMutations[name]
	}
	return files
}

func TestAMutationOverAnOwnedConceptWritesItsCallerOrSaysWhoMayCallIt(t *testing.T) {
	for _, tc := range ownerCases {
		t.Run(tc.mutation, func(t *testing.T) {
			registerPack(t, serverWrittenDomain, ownerBundle(ownedMemo, tc.mutation))
			err, _ := bootOverTree(t)
			refusedFor(t, err, RuleOwnerUnstated, tc.says)
			if tc.says != "" {
				for _, says := range []string{"fixture." + tc.mutation, "ownerUserId: actor.userId", "@requiresRank", "@requiresCapability", "@serverOnly", "in fixture/mutations.memql"} {
					require.ErrorContains(t, err, says)
				}
			}
		})
	}
}

// It is asked of a mutation of another domain as well, and of no kind but an owned
// one: the cluster-owner tier refuses everybody else's new row by itself, and who
// writes what the server writes is said on the concept.
func TestWhichMutationsAreAskedForTheOwner(t *testing.T) {
	const other = "fixtureother"
	for _, tc := range []struct {
		name, tier string
		elsewhere  bool
		mutation   string
		rule       string
	}{
		{"another domain's", ownedMemo, true, "addMemoFor", RuleOwnerUnstated},
		{"another domain's own", ownedMemo, true, "addMyMemo", ""},
		{"a floor beside the owner", "@rowAuthz(owner=\"ownerUserId\", clusterOwner, rankFloor=\"admin\")\n", false, "addMemo", RuleOwnerUnstated},
		{"queries beside the owner", "@rowAuthz(owner=\"ownerUserId\", gatedQueries)\n", false, "addMemo", RuleOwnerUnstated},
		{"the cluster owner's", keptMemo, false, "addMemo", ""},
		{"the server's", ownedMemo + "@serverWritten\n", false, "addMemo", RuleWriterUnstated},
		{"the server's, by a mutation it names", ownedMemo + "@serverWritten(through=\"giveMemo\")\n", false, "giveMemo", RuleWrittenThrough},
		{"the server's, by one that says who may call it", ownedMemo + "@serverWritten(through=\"giveMemoAsAdmin\")\n", false, "giveMemoAsAdmin", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var own []string
			if !tc.elsewhere {
				own = append(own, tc.mutation)
			} else {
				registerPack(t, other, map[string]string{"mutations.memql": "use fixture.concepts.{ memo }\n\n" + ownerMutations[tc.mutation]})
			}
			registerPack(t, serverWrittenDomain, ownerBundle(tc.tier, own...))
			err, _ := bootOverTree(t)
			if tc.rule == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.rule)
			for _, rule := range []string{RuleOwnerUnstated, RuleWriterUnstated, RuleWrittenThrough} {
				if rule != tc.rule {
					require.NotContains(t, err.Error(), rule)
				}
			}
			if tc.elsewhere {
				require.ErrorContains(t, err, other+"/mutations.memql")
			}
		})
	}
}

// A bundle in MEMQL_DSL_PATH was not built with the node it meets: the node starts
// with it as it did before, and says once which of its mutations let their caller
// name the owner. That goes for one over the program's kind too.
func TestAMountedMutationThatLeavesTheOwnerOpenIsToldAndTheNodeStarts(t *testing.T) {
	authtest.RolesDecide(t)
	const lending = "lending"
	registerPack(t, lending, map[string]string{"concepts.memql": strings.ReplaceAll(memoConcepts(ownedMemo), "memo", "loan")})
	var asked, want []string
	for _, tc := range ownerCases {
		asked = append(asked, tc.mutation)
		if tc.says != "" {
			want = append(want, "fixture."+tc.mutation+" in fixture/mutations.memql")
		}
	}
	files := ownerBundle(ownedMemo, asked...)
	files["lending.memql"] = "use lending.concepts.{ loan }\n\n" +
		strings.NewReplacer("mutation memo addMemoFor", "mutation loan addLoanFor", "/// addMemoFor", "/// addLoanFor").Replace(ownerMutations["addMemoFor"])
	want = append(want, "fixture.addLoanFor in fixture/lending.memql")
	slices.Sort(want)
	mountBundle(t, serverWrittenDomain, files)

	err, log := bootOverTree(t)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(log), "\n")
	require.Len(t, lines, 1, log)
	for _, says := range []string{`mutations="` + strings.Join(want, ", ") + `"`, fmt.Sprintf("count=%d", len(want)), "actor.userId", "MEMQL_DSL_PATH"} {
		require.Contains(t, lines[0], says)
	}
}

// Each mutation of this tree over an owned concept is one of the kinds above, and
// there are some, so the rule has something to hold.
func TestTheEnginesOwnMutationsSayWhoseARowIs(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	require.Empty(t, unstatedOwnerProblems(concept.List(), engine.functions))
	asked := 0
	engine.functions.Range(func(_ string, fn *Function) bool {
		if fn != nil && fn.MutationTemplate != nil {
			if c, err := concept.Get(fn.MutationTemplate.Concept); err == nil && asksForTheOwner(c) && !fn.ServerOnly {
				asked++
			}
		}
		return true
	})
	require.NotZero(t, asked)
}
