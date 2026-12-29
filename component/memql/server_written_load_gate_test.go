package memql

// server_written_load_gate_test.go -- what the load asks of a server-written concept
// and of the mutations over it (server_written.go). It needs no database: the
// engine is built over none and only reads its declarations.

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// memoMutations are the mutations the cases below load over the memo, or over
// the leaf beside it, by name.
var memoMutations = func() map[string]string {
	out := map[string]string{}
	add := func(gate, kind, name, verb, args, accept, stamp string) {
		lines := func(list string) string { return strings.ReplaceAll(list, "; ", "\n") }
		out[name] = fmt.Sprintf("/// %s.\n%smutation %s %s {\nargs {\n%s\n}\n%s {\naccept { %s }\nstamp {\n%s\n}\n}\n}\n\n",
			name, gate, kind, name, lines(args), verb, accept, lines(stamp))
	}
	const text = "memoId string!; text string!"
	add("", "memo", "addMemo", "insert", text, "text", "id: args.memoId")
	add("@requiresRank(\"admin\")\n", "memo", "addMemoAsAdmin", "insert", text, "text", "id: args.memoId")
	add("@requiresRank(\"owner\")\n", "memo", "addMemoAsOwner", "insert", text, "text", "id: args.memoId")
	add("@requiresRank(\"viewer\")\n", "memo", "addMemoAsAnybody", "insert", text, "text", "id: args.memoId")
	add("@requiresCapability(\"create\", \"principal\")\n", "memo", "addMemoAsManager", "insert", text, "text", "id: args.memoId")
	add("@requiresCapability(\"update\", \"construct\")\n", "memo", "addMemoToRunTheInstance", "insert", text, "text", "id: args.memoId")
	add("@serverOnly\n", "memo", "addMemoInternally", "insert", text, "text", "id: args.memoId")
	add("@actor\n", "memo", "setMyMemo", "update", "text string!", "text", "id: actor.userId")
	add("", "memo", "rewordMemo", "update", text, "text", "id: args.memoId")
	add("", "memo", "addMemoFor", "insert", text+"; ownerUserId string!", "text, ownerUserId", "id: args.memoId")
	add("@actor\n", "memo", "addMyMemo", "insert", text, "text", "id: args.memoId; ownerUserId: actor.userId")
	add("@requiresRank(\"admin\")\n", "leaf", "addLeaf", "insert", text, "text", "id: args.memoId")
	return out
}()

// memoConcepts declares the memo with the annotations of one case, and a leaf
// nobody's rule is about.
func memoConcepts(declaration string) string {
	return "/// A memo.\n" + declaration + `
@belongsTo(cluster)
concept memo {
  ownerUserId string
  text        string!
}

/// A leaf.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept leaf {
  text string!
}
`
}

// memoBundle is the domain's files: the two concepts and the named mutations.
func memoBundle(declaration string, mutations ...string) map[string]string {
	files := map[string]string{"concepts.memql": memoConcepts(declaration)}
	for _, name := range mutations {
		files["mutations.memql"] += memoMutations[name]
	}
	return files
}

// registerPack adds a domain the way a program that was built with it does.
func registerPack(t *testing.T, domain string, files map[string]string) {
	t.Helper()
	tree := fstest.MapFS{}
	for name, body := range files {
		tree[name] = &fstest.MapFile{Data: []byte(body)}
	}
	memqldsl.RegisterTree(domain, withLanguageLine(tree))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })
}

// mountBundle adds a domain the way a node does that finds it in MEMQL_DSL_PATH.
func mountBundle(t *testing.T, domain string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), domain)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memql.toml"), []byte(currentLanguageLine()), 0o644))
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	t.Setenv("MEMQL_DSL_PATH", filepath.Dir(dir))
	require.Equal(t, []string{domain}, memqldsl.MountRuntimeDomainsFromEnv(nil))
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })
}

// bootOverTree boots an engine over the tree as it stands, and returns why it
// refused and what it warned of.
func bootOverTree(t *testing.T) (error, string) {
	t.Helper()
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	var log bytes.Buffer
	engine := newQuietEngine(t)
	engine.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	return engine.Init(loadedConceptRegistry(t)), log.String()
}

// refusedFor holds a boot to a refusal that names the rule, the memo and what
// is said, or to none.
func refusedFor(t *testing.T, err error, rule, says string) {
	t.Helper()
	if says == "" {
		require.NoError(t, err)
		return
	}
	require.ErrorContains(t, err, says)
	require.ErrorContains(t, err, rule)
	require.ErrorContains(t, err, "v1:fixture:memo")
}

// ownedMemo has a tier that judges a new memo by its owner, and keptMemo one
// that shows a memo to the cluster owner alone.
const (
	ownedMemo = "@rowAuthz(owner=\"ownerUserId\", clusterOwner)\n"
	keptMemo  = "@rowAuthz(clusterOwner)\n"
)

// A declaration that names something a client cannot write the concept with
// does not load.
func TestServerWrittenNamesOnlyMutationsThatSayWhoMayCallThem(t *testing.T) {
	for _, tc := range []struct {
		name, tier string
		through    []string
		says       string
	}{
		{"a rank", keptMemo, []string{"addMemoAsAdmin"}, ""},
		{"a capability", keptMemo, []string{"addMemoAsManager"}, ""},
		{"the caller's own row by its id", keptMemo, []string{"setMyMemo"}, ""},
		{"a row the caller owns", ownedMemo, []string{"addMyMemo"}, ""},
		{"an update the tier judges", ownedMemo, []string{"rewordMemo"}, ""},
		{"no such mutation", keptMemo, []string{"addMemos"}, "declares no such mutation"},
		{"another concept's", keptMemo, []string{"addLeaf"}, "v1:fixture:leaf"},
		{"a server-only one", keptMemo, []string{"addMemoInternally"}, "@serverOnly"},
		{"one that asks nothing", keptMemo, []string{"addMemoAsAdmin", "addMemo"}, "does not say who may call it"},
		{"a rank that everybody has", keptMemo, []string{"addMemoAsAnybody"}, "does not say who may call it: give it @requiresRank above the lowest role"},
		{"one that lets the caller choose the owner", ownedMemo, []string{"addMemoFor"}, "does not say who may call it"},
		{"an owner nobody compares", keptMemo, []string{"addMyMemo"}, "does not say who may call it"},
		{"an update nothing judges", keptMemo, []string{"rewordMemo"}, "does not say who may call it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerPack(t, serverWrittenDomain, memoBundle(
				tc.tier+`@serverWritten(through="`+strings.Join(tc.through, ", ")+`")`, tc.through...))
			err, _ := bootOverTree(t)
			refusedFor(t, err, RuleWrittenThrough, tc.says)
		})
	}
}

// A mutation over a server-written concept that the concept does not name says
// that it is the server's, or the tree does not load. The registry is asked, so
// a mutation added tomorrow is asked as well.
func TestServerWrittenMutationsThatAreNotNamedAreTheServersAndSaySo(t *testing.T) {
	const other = "fixtureother"
	over := func(name string) map[string]string {
		return map[string]string{"mutations.memql": "use fixture.concepts.{ memo }\n\n" + memoMutations[name]}
	}
	for _, tc := range []struct {
		name, declaration, mutation string
		elsewhere                   string // a mutation of another domain
		says                        string
	}{
		{"one that says nothing", keptMemo + `@serverWritten`, "addMemo", "", `mutation "fixture.addMemo" writes "v1:fixture:memo"`},
		{"it says what to do", keptMemo + `@serverWritten`, "addMemo", "", `mark it @serverOnly, or name it in the concept's @serverWritten(through="...")`},
		{"it says where", keptMemo + `@serverWritten`, "addMemo", "", "fixture/mutations.memql"},
		{"a rank of its own does not name it", keptMemo + `@serverWritten`, "addMemoAsOwner", "", "no client can call it"},
		{"the server's own", keptMemo + `@serverWritten`, "addMemoInternally", "", ""},
		{"the cluster owner's", keptMemo + `@serverWritten(clusterOwner)`, "addMemoAsOwner", "", ""},
		{"an administrator's beside the cluster owner", keptMemo + `@serverWritten(clusterOwner)`, "addMemoAsAdmin", "", `or give it @requiresRank("owner")`},
		{"a right to run the instance, which lends no kind of an app's", keptMemo + `@serverWritten(clusterOwner)`, "addMemoToRunTheInstance", "", `or give it @requiresRank("owner")`},
		{"one of another domain", keptMemo + `@serverWritten`, "", "addMemo", "the concept names mutations of its own domain alone"},
		{"the server's own in another domain", keptMemo + `@serverWritten`, "", "addMemoInternally", ""},
		{"a concept its people write", ownedMemo, "addMyMemo", "", ""},
		{"the concept beside it", keptMemo + `@serverWritten`, "addLeaf", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var own []string
			if tc.mutation != "" {
				own = append(own, tc.mutation)
			}
			registerPack(t, serverWrittenDomain, memoBundle(tc.declaration, own...))
			if tc.elsewhere != "" {
				registerPack(t, other, over(tc.elsewhere))
			}
			err, _ := bootOverTree(t)
			refusedFor(t, err, RuleWriterUnstated, tc.says)
		})
	}
}

// A bundle in MEMQL_DSL_PATH was not built with the engine it meets. Its
// mutation stays closed to clients whatever the load says
// (TestAMutationThatABundlesOwnKindDoesNotNameWritesNothing), so the node
// starts, and names it once.
func TestAMountedBundleWithAnUnnamedWriterStartsAndIsTold(t *testing.T) {
	mountBundle(t, serverWrittenDomain, memoBundle(keptMemo+`@serverWritten(through="addMemoAsAdmin")`, "addMemoAsAdmin", "addMemo", "rewordMemo", "addMemoInternally"))
	err, log := bootOverTree(t)
	require.NoError(t, err)
	told := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "no client can call them") {
			told++
			require.Contains(t, line, `mutations="fixture.addMemo in fixture/mutations.memql, fixture.rewordMemo in fixture/mutations.memql"`)
		}
	}
	require.Equal(t, 1, told, log)
}

// The credentials are held to it like every other kind: the mutation a person
// makes a token with loads for what it says about its caller, and not without.
func TestServerWrittenCredentialsAreMadeByWhoeverTheMutationNames(t *testing.T) {
	eng := newQuietEngine(t)
	require.NoError(t, eng.Init(loadedConceptRegistry(t)))
	credential, err := concept.Get(conceptIdentityIdentity)
	require.NoError(t, err)
	const name = "createPATIdentity"
	made, ok := eng.Functions().Lookup(writerKey(credential, name))
	require.True(t, ok)
	require.True(t, slices.Contains(credential.WrittenThrough, name))
	for _, tc := range []struct {
		name   string
		change func(*Function)
		says   string
	}{
		{"as it is declared", func(*Function) {}, ""},
		{"without its capability", func(fn *Function) { fn.RequiresCapability = CapabilityRequirement{} }, "does not say who may call it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, fns := *made, newFunctionRegistry()
			tc.change(&changed)
			require.NoError(t, fns.Upsert(&changed))
			if got := notAWriterOf(credential, name, fns); tc.says == "" {
				require.Empty(t, got)
			} else {
				require.Contains(t, got, tc.says)
			}
		})
	}
}
