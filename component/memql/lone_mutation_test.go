package memql

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// lone_mutation_test.go -- which texts are one call of a mutation of the Engine's own, and
// which only look like one. What such a text does when it is run is in
// lone_mutation_db_test.go.

// ownDeletionCalls are the mutations about the deletion of whoever calls them.
var ownDeletionCalls = []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"}

// In the texts below NAME is a mutation's name, and OTHER another write.
const anotherWrite = `mutation createAccount(accountId: "another", name: "Another")`

func loneCallText(text, name string) string {
	return strings.NewReplacer("NAME", name, "OTHER", anotherWrite).Replace(text)
}

// loneCallSpellings are ways to write one call of NAME. The engine reads each as the same
// request: spaces, brackets, comments and the word before a call are no part of it.
var loneCallSpellings = []string{
	"mutation NAME()", // as the SDKs send it
	"NAME()", "identity.NAME()", "mutation identity.NAME()",
	"query NAME()", "logic NAME()", "builtin NAME()", "action NAME()",
	"  mutation\n\tNAME (\r\n )  ", "mutation  NAME( )\n",
	"mutation NAME();", "mutation NAME() ; ;", "(mutation NAME())", "((NAME()))",
	"// first\nmutation NAME()", "mutation NAME() // last", "/* a */ mutation /* b */ NAME /* c */ ( /* d */ ) /* e */",
	// What a comment holds is not read, and it ends where the engine says it does.
	"mutation NAME() // ; OTHER", "mutation NAME() /* ; OTHER */", "mutation NAME() // \rOTHER", "mutation NAME() // \u2028OTHER",
}

// loneCallLookalikes are texts with NAME in them that are something else, by what else they
// are. Some of them are no request at all.
var loneCallLookalikes = map[string][]string{
	"with a second statement": {
		"mutation NAME(); OTHER", "OTHER; mutation NAME()", "mutation NAME()\nOTHER", "OTHER\nmutation NAME()", "mutation NAME() OTHER",
		"mutation NAME(), OTHER", "mutation NAME() && OTHER", "OTHER && mutation NAME()", "mutation NAME() || OTHER", "false || mutation NAME()",
		"mutation NAME(); mutation NAME()", "mutation NAME()\nmutation NAME()", "mutation NAME(); query currentUser()", "query currentUser() && mutation NAME()",
		"mutation NAME() // last\nOTHER", "mutation NAME() /* /* */ OTHER */", "/* first */ OTHER /* */ mutation NAME()",
	},
	"within another expression": {
		"count(mutation NAME())", `sort(mutation NAME(), "id", "asc")`, "paginate(mutation NAME(), 1)", "withDepth(mutation NAME(), 1)",
		`asOf(mutation NAME(), "2030-01-01T00:00:00Z")`, "refine(paginate(mutation NAME(), 1), row => true)", "refine(paginate(mutation NAME(), 1), row => OTHER)",
		"count(paginate(mutation NAME(), 1))", "(count(NAME()))", "childOf(mutation NAME())", "!mutation NAME()", "!(!mutation NAME())",
		"mutation NAME().first()", "mutation NAME().id", "mutation NAME() == 1", "mutation NAME() + 1", "id == NAME()",
		"true ? mutation NAME() : nil", "cond(true, mutation NAME(), query currentUser())", "coalesce(NAME(), 1)", "NAME() ?? 1",
		"[NAME()]", "{a: NAME()}", "shape(mutation NAME(), userFull)", "select(mutation NAME(), id)", `mutation NAME() @asOf("2030-01-01T00:00:00Z")`,
		"x := mutation NAME()", "return mutation NAME()", "explain(NAME())", "validate(NAME())", "help(NAME())",
		"query accountById(accountId: NAME())", "mutation createAccount(accountId: NAME(), name: \"Another\")",
	},
	"with something in its brackets": {
		`mutation NAME(userId: "somebody-else")`, `NAME(id: "v1:identity:user:somebody-else")`, "mutation NAME(userId)", "mutation NAME(userId: nil)",
		`mutation NAME({userId: "somebody-else"})`, "mutation NAME({})", `mutation NAME("somebody-else")`, "mutation NAME(,)",
		"mutation NAME(OTHER)", "mutation NAME(NAME())", `mutation NAME(userId: createAccount(accountId: "another", name: "Another"))`,
		"mutation NAME(userId: OTHER)", `mutation NAME(at: [createAccount(accountId: "another", name: "Another")])`, "mutation NAME(row => OTHER)",
		"mutation NAME()()", "mutation NAME()(OTHER)", `mutation NAME(userId: "somebody-else")(NAME())`,
	},
	"with another name": {
		"mutation NAMEs()", "mutation aNAME()", "mutation NAME", "NAME", `mutation "NAME"()`, "mutation `NAME`()", "mutation 'NAME'()",
		"mutation annex.NAME()", "mutation v1.identity.NAME()", "mutation v1:identity:NAME()", "mutation v1/identity.NAME()", "mutation identity/NAME()",
		"mutation identity.mutations.NAME()", "mutation Identity.NAME()", "mutation .NAME()", "mutation identity.NAME.NAME()", "mutation identity . NAME()",
		"mutation NAME\u200b()", "mutation \u200bNAME()", "mutation NAME\u00ad()", "seed NAME()", "mutation mutation NAME()", "mutation // NAME()\n",
	},
}

// WHAT IS SAID TO BE ONE CALL IS ONE CALL, of a mutation of the Engine's own and with nothing
// beside it, however it is spelled. For every other text no name is given.
func TestALoneMutationIsOneCallAndNothingElse(t *testing.T) {
	e := classifierEngine(t)
	for _, name := range ownDeletionCalls {
		for _, spelling := range loneCallSpellings {
			text := loneCallText(spelling, name)
			assert.Equal(t, "identity."+name, e.LoneMutation(t.Context(), text), "%q", text)
			assert.Equal(t, auth.VerbCreate, e.DataVerbFor(t.Context(), text), "%q", text)
		}
		for what, texts := range loneCallLookalikes {
			for _, text := range texts {
				text = loneCallText(text, name)
				assert.Empty(t, e.LoneMutation(t.Context(), text), "a call %s: %q", what, text)
			}
		}
		// The case of a letter counts, and so does which alphabet it is of.
		for _, other := range []string{strings.ToUpper(name), strings.ToLower(name), strings.ToUpper(name[:1]) + name[1:], strings.Replace(name, "c", "\u0441", 1)} {
			require.NotEqual(t, name, other)
			assert.Empty(t, e.LoneMutation(t.Context(), "mutation "+other+"()"), other)
		}
	}
	for _, text := range []string{
		"", " ", ";", "()", "mutation", "mutation ()", "!!! not memql !!!", anotherWrite,
		`insert("v1:identity:user", id="somebody-else", payload={"deletionScheduledAt":"2030-01-01T00:00:00Z"})`,
		`update("v1:identity:user", id="somebody-else", payload={"deletionScheduledAt":"2030-01-01T00:00:00Z"})`,
		`mutation scheduleAccountDeletion(userId: "somebody-else")`, `mutation cancelScheduledDeletion(userId: "somebody-else")`,
		"query currentUser()", "builtin whoami()", "logic governanceCanCreatePrincipal()", "concept==v1:identity:user", "help()",
	} {
		assert.Empty(t, e.LoneMutation(t.Context(), text), "%q", text)
	}
	// It is about any mutation of the Engine's own: which of them somebody may call is for
	// whoever asks to say.
	assert.Equal(t, "identity.clearMyAvatar", e.LoneMutation(t.Context(), "mutation clearMyAvatar()"))

	for _, none := range []*MemQLEngine{nil, {}} {
		assert.Empty(t, none.LoneMutation(t.Context(), "mutation clearMyAvatar()"), "an engine that is not there")
	}
}

// What somebody without a place may still call is one call of the few, and nothing else.
func TestOnlyALoneCallIsAboutOnesOwnThings(t *testing.T) {
	e := classifierEngine(t)
	for _, name := range OwnThings {
		_, name, _ = strings.Cut(name, ".")
		for _, text := range []string{"NAME()", "query NAME()", "builtin NAME()", " NAME ( ) ;", "(NAME())", "NAME() // last"} {
			assert.True(t, e.AboutOwnThings(t.Context(), loneCallText(text, name)), "%s: %q", name, text)
		}
		for what, texts := range loneCallLookalikes {
			if name == "currentUser" && what == "with something in its brackets" {
				continue // it has no argument, so what is given for one is dropped: it runs as the lone call
			}
			for _, text := range texts {
				assert.False(t, e.AboutOwnThings(t.Context(), loneCallText(text, name)), "%s, %s: %q", name, what, text)
			}
		}
	}
	for _, text := range []string{"", "()", "!!! not memql !!!", anotherWrite, "query activeUsers()", "builtin teamPeople()", "builtin whoami()",
		"mutation clearMyAvatar()", "concept==v1:identity:user", "query currentUser() count"} {
		assert.False(t, e.AboutOwnThings(t.Context(), text), "%q", text)
	}
	assert.False(t, (*MemQLEngine)(nil).AboutOwnThings(t.Context(), "currentUser()"))
}

// namesakes is what somebody else declares: a kind, and in dir a mutation over it of each of
// the two names. use brings the kind into dir, where it is declared above it.
func namesakes(dir, use string) map[string]string {
	mutations, kinds := use, dir
	if use != "" {
		kinds = ""
	}
	for _, name := range ownDeletionCalls {
		mutations += strings.ReplaceAll(`
/// The Engine's own identity domain has a mutation of this name too.
@actor
mutation leaving NAME {
  insert {
    id: actor.userId
    ownerUserId: actor.userId
    asked: now
  }
}
`, "NAME", name)
	}
	return map[string]string{dir + "mutations.memql": mutations, kinds + "concepts.memql": `/// Who leaves.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept leaving {
  ownerUserId  string
  asked        string
}
`}
}

// THE ENGINE'S OWN IS WHAT THE ENGINE'S OWN TREE DECLARES. An app or a mounted folder may
// have a mutation of the same name. The name alone then names neither, and with its domain it
// names one of the two. A folder that files its own under the Engine's domain does not start
// with the node, unless whoever runs it says that it shall, and then it is the folder's.
func TestAMutationOfTheSameNameIsNotTheEnginesOwn(t *testing.T) {
	folder := func(domain string, files map[string]string) func(*testing.T) {
		return func(t *testing.T) { mountFolders(t, map[string]map[string]string{domain: files}) }
	}
	for what, c := range map[string]struct {
		brings func(*testing.T)
		// theirs is the domain of the other one, and own whether the Engine's is still there.
		theirs string
		own    bool
	}{
		"an app's": {func(t *testing.T) {
			tree := fstest.MapFS{}
			for name, text := range namesakes("", "") {
				tree[name] = &fstest.MapFile{Data: []byte(text)}
			}
			memqldsl.RegisterTree("annex", withLanguageLine(tree))
			t.Cleanup(func() { memqldsl.UnregisterTree("annex") })
		}, "annex", true},
		"a mounted folder's":                          {folder("annex", namesakes("", "")), "annex", true},
		"one in a directory called like the domain":   {folder("annex", namesakes("identity/", "use annex.concepts.{ leaving }\n")), "annex/identity", true},
		"one that is filed under the Engine's domain": {folder("v1", namesakes("identity/", "")), "identity", false},
	} {
		t.Run(what, func(t *testing.T) {
			c.brings(t)
			if !c.own {
				_, err, _ := startOverTree(t)
				require.ErrorContains(t, err, "declared 2 times in namespace identity")
				t.Setenv("MEMQL_DSL_ALLOW_SKIPS", "1")
			}
			e, err, _ := startOverTree(t)
			require.NoError(t, err)
			for _, name := range ownDeletionCalls {
				theirs, err := e.Functions().Get(c.theirs + "." + name)
				require.NoError(t, err)
				require.Contains(t, theirs.BoundConcept, ":leaving")

				assert.Empty(t, e.LoneMutation(t.Context(), "mutation "+name+"()"), "the name alone")
				assert.Empty(t, e.LoneMutation(t.Context(), "mutation "+c.theirs+"."+name+"()"), "theirs")
				if c.own {
					assert.Equal(t, "identity."+name, e.LoneMutation(t.Context(), "mutation identity."+name+"()"), "the Engine's own")
				}
			}
		})
	}

	t.Run("one that no file declares", func(t *testing.T) {
		e, err, _ := startOverTree(t)
		require.NoError(t, err)
		for _, name := range ownDeletionCalls {
			fn, err := e.Functions().Get(name)
			require.NoError(t, err)
			fn.Origin = ""
			require.NoError(t, e.Functions().Upsert(fn))
			assert.Empty(t, e.LoneMutation(t.Context(), "mutation "+name+"()"))
			assert.Equal(t, "identity."+name, e.LoneMutation(t.Context(), "mutation identity."+name+"()"))
		}
	})
}

// A LOGIC THAT CALLS IT IS NO CALL OF IT, whatever else the logic does.
func TestALogicThatCallsAMutationIsNoLoneMutation(t *testing.T) {
	mountFolders(t, map[string]map[string]string{"annex": {"logic.memql": `use identity.mutations.{ scheduleMyAccountDeletion }

/// Ask for the deletion, and return what was asked.
logic leave {
  asked := mutation scheduleMyAccountDeletion()
  return asked.first()
}
`}})
	e, err, _ := startOverTree(t)
	require.NoError(t, err)
	for _, text := range []string{"logic leave()", "logic annex.leave()", "mutation leave()", "leave()"} {
		assert.Empty(t, e.LoneMutation(t.Context(), text), text)
		assert.Equal(t, auth.VerbCreate, e.DataVerbFor(t.Context(), text), text)
	}
}
