package memql

// rowauthz_stated_gate_test.go -- a concept that does not say who reads and who
// writes its rows is not loaded (rowauthz_stated.go). It needs no database: it
// reads declarations.

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

const statedDomain = "fixture"

// memoDeclarations are declarations of a memo, with the code each is refused
// with, or none, and with what it is told to write.
var memoDeclarations = []struct {
	name, declaration string
	code, says        string
}{
	{"nothing at all", ``,
		RuleReadersUnstated, `does not say who reads its rows. Write one of these above it`},
	{"who writes alone", `@serverWritten`,
		RuleReadersUnstated, `@rowAuthz(owner="<field>")`},
	{"open", `@rowAuthz(public)`,
		RuleWritersUnstated, `@rowAuthz(public) leaves a new one to whoever may write data`},
	{"open, with a writer and no reason", "@serverWritten\n@rowAuthz(public)",
		RuleReasonUnstated, `does not say why: add reason="..."`},
	{"open, with nobody who writes", `@rowAuthz(public, requiresIdentity, reason="It is a list of colours.")`,
		RuleWritersUnstated, `does not say who writes its rows`},
	{"left to its queries, with nobody who writes", `@rowAuthz(gatedQueries)`,
		RuleWritersUnstated, `Add @serverWritten`},
	{"left to a relationship, with nobody who writes", `@rowAuthz(via="memoReaders")`,
		RuleWritersUnstated, `@rowAuthz(via="memoReaders") leaves a new one to whoever may write data`},
	{"a row that is the person, with nobody who writes", `@rowAuthz(owner="id")`,
		RuleWritersUnstated, `through="..."`},
	{"the cluster owner's, shown from the lowest role up", `@rowAuthz(clusterOwner, rankFloor="viewer")`,
		RuleReasonUnstated, `rankFloor="viewer" names the lowest role, which everybody has or stands above. Write @rowAuthz(public, requiresIdentity, reason="...") with @serverWritten(clusterOwner)`},
	{"the cluster owner's, shown from the lowest role up by its other name", `@rowAuthz(clusterOwner, rankFloor="reader")`,
		RuleReasonUnstated, `rankFloor="reader" names the lowest role`},
	{"a person's own, shown from the lowest role up", `@rowAuthz(owner="ownerUserId", rankFloor="viewer")`,
		RuleReasonUnstated, `Write @rowAuthz(public, requiresIdentity, reason="...") with @serverWritten(through="...")`},
	{"a person's own and the cluster owner's, shown from the lowest role up", `@rowAuthz(owner="ownerUserId", clusterOwner, rankFloor="viewer")`,
		RuleReasonUnstated, `does not say why`},

	{"a person's own", `@rowAuthz(owner="ownerUserId")`, "", ""},
	{"a person's own, shown from a role up that leaves somebody out", `@rowAuthz(owner="ownerUserId", rankFloor="writer")`, "", ""},
	{"the cluster owner's, shown from a role up that leaves somebody out", `@rowAuthz(clusterOwner, rankFloor="user")`, "", ""},
	{"the cluster owner's", `@rowAuthz(clusterOwner)`, "", ""},
	{"open, with a reason and a writer", "@serverWritten\n@rowAuthz(public, reason=\"It is a list of colours.\")", "", ""},
	{"left to its queries, with a writer", "@serverWritten(clusterOwner)\n@rowAuthz(gatedQueries)", "", ""},
	{"left to a relationship, with a writer", "@serverWritten\n@rowAuthz(via=\"memoReaders\")", "", ""},
	{"a row that is the person, with a writer", "@serverWritten\n@rowAuthz(owner=\"id\")", "", ""},
}

// What is built into a program and what somebody checks is refused alike: the
// concept is not loaded, whoever loads the tree is told its name and what to
// write, and the concept beside it is there.
func TestAConceptThatDoesNotSayItsRulesIsNotLoaded(t *testing.T) {
	const memo, leaf = "v1:" + statedDomain + ":memo", "v1:" + statedDomain + ":leaf"
	for _, tc := range memoDeclarations {
		files := map[string]string{"concepts.memql": memoConcepts(tc.declaration)}
		judge := func(t *testing.T, loaded map[string]*concept.Concept, skips []ConceptSkip) {
			t.Helper()
			require.Contains(t, loaded, leaf)
			if tc.code == "" {
				require.Empty(t, skips)
				require.Contains(t, loaded, memo)
				return
			}
			require.NotContains(t, loaded, memo)
			require.Len(t, skips, 1)
			for _, says := range []string{memo, tc.says, tc.code} {
				require.Contains(t, skips[0].String(), says)
			}
			require.True(t, strings.HasSuffix(skips[0].File, statedDomain+"/concepts.memql"), skips[0].File)
			var coded interface{ RuleCode() string }
			require.True(t, errors.As(skips[0].Err, &coded))
			require.Equal(t, tc.code, coded.RuleCode())
		}
		t.Run("built in, "+tc.name, func(t *testing.T) {
			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			registerPack(t, statedDomain, files)
			_, skips, err := LoadUnifiedConceptsWithSkips(nil)
			require.NoError(t, err)
			judge(t, concept.All(), skips)

			// Whoever asks for no list of what is missing gets it as the error.
			_, err = LoadUnifiedConcepts(nil)
			if tc.code == "" {
				require.NoError(t, err)
				return
			}
			for _, says := range []string{memo, tc.says, tc.code} {
				require.ErrorContains(t, err, says)
			}
		})
		t.Run("checked, "+tc.name, func(t *testing.T) {
			tree := withLanguageLines(fstest.MapFS{statedDomain + "/concepts.memql": {Data: []byte(files["concepts.memql"])}})
			loaded, skips, err := BuildUnifiedConcepts(nil, tree)
			require.NoError(t, err)
			judge(t, loaded, skips)
		})
	}
}

// A bundle in MEMQL_DSL_PATH was not built with the engine it meets, and a node
// that runs with one starts after an update as it did before. Its concepts are
// there, and the node says once which of them say too little, and what that
// means.
func TestAMountedConceptThatDoesNotSayItsRulesIsLoadedAndTold(t *testing.T) {
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	var body strings.Builder
	var want []string
	for i, tc := range memoDeclarations {
		name := fmt.Sprintf("memo%02d", i)
		fmt.Fprintf(&body, "/// A memo.\n%s\n@belongsTo(cluster)\nconcept %s {\n  ownerUserId string\n  text string!\n}\n\n", tc.declaration, name)
		if tc.code != "" && tc.code != RuleReasonUnstated {
			want = append(want, fmt.Sprintf("v1:%s:%s [%s]", statedDomain, name, tc.code))
		}
	}
	mountBundle(t, statedDomain, map[string]string{"concepts.memql": body.String()})

	var log bytes.Buffer
	_, skips, err := LoadUnifiedConceptsWithSkips(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
	require.NoError(t, err)
	require.Empty(t, skips)
	_, err = LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	for i := range memoDeclarations {
		_, err := concept.Get(fmt.Sprintf("v1:%s:memo%02d", statedDomain, i))
		require.NoError(t, err)
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	require.Len(t, lines, 1, log.String())
	require.Contains(t, lines[0], `concepts="`+strings.Join(want, ", ")+`"`)
	require.Contains(t, lines[0], fmt.Sprintf("count=%d", len(want)))
	require.Contains(t, lines[0], "whoever may read data reads them")
	require.Contains(t, lines[0], "whoever may write data writes them")
	require.Contains(t, lines[0], "MEMQL_DSL_PATH")
	require.Contains(t, lines[0], "folders="+statedDomain+" ")
}

// An id does not say where its concept is: a folder may file its concepts under
// another name. So the line names the folders in which somebody has to write.
func TestTheLineOnMountedConceptsNamesTheFoldersTheyAreIn(t *testing.T) {
	mountFolders(t, map[string]map[string]string{
		"wing":  {"concepts.memql": memoConcepts(""), "namespace.pin": "library"},
		"annex": {"loans/concepts.memql": memoConcepts(""), "loans/namespace.pin": "loans"},
		"tidy":  {"concepts.memql": memoConcepts(`@rowAuthz(clusterOwner)`)},
	})
	_, err, warnings := startOverTree(t)
	require.NoError(t, err)
	line := warned(t, warnings, `concepts="v1:library:memo [row_readers_unstated], v1:loans:memo [row_readers_unstated]"`)
	require.Contains(t, line, `folders="annex, wing"`)
}

// Rows for everybody are rows for everybody who is signed in, so that is what an author
// is shown to write. Rows for whoever is not are a second decision.
func TestWhatIsShownForOpenRowsAsksForAnIdentity(t *testing.T) {
	require.ErrorContains(t, unstatedRule(&concept.Concept{Name: "v1:fixture:memo"}),
		`@rowAuthz(public, requiresIdentity, reason="...") for rows everybody who reads data may see`)
}

// An author writes what the refusal shows. So no form in it leaves the rows to nobody, and
// it says @serverWritten beside those that the loader refuses without it.
func TestWhatIsShownToWriteIsWhatTheLoaderTakes(t *testing.T) {
	says := unstatedRule(&concept.Concept{Name: "v1:fixture:memo"}).Error()
	require.NotContains(t, says, "via=", "a concept with it shows its rows to nobody")

	shown := regexp.MustCompile(`@rowAuthz\([^)]*\)`).FindAllString(says, -1)
	var needAWriter []string
	for _, form := range shown {
		declaration := strings.ReplaceAll(form, "<field>", "ownerUserId")
		_, skips, err := BuildUnifiedConcepts(nil, withLanguageLines(fstest.MapFS{
			statedDomain + "/concepts.memql": {Data: []byte(memoConcepts(declaration))},
		}))
		require.NoError(t, err)
		if len(skips) > 0 {
			require.Contains(t, skips[0].String(), RuleWritersUnstated)
			needAWriter = append(needAWriter, form)
		}
	}
	require.Equal(t, shown[max(0, len(shown)-2):], needAWriter)
	require.Contains(t, says, "Each of the last two needs @serverWritten beside it")
}

// A refused start leads with what it found, so a concept that says too little
// is not called malformed.
func TestTheHeadingOfARefusedStartNamesConceptsThatSayTooLittle(t *testing.T) {
	unstated := ConceptSkip{File: "fixture/concepts.memql", Concept: "v1:fixture:memo", Err: unstatedRule(&concept.Concept{Name: "v1:fixture:memo"})}
	malformed := ConceptSkip{File: "fixture/concepts.memql", Concept: "v1:fixture:leaf", Err: errors.New("bad type")}
	require.Equal(t, "2 concept(s) without a whole rule about who reads and who writes their rows", ConceptSkipsHeading([]ConceptSkip{unstated, unstated}))
	require.Equal(t, "1 malformed concept(s), and 1 concept(s) without a whole rule about who reads and who writes their rows", ConceptSkipsHeading([]ConceptSkip{unstated, malformed}))
}
