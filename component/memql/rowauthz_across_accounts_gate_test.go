package memql

// rowauthz_across_accounts_gate_test.go -- a role ranks the same in every account, so a
// concept whose rows belong to one shows them by rank to nobody below the administrators
// (rowauthz_across_accounts.go). It needs no database: it reads declarations, and starts
// an engine over none.

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// ruledMemo declares a memo with a rule about who reads it and one about whose it is, or
// with one of them alone.
func ruledMemo(name, reads, belongs string) string {
	above := strings.TrimSpace(reads + "\n" + belongs)
	return "/// A memo.\n" + above + "\nconcept " + name + " {\n  ownerUserId string\n  accountId   string\n  letterId    string\n  text        string!\n}\n\n"
}

// What a rule by rank does to the rows of accounts.
const (
	byItsOwner   = "shows a row to whoever ranks as high as its owner"
	andChangesIt = byItsOwner + ", and lets whoever ranks higher change it"
)

// itsRank is what is said of how high a role stands that is below the administrators.
func itsRank(rank int) string { return fmt.Sprintf("(rank %d, below the administrators' 200)", rank) }

func upFrom(role string, rank int) string {
	return fmt.Sprintf("shows every row from the role %q up %s", role, itsRank(rank))
}

// What stands in place of most of them: for the people of a row's account, and for the
// administrators and those above them, or for a role above them.
const (
	toItsAccount                  = `@rowAuthz(owner="ownerUserId", account="accountId")`
	toItsAccountAndAdministrators = `@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="admin")`
	toAdministrators              = `@rowAuthz(owner="ownerUserId", rankFloor="admin")`
	toDevelopers                  = `@rowAuthz(owner="ownerUserId", rankFloor="developer")`
	toItsAccountAlone             = `@rowAuthz(owner="<field>", account="accountId", clusterOwner) with @serverWritten(clusterOwner)`
)

// rankRules are rules about who reads a memo, each as the language writes it, with what
// the memo is told that it does, or "" where a rank shows it to nobody below the
// administrators. Then comes what its author is shown to write in place of the rule, for
// the people of a row's account and for the administrators.
var rankRules = []struct{ rule, does, people, administrators string }{
	{`@rowAuthz(owner="ownerUserId", rankVisible)`, byItsOwner, toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, account="accountId")`, byItsOwner, toItsAccount, toItsAccountAndAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="admin", clusterOwner)`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="accountId", clusterOwner)`, `@rowAuthz(owner="ownerUserId", rankFloor="admin", clusterOwner)`},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankFloor="admin")`, byItsOwner, toItsAccountAndAdministrators, toAdministrators},
	// A role above the administrators stays the lowest that reads every row.
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankFloor="developer")`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="developer")`, toDevelopers},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankFloor="owner")`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="owner")`, `@rowAuthz(owner="ownerUserId", rankFloor="owner")`},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="developer")`, byItsOwner, toItsAccount, toDevelopers},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="owner", clusterOwner)`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="accountId", clusterOwner)`, `@rowAuthz(owner="ownerUserId", rankFloor="owner", clusterOwner)`},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="writer")`, byItsOwner, toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="developer", rankFloor="admin")`, byItsOwner, toItsAccountAndAdministrators, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, unowned="developer", rankFloor="writer")`, byItsOwner + ", and " + upFrom("writer", 100), toItsAccount, toDevelopers},
	{`@rowAuthz(owner="ownerUserId", rankVisible, gatedQueries)`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="accountId", gatedQueries)`, `@rowAuthz(owner="ownerUserId", rankFloor="admin", gatedQueries)`},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankStrict)`, andChangesIt, toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankStrict, unowned="admin")`, andChangesIt, toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankStrict, account="accountId")`, andChangesIt, toItsAccount, toItsAccountAndAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankVisible, rankFloor="writer")`, byItsOwner + ", and " + upFrom("writer", 100), toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankFloor="writer")`, upFrom("writer", 100), toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="writer")`, upFrom("writer", 100), toItsAccount, toItsAccountAndAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankFloor="writer", gatedQueries)`, upFrom("writer", 100),
		`@rowAuthz(owner="ownerUserId", account="accountId", gatedQueries)`, `@rowAuthz(owner="ownerUserId", rankFloor="admin", gatedQueries)`},
	{`@rowAuthz(owner="ownerUserId", rankFloor="user")`, upFrom("user", 100), toItsAccount, toAdministrators},
	{`@rowAuthz(owner="ownerUserId", rankFloor="reader")`, upFrom("reader", 50), toItsAccount, toAdministrators},
	// Another field than the usual one names the account, and stays the one that does.
	{`@rowAuthz(owner="ownerUserId", rankVisible, account="letterId")`, byItsOwner,
		`@rowAuthz(owner="ownerUserId", account="letterId")`, `@rowAuthz(owner="ownerUserId", account="letterId", rankFloor="admin")`},
	// Only a rule that says whose a row is takes account=, and that is not the account's field.
	// Beside it the owner of the instance is still the one who writes the rows.
	{`@rowAuthz(clusterOwner, rankFloor="writer")`, upFrom("writer", 100), toItsAccountAlone, `@rowAuthz(clusterOwner, rankFloor="admin")`},
	{`@rowAuthz(clusterOwner, rankFloor="user")`, upFrom("user", 100), toItsAccountAlone, `@rowAuthz(clusterOwner, rankFloor="admin")`},
	{`@rowAuthz(clusterOwner, rankFloor="viewer")`, upFrom("viewer", 50), toItsAccountAlone, `@rowAuthz(clusterOwner, rankFloor="admin")`},
	{`@rowAuthz(owner="accountId", rankVisible)`, byItsOwner,
		`@rowAuthz(owner="<field>", account="accountId")`, `@rowAuthz(owner="accountId", rankFloor="admin")`},
	// Who writes the rows is said beside the rule, and stays as it is.
	{`@serverWritten @rowAuthz(owner="ownerUserId", rankVisible)`, byItsOwner, toItsAccount, toAdministrators},
	{`@serverWritten(clusterOwner) @rowAuthz(owner="ownerUserId", rankVisible)`, byItsOwner, toItsAccount, toAdministrators},
	{`@serverWritten @rowAuthz(clusterOwner, rankFloor="writer")`, upFrom("writer", 100),
		`@rowAuthz(owner="<field>", account="accountId", clusterOwner)`, `@rowAuthz(clusterOwner, rankFloor="admin")`},
	{`@serverWritten(clusterOwner) @rowAuthz(clusterOwner, rankFloor="writer")`, upFrom("writer", 100),
		`@rowAuthz(owner="<field>", account="accountId", clusterOwner)`, `@rowAuthz(clusterOwner, rankFloor="admin")`},
	// A row that is its owner is shown to nobody else, whatever stands beside owner="id". So
	// each rule has of that what it is for, and nothing that would begin to show rows.
	{`@serverWritten @rowAuthz(owner="id", rankVisible)`, byItsOwner,
		`@rowAuthz(owner="<field>", account="accountId")`, `@rowAuthz(owner="<field>", rankFloor="admin")`},
	{`@serverWritten @rowAuthz(owner="id", rankFloor="writer")`, upFrom("writer", 100),
		`@rowAuthz(owner="<field>", account="accountId")`, `@rowAuthz(owner="<field>", rankFloor="admin")`},
	{`@serverWritten @rowAuthz(owner="id", rankVisible, account="letterId", rankFloor="developer")`, byItsOwner,
		`@rowAuthz(owner="<field>", account="letterId")`, `@rowAuthz(owner="<field>", rankFloor="developer")`},

	{rule: `@rowAuthz(owner="ownerUserId")`},
	{rule: `@rowAuthz(owner="ownerUserId", account="accountId", clusterOwner)`},
	{rule: `@rowAuthz(owner="ownerUserId", rankFloor="admin")`},
	{rule: `@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="developer")`},
	{rule: `@rowAuthz(clusterOwner)`},
	{rule: `@rowAuthz(clusterOwner, rankFloor="admin")`},
	{rule: `@rowAuthz(clusterOwner, rankFloor="owner")`},
	{rule: `@serverWritten @rowAuthz(gatedQueries)`},
	{rule: `@serverWritten @rowAuthz(public, requiresIdentity, reason="It is a list of colours.")`},
}

// inAccounts are the forms in which rows belong to accounts.
var inAccounts = []string{
	"@belongsTo(account)", "@belongsTo(account, shared)", "@belongsTo(account, stated)", `@belongsTo(account, stated, stays="machine")`,
	`@belongsTo(account, via="letterId", parent="v1:fixture:letter")`,
}

const ruledMemoId = "v1:" + statedDomain + ":memo"

// checkedMemo is what a check of a tree with this memo alone leaves out.
func checkedMemo(t *testing.T, reads, belongs string) []ConceptSkip {
	t.Helper()
	loaded, skips, err := BuildUnifiedConcepts(nil, withLanguageLines(fstest.MapFS{
		statedDomain + "/concepts.memql": {Data: []byte(ruledMemo("memo", reads, belongs))},
	}))
	require.NoError(t, err)
	require.Equal(t, len(skips) == 0, loaded[ruledMemoId] != nil)
	return skips
}

// What is built into a program and what somebody checks is refused alike, and whoever
// wrote the concept is told what it shows and what to write.
func TestAnAccountsRowsAreShownByRankToNobodyBelowTheAdministrators(t *testing.T) {
	for _, tc := range rankRules {
		_, readers, _ := strings.Cut(tc.rule, "@rowAuthz")
		theyDo, whom := "read and change it", "the administrators and those above them"
		if strings.Contains(tc.rule+tc.people, "@serverWritten") {
			theyDo = "read it"
		}
		if floor := regexp.MustCompile(`rankFloor="(\w+)"`).FindStringSubmatch(tc.administrators); floor != nil && floor[1] != "admin" {
			whom = fmt.Sprintf("the role %q and those above it", floor[1])
		}
		refused := func(t *testing.T, err error, belongs string) {
			t.Helper()
			var coded *gateLoadRefusal
			require.True(t, errors.As(err, &coded), err)
			require.Equal(t, RuleShownAcrossAccounts, coded.RuleCode())
			for _, says := range []string{
				`concept "` + ruledMemoId + `" shows the rows of one account to people of another`, "(" + belongs + ")", " and @rowAuthz" + readers + " " + tc.does + ". ",
				"Write " + tc.people + " in its place for a row's owner and the people of its account to " + theyDo + ", or " + tc.administrators + " for " + whom + " to read every row",
			} {
				require.ErrorContains(t, err, says)
			}
			require.Equal(t, strings.Contains(tc.rule, "rankStrict"), strings.Contains(err.Error(), ". Neither keeps an owner of the instance from changing a row, as rankStrict does with another owner's and with nobody's"), err)
			require.Equal(t, strings.Contains(tc.people, "<field>"), strings.Contains(err.Error(), "<field> is the one that says whose a row is"), err)
			// A rank over an account's rows is not made better by showing them to everybody.
			require.NotContains(t, err.Error(), "public")
		}
		t.Run(tc.rule, func(t *testing.T) {
			for _, belongs := range inAccounts {
				skips := checkedMemo(t, tc.rule, belongs)
				if tc.does == "" {
					require.Empty(t, skips)
					continue
				}
				require.Len(t, skips, 1)
				refused(t, skips[0].Err, belongs)
			}

			before := concept.All()
			t.Cleanup(func() { concept.ReplaceAll(before) })
			registerPack(t, statedDomain, map[string]string{"concepts.memql": ruledMemo("memo", tc.rule, "@belongsTo(account)")})
			// Whoever asks for no list of what is missing gets it as the error, and the log
			// says why the concept is not there.
			var log bytes.Buffer
			_, err := LoadUnifiedConcepts(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
			_, isThere := concept.Get(ruledMemoId)
			if tc.does == "" {
				require.NoError(t, err)
				require.NoError(t, isThere)
				require.Empty(t, log.String())
				return
			}
			refused(t, err, "@belongsTo(account)")
			require.Error(t, isThere)
			require.Contains(t, log.String(), "skipping a concept that shows the rows of one account to people of another")
			require.NotContains(t, log.String(), "does not say who reads")
		})
	}
}

// A role is meant however its name is written. One that differs from its name in capitals
// is refused as no role at all once a node starts, and a check says what it would show. The
// check calls each role by its own name, so a start takes what is shown to write.
func TestAnAccountsRowsAreNotShownToARoleWrittenOtherwise(t *testing.T) {
	authtest.RolesDecide(t)
	for floor, shown := range map[string]bool{
		"Writer": true, "WRITER": true, " user ": true, "Viewer": true, "READER": true,
		"Admin": false, "DEVELOPER": false, " owner ": false,
	} {
		skips := checkedMemo(t, fmt.Sprintf("@rowAuthz(clusterOwner, rankFloor=%q)", floor), "@belongsTo(account)")
		if !shown {
			require.Empty(t, skips, floor)
			continue
		}
		require.Len(t, skips, 1, floor)
		require.ErrorContains(t, skips[0].Err, RuleShownAcrossAccounts)
		name := strings.ToLower(strings.TrimSpace(floor))
		require.ErrorContains(t, skips[0].Err, upFrom(name, auth.RoleRank(auth.Role(name))))
		// What is shown in its place is without that role.
		require.ErrorContains(t, skips[0].Err, "Write "+toItsAccountAlone+" in its place")
		require.ErrorContains(t, skips[0].Err, `, or @rowAuthz(clusterOwner, rankFloor="admin") for the administrators and those above them`)
	}
	// One that stays is there by its own name.
	for _, tc := range []struct{ beside, people, readers string }{
		{`rankFloor="Admin"`, toItsAccountAndAdministrators, toAdministrators + " for the administrators and those above them"},
		{`unowned="ADMIN"`, toItsAccount, toAdministrators + " for the administrators and those above them"},
		{`unowned="Developer"`, toItsAccount, toDevelopers + ` for the role "developer" and those above it`},
		{`unowned="Writer", rankFloor=" OWNER "`, `@rowAuthz(owner="ownerUserId", account="accountId", rankFloor="owner")`,
			`@rowAuthz(owner="ownerUserId", rankFloor="owner") for the role "owner" and those above it`},
	} {
		skips := checkedMemo(t, `@rowAuthz(owner="ownerUserId", rankVisible, `+tc.beside+")", "@belongsTo(account)")
		require.Len(t, skips, 1, tc.beside)
		require.ErrorContains(t, skips[0].Err, "Write "+tc.people+" in its place for a row's owner and the people of its account to read and change it, or "+tc.readers+" to read every row")
	}
}

// Rows that are part of no account have no other account to be shown to, whether their
// concept says so or says nothing of accounts.
func TestRowsOfNoAccountAreShownByRankAsTheirConceptSays(t *testing.T) {
	for _, tc := range rankRules {
		for _, belongs := range []string{"", "@belongsTo(cluster)"} {
			if belongs != "" && strings.Contains(tc.rule, "account=") {
				continue // the language takes no account= over rows of none
			}
			skips := checkedMemo(t, tc.rule, belongs)
			if strings.Contains(tc.rule, `"viewer"`) || strings.Contains(tc.rule, `"reader"`) {
				require.Len(t, skips, 1)
				require.ErrorContains(t, skips[0].Err, RuleReasonUnstated)
				continue
			}
			require.Empty(t, skips, "%s %s", tc.rule, belongs)
		}
	}
}

// ofTheInstance is a role that has a row on the instance.
func ofTheInstance(slug string, rank int) roleRow {
	return roleRow{id: conceptRbacRole + ":" + slug, slug: slug, rank: rank, active: true}
}

// startOnAnInstance starts an engine as startOverTree does, on an instance with these rows of
// roles and rights. A node reads them together with what the tree ships and has no row yet.
func startOnAnInstance(t *testing.T, roles []roleRow, rights ...capabilityRow) (error, []string) {
	t.Helper()
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	concept.ReplaceAll(nil)
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)
	var log bytes.Buffer
	engine := newQuietEngine(t)
	engine.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	shipped := &MemQLEngine{seeds: NewSeedRegistry()}
	_, err = LoadUnifiedSeeds(nil, shipped.seeds)
	require.NoError(t, err)
	engine.rbacCatalog.Store(shipped.completedRbacCatalog(roleNodes(roles...), capabilityNodes(rights...), true))
	err = engine.Init(concept.DefaultRegistry())
	if log.Len() == 0 {
		return err, nil
	}
	return err, strings.Split(strings.TrimSpace(log.String()), "\n")
}

// Which rank a role of the instance's own making has is known when the node starts, so
// that is when a concept that names one is judged. A query that names one is judged with it.
// Both say which rank that is: whoever moved the role reads there why the node stopped.
func TestARoleOfTheInstancesOwnMakingIsJudgedByItsRank(t *testing.T) {
	authtest.RolesDecide(t)
	roles := []roleRow{ofTheInstance("clerk", 150), ofTheInstance("guest", 10), ofTheInstance("steward", 250)}
	desk := accountDesk(accountQuery("notesForClerks", `@requiresRank("clerk")`, "note", someText), accountQuery("notesForStewards", `@requiresRank("steward")`, "note", someText))
	desk["memos.memql"] = ruledMemo("memoForClerks", `@rowAuthz(clusterOwner, rankFloor="clerk")`, "@belongsTo(account)") +
		ruledMemo("memoForGuests", `@rowAuthz(owner="ownerUserId", rankFloor="guest")`, "@belongsTo(account)") +
		ruledMemo("memoForStewards", `@rowAuthz(clusterOwner, rankFloor="steward")`, "@belongsTo(account)") +
		ruledMemo("memoOfNoAccount", `@rowAuthz(clusterOwner, rankFloor="clerk")`, "@belongsTo(cluster)") +
		ruledMemo("memoByQueries", `@rowAuthz(owner="ownerUserId", rankFloor="clerk", gatedQueries)`, "@belongsTo(account)") +
		accountQuery("memosForWriters", `@requiresRank("writer")`, "memoByQueries", someText)

	t.Run("a program's", func(t *testing.T) {
		registerPack(t, accountDeskDomain, desk)
		err, _ := startOnAnInstance(t, roles)
		for _, says := range []string{
			"5 skipped construct(s)", RuleShownAcrossAccounts, "desk/memos.memql", "desk/queries.memql",
			`concept "v1:desk:memoForClerks" shows the rows of one account to people of another`, upFrom("clerk", 150),
			`concept "v1:desk:memoForGuests" shows the rows of one account to people of another`, upFrom("guest", 10),
			`query "desk.notesForClerks" shows the rows of one account to people of another`, `whoever has the role "clerk" ` + itsRank(150) + ` may call it`,
			// What stands in place of a rule is without that role, for the concept of a query too.
			"Write " + toItsAccount + " in its place for a row's owner and the people of its account to read and change it, or " + toAdministrators + " for the administrators",
			`write @rowAuthz(owner="ownerUserId", account="accountId", gatedQueries) above "v1:desk:memoByQueries" and leave out who may call the query`,
		} {
			require.ErrorContains(t, err, says)
		}
	})
	t.Run("a mounted folder's", func(t *testing.T) {
		mountBundle(t, accountDeskDomain, desk)
		err, lines := startOnAnInstance(t, roles)
		require.NoError(t, err)
		require.Len(t, lines, 1, strings.Join(lines, "\n"))
		require.Contains(t, lines[0], `shown="v1:desk:memoByQueries in desk/memos.memql, v1:desk:memoForClerks in desk/memos.memql, v1:desk:memoForGuests in desk/memos.memql, `+
			`desk.memosForWriters in desk/memos.memql, desk.notesForClerks in desk/queries.memql"`)
	})
	// How high it stands is not known where a concept is loaded. So a role that a rule names
	// there is shown again, and none that may stand below it.
	t.Run("before its rank is known", func(t *testing.T) {
		for _, names := range []string{`rankFloor="steward"`, `unowned="steward"`} {
			skips := checkedMemo(t, `@rowAuthz(owner="ownerUserId", rankVisible, `+names+`)`, "@belongsTo(account)")
			require.Len(t, skips, 1)
			require.ErrorContains(t, skips[0].Err, `, or @rowAuthz(owner="ownerUserId", rankFloor="steward") for the role "steward" and those above it to read every row`)
		}
	})
}

// The desk of an app that keeps its records by account.
const (
	accountDeskDomain = "desk"
	someText          = "row.text == args.text"

	accountDeskConcepts = `/// A note about somebody, in an account.
@serverWritten
@rowAuthz(owner="keeperId", gatedQueries)
@belongsTo(account, stated)
concept note {
  keeperId  string
  accountId string
  text      string!
}

/// A card about somebody, which the people of its account read and write too.
@rowAuthz(owner="keeperId", account="accountId", gatedQueries)
@belongsTo(account)
concept card {
  keeperId  string
  accountId string
  text      string!
}

/// A draft of somebody's, which they write themselves.
@rowAuthz(owner="keeperId", gatedQueries)
@belongsTo(account)
concept draft {
  keeperId  string
  accountId string
  text      string!
}

/// A member of the desk, who is the row. What stands beside that shows it to nobody else.
@serverWritten
@rowAuthz(owner="id", account="accountId", rankFloor="admin", gatedQueries)
@belongsTo(account, stated)
concept member {
  keeperId  string
  accountId string
  text      string!
}

/// A tag of an account, which is nobody's.
@serverWritten
@rowAuthz(gatedQueries)
@belongsTo(account, stated)
concept tag {
  keeperId  string
  accountId string
  text      string!
}

/// A pin on the board of an account, which is nobody's. A client writes on it.
@serverWritten(through="writePin")
@rowAuthz(gatedQueries)
@belongsTo(account)
concept pin {
  keeperId  string
  accountId string
  text      string!
}

/// A letter, which the people of its account read. It leaves nothing to a query.
@rowAuthz(owner="keeperId", account="accountId")
@belongsTo(account)
concept letter {
  keeperId  string
  accountId string
  text      string!
}

/// A notice, which is part of no account.
@serverWritten
@rowAuthz(owner="keeperId", gatedQueries)
@belongsTo(cluster)
concept notice {
  keeperId  string
  text      string!
}
`

	// What a writer may call to write shows no rows but the one that it has written.
	accountDeskMutations = `use desk.concepts.{ card, pin }

/// A card of the caller's own.
@requiresRank("writer")
@actor
mutation card writeCard {
  args { text string! }
  insert { accept { text } stamp { keeperId: actor.userId } }
}

/// Other words on a pin.
@requiresRank("writer")
mutation pin writePin {
  args {
    pinId string!
    text  string!
  }
  update { accept { text } stamp { id: args.pinId } }
}
`

	accountDeskSeeds = `@description("A member reads the notes of the desk.")
seed capability cap-user-read-desk-notes { roleSlug: "user" verb: "read" resourceType: "app:desk/notes" predefined: true }
@description("An administrator reads the drawer of the desk.")
seed capability cap-admin-read-desk-drawer { roleSlug: "admin" verb: "read" resourceType: "app:desk/drawer" predefined: true }
`
)

// accountQuery declares a query over one of the desk's concepts.
func accountQuery(name, gate, kind, filter string) string {
	args := ""
	for _, arg := range []string{"accountId", "text"} {
		if strings.Contains(filter, "args."+arg) {
			args += "    " + arg + " string!\n"
		}
	}
	if args != "" {
		args = "  args {\n" + args + "  }\n"
	}
	return fmt.Sprintf("/// %s.\n%s\nquery %s %s {\n%s  filter row => %s\n}\n\n", name, gate, kind, name, args, filter)
}

// accountDesk is the desk's files with these queries.
func accountDesk(queries ...string) map[string]string {
	return map[string]string{
		"concepts.memql": accountDeskConcepts, "mutations.memql": accountDeskMutations, "seeds.memql": accountDeskSeeds,
		"queries.memql": "use desk.concepts.{ card, draft, letter, member, note, notice, pin, tag }\n\n" + strings.Join(queries, ""),
	}
}

// deskKinds are the concepts of the desk that leave their rows to such queries. Each has what
// a query compares with its caller to keep to their own rows, and the rule that is shown to
// write above it: for such a query, and for the people of a row's account, with what they and
// a row's owner do then. A rule is "" where the concept says that much already.
var deskKinds = map[string]struct{ whose, own, people, theyDo string }{
	"note":   {whose: "keeperId", people: `@rowAuthz(owner="keeperId", account="accountId", gatedQueries)`, theyDo: "read it"},
	"draft":  {whose: "keeperId", people: `@rowAuthz(owner="keeperId", account="accountId", gatedQueries)`, theyDo: "read and change it"},
	"card":   {whose: "keeperId"},
	"member": {whose: "id", people: `@rowAuthz(owner="<field>", account="accountId", gatedQueries)`, theyDo: "read it"},
	"tag": {
		whose: "<field>", own: `@rowAuthz(owner="<field>", gatedQueries)`,
		people: `@rowAuthz(owner="<field>", account="accountId", gatedQueries)`, theyDo: "read it",
	},
	"pin": {
		whose: "<field>", own: `@rowAuthz(owner="<field>", gatedQueries)`,
		people: `@rowAuthz(owner="<field>", account="accountId", gatedQueries)`, theyDo: "read and change it",
	},
}

// ruledDesk writes this rule above one of the desk's concepts, and nothing for "".
func ruledDesk(t *testing.T, desk map[string]string, kind, rule string) {
	t.Helper()
	if rule == "" {
		return
	}
	above := regexp.MustCompile(`@rowAuthz\(.*\)(\n.*\nconcept ` + kind + ` )`)
	require.Len(t, above.FindAllString(desk["concepts.memql"], -1), 1)
	desk["concepts.memql"] = above.ReplaceAllString(desk["concepts.memql"], strings.ReplaceAll(rule, "<field>", "keeperId")+"$1")
}

// deskQueries are queries of the desk that say who may call them, with the lowest role that
// each shows the rows of every account to, or "" where that is nobody below the
// administrators.
var deskQueries = []struct{ name, gate, kind, filter, shownTo string }{
	{"notesForWriters", `@requiresRank("writer")`, "note", someText, "writer"},
	{"notesForUsers", `@requiresRank("user")`, "note", someText, "user"},
	{"notesForWhoeverReadsData", `@requiresCapability("read", "data")`, "note", someText, "viewer"},
	{"notesForWhoeverMakesData", `@requiresCapability("create", "data")`, "note", someText, "user"},
	{"notesByARightOfTheDesk", `@requiresCapability("read", "app:desk/notes")`, "note", someText, "user"},
	{"notesForWritersWhoReadData", "@requiresRank(\"writer\")\n@requiresCapability(\"read\", \"data\")", "note", someText, "user"},
	{"cardsForWriters", `@requiresRank("writer")`, "card", someText, "writer"},
	{"draftsForWriters", `@requiresRank("writer")`, "draft", someText, "writer"},
	{"membersForWriters", `@requiresRank("writer")`, "member", someText, "writer"},
	// The filter leaves more than the caller's own.
	{"notesOfAnAccount", `@requiresRank("writer")`, "note", "row.accountId == args.accountId", "writer"},
	{"myNotesOrThese", "@requiresRank(\"writer\")\n@actor", "note", "row.keeperId == actor.userId || row.text == args.text", "writer"},
	// Nobody owns a tag, so nobody asks for tags of their own.
	{"tagsForWriters", `@requiresRank("writer")`, "tag", someText, "writer"},
	{"myTags", "@requiresRank(\"writer\")\n@actor", "tag", "row.keeperId == actor.userId", "writer"},
	{"pinsForWriters", `@requiresRank("writer")`, "pin", someText, "writer"},

	// The administrators and those above them.
	{"notesForAdmins", `@requiresRank("admin")`, "note", someText, ""},
	{"notesForDevelopers", `@requiresRank("developer")`, "note", someText, ""},
	{"notesForManagers", `@requiresCapability("update", "principal")`, "note", someText, ""},
	{"notesByTheDrawersRight", `@requiresCapability("read", "app:desk/drawer")`, "note", someText, ""},
	{"notesForAdminsWhoReadData", "@requiresRank(\"admin\")\n@requiresCapability(\"read\", \"data\")", "note", someText, ""},
	{"notesForWritersWhoManage", "@requiresRank(\"writer\")\n@requiresCapability(\"update\", \"principal\")", "note", someText, ""},
	{"tagsForAdmins", `@requiresRank("admin")`, "tag", someText, ""},
	{"notesForTheServer", `@serverOnly`, "note", someText, ""},
	// The caller's own, and what the filter leaves to the owner of the instance.
	{"myNotes", "@requiresRank(\"writer\")\n@actor", "note", "row.keeperId == actor.userId && row.text == args.text", ""},
	{"myMember", "@requiresRank(\"writer\")\n@actor", "member", "row.id == actor.userId", ""},
	{"notesForTheOwner", "@requiresRank(\"writer\")\n@actor", "note", "actor.isClusterOwner == true && row.text == args.text", ""},
	{"myNotesOrAnyForTheOwner", "@requiresRank(\"writer\")\n@actor", "note", "row.keeperId == actor.userId || actor.isClusterOwner == true", ""},
	{"tagsForTheOwner", "@requiresRank(\"writer\")\n@actor", "tag", "actor.isClusterOwner == true && row.text == args.text", ""},
	// It leaves its rows to the concept's own rule, as does one that asks for a rank that
	// everybody has.
	{"notesAnywhere", "", "note", someText, ""},
	{"notesForEverybody", `@requiresRank("viewer")`, "note", someText, ""},
	{"lettersForWriters", `@requiresRank("writer")`, "letter", someText, ""},
	// The rows are part of no account.
	{"noticesForWriters", `@requiresRank("writer")`, "notice", someText, ""},
}

func everyDeskQuery() map[string]string {
	var queries []string
	for _, q := range deskQueries {
		queries = append(queries, accountQuery(q.name, q.gate, q.kind, q.filter))
	}
	return accountDesk(queries...)
}

// refusedStart starts an engine over a tree that is refused, as an operator may, and returns
// what it was refused for, by what is about what.
func refusedStart(t *testing.T) map[string]string {
	t.Helper()
	_, err, _ := startOverTree(t)
	require.Error(t, err)
	t.Setenv(AllowSkipsEnvVar, "1")
	engine, err, _ := startOverTree(t)
	require.NoError(t, err)
	refused := map[string]string{}
	for _, skip := range engine.loadReport.Skipped {
		require.Equal(t, RuleShownAcrossAccounts, skip.Code, skip.Err)
		_, rest, _ := strings.Cut(skip.Err, `query "`)
		name, _, _ := strings.Cut(rest, `"`)
		require.Empty(t, refused[name], name)
		refused[name] = skip.Err
	}
	return refused
}

// leaveIt is what the author of a right reads that a role below the administrators holds: the
// file that gives it to them, and whom it is for.
func leaveIt(file, role string) string {
	return fmt.Sprintf("take that right from the role and leave it to the administrators or those above them (%s gives it to %q)", file, role)
}

// A concept that leaves its rows to the queries that say who may call them leaves them to
// whoever may. Over rows of accounts that is nobody below the administrators, but for a
// query of its caller's own rows.
func TestAQueryShowsTheRowsOfEveryAccountToNobodyBelowTheAdministrators(t *testing.T) {
	authtest.RolesDecide(t)
	registerPack(t, accountDeskDomain, everyDeskQuery())
	refused := refusedStart(t)
	var want []string
	for _, q := range deskQueries {
		if q.shownTo == "" {
			continue
		}
		name, kind, write := "desk."+q.name, `"v1:desk:`+q.kind+`"`, deskKinds[q.kind]
		want = append(want, name)
		gate := strings.ReplaceAll(strings.ReplaceAll(q.gate, "\n@actor", ""), "\n", " and ")
		own, theirs := "keep it to its caller's own rows", "For the people of a row's account, leave out who may call the query: "+kind+" shows them their rows"
		if write.own != "" {
			own = "write " + write.own + " above " + kind + " for a row's owner to " + write.theyDo + ", and keep the query to its caller's own rows"
		}
		own += " (@actor, and `row." + write.whose + " == actor.userId` in its filter)"
		if write.people != "" {
			theirs = "For a row's owner and the people of its account to " + write.theyDo + ", write " + write.people + " above " + kind + " and leave out who may call the query"
		}
		for _, says := range []string{
			`query "` + name + `" shows the rows of one account to people of another`, kind + ", whose rows belong to accounts (@belongsTo(account",
			`whoever has the role "` + q.shownTo + `" ` + itsRank(auth.RoleRank(auth.Role(q.shownTo))) + ` may call it, in any account (` + gate + `)`,
			`let @requiresRank("admin") or a right that only the administrators or those above them hold say who may call the query, or mark it @serverOnly, or ` + own + ". ",
			theirs,
		} {
			require.Contains(t, refused[name], says)
		}
		require.Equal(t, strings.Contains(write.people, "<field>"), strings.Contains(refused[name], "<field> is the one that says whose a row is"), refused[name])
		// The desk can take back a right that it gives, and none that the engine does.
		takeBack := "So " + leaveIt("desk/seeds.memql", "user") + ", or let "
		require.Equal(t, strings.Contains(q.gate, "app:desk/"), strings.Contains(refused[name], takeBack), refused[name])
		require.Equal(t, strings.Contains(q.gate, "app:desk/"), strings.Contains(refused[name], "take that right"), refused[name])
	}
	require.ElementsMatch(t, want, slices.Collect(maps.Keys(refused)))
}

// A role is meant however its name is written, here as in a rule.
func TestWhoMayCallIsReadFromARoleHoweverItIsWritten(t *testing.T) {
	role := func(slug string, rank int) roleRow {
		return roleRow{id: slug, slug: slug, rank: rank, active: slug != "leaver"}
	}
	holds := func(slug, verb string) capabilityRow {
		return capabilityRow{roleSlug: slug, verb: verb, resource: "app:desk", active: true}
	}
	takenAgain := holds("user", "update")
	takenAgain.id, takenAgain.effect = "not-user", "deny"
	ships := buildRbacCatalog(
		roleNodes(role("admin", 200), role("aide", 120), role("apprentice", 60), role("clerk", 150), role("guest", 0), role("leaver", 20), role("screen", -5), role("temp", 30), role("user", 100)),
		capabilityNodes(holds("admin", "read"), holds("aide", "read"), holds("apprentice", "read"), holds("clerk", "read"), holds("leaver", "read"), holds("temp", "read"),
			holds("guest", "create"), holds("screen", "execute"), holds("user", "update"), takenAgain))
	right := func(verb string) CapabilityRequirement {
		return CapabilityRequirement{Verb: verb, Resource: "app:desk"}
	}
	for _, tc := range []struct {
		name string
		asks Function
		who  string
		rank int
	}{
		{"a rank", Function{RequiresRank: "writer"}, "writer", 100},
		{"a rank in capitals", Function{RequiresRank: "Writer"}, "writer", 100},
		{"a rank with room around it", Function{RequiresRank: " USER "}, "user", 100},
		{"the lowest in capitals", Function{RequiresRank: "Viewer"}, "viewer", 50},
		{name: "the administrators' in capitals", asks: Function{RequiresRank: "ADMIN"}},
		{name: "one that nothing answers to", asks: Function{RequiresRank: "writers"}},
		{"a right, by the lowest role that holds it", Function{RequiresCapability: right("read")}, "apprentice", 60},
		{"a right, by a role that ranks nothing", Function{RequiresCapability: right("create")}, "guest", 0},
		{"a right, by a role that ranks less than nothing", Function{RequiresCapability: right("execute")}, "screen", -5},
		{name: "a right that is taken from the role again", asks: Function{RequiresCapability: right("update")}},
		{name: "a right that nobody holds", asks: Function{RequiresCapability: right("delete")}},
		{"a right, by the lowest from a rank up", Function{RequiresRank: "Writer", RequiresCapability: right("read")}, "aide", 120},
		{name: "a right, from the administrators up", asks: Function{RequiresRank: "Admin", RequiresCapability: right("read")}},
		{name: "nobody but the server", asks: Function{ServerOnly: true, RequiresRank: "writer"}},
	} {
		// The role "temp" holds the right as well, and does not count.
		who, rank := calledBelowTheAdministrators(&tc.asks, roleLadder{}, ships, func(role string) bool { return role != "temp" })
		require.Equal(t, tc.who, who, tc.name)
		if who != "" {
			require.Equal(t, tc.rank, rank, tc.name)
		}
	}
}

// overInvitations are the engine's queries that show the invitations of every account to
// whoever may invite people.
var overInvitations = []string{"accounts.invitationsForAccount", "identity.invitationById", "identity.pendingUserInvitations"}

// clerkSeed ships a role that stands between the members and the administrators.
const clerkSeed = `@description("Whoever looks after the front desk.")
seed role clerk { slug: "clerk" name: "Clerk" rank: 150 description: "Looks after the front desk." predefined: true }
`

// invitesSeed ships the right to invite people for a role.
func invitesSeed(name, role, more string) string {
	return "@description(\"The role invites people.\")\nseed capability " + name + " { roleSlug: \"" + role + "\" verb: \"create\" resourceType: \"admission\" predefined: true" + more + " }\n"
}

// What a program ships of roles and rights is part of it: a right that it gives to a role
// below the administrators opens each query that asks for that right, the engine's too.
func TestARightThatAProgramShipsOpensWhatAsksForIt(t *testing.T) {
	authtest.RolesDecide(t)
	invites := map[string]string{"seeds.memql": invitesSeed("cap-user-create-admission", "user", "")}

	t.Run("a program's", func(t *testing.T) {
		registerPack(t, "front", invites)
		refused := refusedStart(t)
		require.Equal(t, overInvitations, slices.Sorted(maps.Keys(refused)))
		for _, says := range refused {
			require.Contains(t, says, `"v1:identity:invitation"`)
			require.Contains(t, says, `whoever has the role "user" `+itsRank(100)+` may call it, in any account (@requiresCapability("create", "admission"))`)
			// The query is the engine's, and the right is what the program's author can take back.
			require.Contains(t, says, "So "+leaveIt("front/seeds.memql", "user")+", or let ")
		}
	})
	// What a folder gives as well is no reason to refuse the program, and is not named as one.
	t.Run("a program's, beside a folder's", func(t *testing.T) {
		registerPack(t, "front", invites)
		mountBundle(t, accountDeskDomain, map[string]string{"seeds.memql": invitesSeed("cap-user-create-admission-too", "user", "")})
		refused := refusedStart(t)
		require.Equal(t, overInvitations, slices.Sorted(maps.Keys(refused)))
		require.Contains(t, refused[overInvitations[0]], leaveIt("front/seeds.memql", "user"))
	})
	t.Run("a role of its own", func(t *testing.T) {
		registerPack(t, "front", map[string]string{"seeds.memql": clerkSeed + invitesSeed("cap-clerk-create-admission", "clerk", "")})
		refused := refusedStart(t)
		require.Equal(t, overInvitations, slices.Sorted(maps.Keys(refused)))
		require.Contains(t, refused[overInvitations[0]], `whoever has the role "clerk" `+itsRank(150)+` may call it`)
	})
	t.Run("a right that the engine gives to others as well", func(t *testing.T) {
		registerPack(t, "front", map[string]string{"seeds.memql": `@description("The screen at the front desk.")
seed role screen { slug: "screen" name: "Screen" rank: 20 description: "Shows the day." predefined: true }
@description("The screen reads data.")
seed capability cap-screen-read-data { roleSlug: "screen" verb: "read" resourceType: "data" predefined: true }
`})
		registerPack(t, accountDeskDomain, accountDesk(accountQuery("notesForWhoeverReadsData", `@requiresCapability("read", "data")`, "note", someText)))
		refused := refusedStart(t)["desk.notesForWhoeverReadsData"]
		require.Contains(t, refused, `whoever has the role "screen" `+itsRank(20)+` may call it`)
		require.NotContains(t, refused, "take that right")
	})
	// A folder is mounted beside a program that was built without it, and stops nothing in it.
	// The node says which queries of the program its right opens, and names the folder's file.
	t.Run("a mounted folder's", func(t *testing.T) {
		mountBundle(t, "front", invites)
		engine, err, lines := startOverTree(t)
		require.NoError(t, err)
		require.Len(t, lines, 1, strings.Join(lines, "\n"))
		for _, says := range []string{
			"show the rows of one account to people of another", "count=3", `shown="` + strings.Join(overInvitations, " in front/seeds.memql, ") + ` in front/seeds.memql"`,
			"MEMQL_DSL_PATH", "take the right from the role and leave it to the administrators or those above them",
		} {
			require.Contains(t, lines[0], says)
		}
		for _, name := range overInvitations {
			_, err := engine.functions.Get(name)
			require.NoError(t, err)
		}
	})
}

// The line names the file to open for a query of the program: the one with the right, the
// first by its name where several have it. Where the program ships the right and the folder
// the role, it is the one with the role.
func TestAQueryThatAFolderOpensIsNamedWithTheFileThatOpensIt(t *testing.T) {
	for _, tc := range []struct {
		name            string
		program, folder map[string]string
		file            string
	}{
		{name: "the right", folder: map[string]string{
			"clerks.memql": clerkSeed,
			"none.memql":   strings.Replace(invitesSeed("cap-clerk-update-admission", "clerk", ""), `"create"`, `"update"`, 1),
			"off.memql":    invitesSeed("cap-clerk-create-admission-off", "clerk", " active: false"),
			"others.memql": invitesSeed("cap-admin-create-admission-again", "admin", ""),
			"rights.memql": invitesSeed("cap-clerk-create-admission", "clerk", ""),
			"second.memql": invitesSeed("cap-clerk-create-admission-again", "clerk", ""),
			"third.memql":  invitesSeed("cap-clerk-create-admission-once-more", "clerk", ""),
		}, file: "desk/rights.memql"},
		{name: "the role", program: map[string]string{"seeds.memql": invitesSeed("cap-clerk-create-admission", "clerk", "")}, folder: map[string]string{
			"about.memql":  invitesSeed("cap-admin-create-admission-again", "admin", ""),
			"clerks.memql": clerkSeed,
			"more.memql":   strings.ReplaceAll(clerkSeed, "role clerk", "role second-clerk"),
		}, file: "desk/clerks.memql"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.program != nil {
				// It starts by itself, and says nothing: nobody has the role.
				registerPack(t, "front", tc.program)
				_, err, lines := startOverTree(t)
				require.NoError(t, err)
				require.Empty(t, lines)
			}
			mountBundle(t, accountDeskDomain, tc.folder)
			_, err, lines := startOverTree(t)
			require.NoError(t, err)
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
			require.Contains(t, lines[0], `shown="`+strings.Join(overInvitations, " in "+tc.file+", ")+" in "+tc.file+`"`)
		})
	}
}

// What a folder opens is asked of the instance that it is mounted on. Its right counts for a
// role that only the instance has, and for any role at the rank that it has there. It opens
// nothing to a role that the instance has retired or ranks among the administrators, nor
// where the instance has taken it back.
func TestWhatAFolderOpensIsAskedOfTheInstance(t *testing.T) {
	authtest.RolesDecide(t)
	const invites = "cap-clerk-create-admission"
	clerkAt := func(rank int) string {
		return strings.Replace(clerkSeed, "rank: 150", fmt.Sprintf("rank: %d", rank), 1)
	}
	clerk, retired := ofTheInstance("clerk", 150), ofTheInstance("clerk", 150)
	retired.active = false
	right := capabilityRow{id: conceptRbacCapability + ":" + invites, roleSlug: "clerk", verb: "create", resource: "admission", active: true}
	takenBack := right
	takenBack.active = false
	for _, tc := range []struct {
		name            string
		program, folder string
		roles           []roleRow
		rights          []capabilityRow
		opens           bool
	}{
		{name: "a role that only the instance has", folder: invitesSeed(invites, "clerk", ""), roles: []roleRow{clerk}, opens: true},
		{name: "a role that nobody has", folder: invitesSeed(invites, "clerk", "")},
		{name: "a role that the program ranks higher", program: clerkAt(250), folder: invitesSeed(invites, "clerk", ""), roles: []roleRow{clerk}, opens: true},
		{name: "a role that the program ranks lower", program: clerkSeed, folder: invitesSeed(invites, "clerk", ""), roles: []roleRow{ofTheInstance("clerk", 250)}},
		{name: "a role of its own", folder: clerkSeed + invitesSeed(invites, "clerk", ""), roles: []roleRow{clerk}, opens: true},
		{name: "a role of its own that the instance ranks lower", folder: clerkAt(250) + invitesSeed(invites, "clerk", ""), roles: []roleRow{clerk}, opens: true},
		{name: "a role of its own that the instance ranks among the administrators", folder: clerkSeed + invitesSeed(invites, "clerk", ""), roles: []roleRow{ofTheInstance("clerk", 200)}},
		{name: "a role of its own that the instance ranks above them", folder: clerkSeed + invitesSeed(invites, "clerk", ""), roles: []roleRow{ofTheInstance("clerk", 250)}},
		{name: "a role of its own that the instance has retired", folder: clerkSeed + invitesSeed(invites, "clerk", ""), roles: []roleRow{retired}},
		{name: "a right of its own that the instance has taken back", folder: clerkSeed + invitesSeed(invites, "clerk", ""), rights: []capabilityRow{takenBack}},
		{name: "a right that the instance gives to a role of its own", folder: clerkSeed, rights: []capabilityRow{right}},
		// The program gives the right to a role that stands lower there. That is not what the
		// folder opens, and hides nothing of it.
		{name: "a role beside a lower one of the program's",
			program: strings.ReplaceAll(clerkAt(250), "clerk", "aide") + invitesSeed("cap-aide-create-admission", "aide", ""),
			folder:  invitesSeed(invites, "clerk", ""), roles: []roleRow{ofTheInstance("aide", 120), clerk}, opens: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.program != "" {
				registerPack(t, "front", map[string]string{"seeds.memql": tc.program})
			}
			mountBundle(t, accountDeskDomain, map[string]string{"seeds.memql": tc.folder})
			err, lines := startOnAnInstance(t, tc.roles, tc.rights...)
			require.NoError(t, err)
			if !tc.opens {
				require.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
			require.Contains(t, lines[0], `shown="`+strings.Join(overInvitations, " in desk/seeds.memql, ")+` in desk/seeds.memql"`)
		})
	}

	// So is a query of the folder's own, whoever ships the right that it asks for: the program
	// to a role that it ranks below the administrators, or the folder to one of the instance's.
	t.Run("a query of its own", func(t *testing.T) {
		registerPack(t, "front", map[string]string{"seeds.memql": clerkSeed + strings.Replace(invitesSeed("cap-clerk-read-tray", "clerk", ""), `verb: "create" resourceType: "admission"`, `verb: "read" resourceType: "app:front/tray"`, 1)})
		desk := accountDesk(accountQuery("notesByTheTraysRight", `@requiresCapability("read", "app:front/tray")`, "note", someText),
			accountQuery("notesByTheDrawersRight", `@requiresCapability("read", "app:desk/drawer")`, "note", someText))
		desk["seeds.memql"] += strings.Replace(invitesSeed("cap-steward-read-drawer", "steward", ""), `verb: "create" resourceType: "admission"`, `verb: "read" resourceType: "app:desk/drawer"`, 1)
		mountBundle(t, accountDeskDomain, desk)
		for _, tc := range []struct {
			clerk, steward int
			shown          []string
		}{
			{150, 160, []string{"desk.notesByTheDrawersRight", "desk.notesByTheTraysRight"}}, {150, 250, []string{"desk.notesByTheTraysRight"}},
			{250, 150, []string{"desk.notesByTheDrawersRight"}}, {250, 250, nil},
		} {
			err, lines := startOnAnInstance(t, []roleRow{ofTheInstance("clerk", tc.clerk), ofTheInstance("steward", tc.steward)})
			require.NoError(t, err)
			if tc.shown == nil {
				require.Empty(t, lines)
				continue
			}
			require.Len(t, lines, 1, strings.Join(lines, "\n"))
			require.Contains(t, lines[0], `shown="`+strings.Join(tc.shown, " in desk/queries.memql, ")+` in desk/queries.memql"`)
		}
	})
}

// Whether a program starts goes by what it ships, at the ranks that it ships. No row of an
// instance stops it, and none lets it start.
func TestAProgramIsJudgedByWhatItShipsOnEveryInstance(t *testing.T) {
	clerkAt := func(rank int, active bool) []roleRow {
		row := ofTheInstance("clerk", rank)
		row.active = active
		return []roleRow{row}
	}
	const invites = "cap-clerk-create-admission"
	takenBack := capabilityRow{id: conceptRbacCapability + ":" + invites, roleSlug: "clerk", verb: "create", resource: "admission"}
	instances := map[string]struct {
		roles  []roleRow
		rights []capabilityRow
	}{
		"new": {}, "ranks the role as it is shipped": {roles: clerkAt(150, true)}, "ranks it lower": {roles: clerkAt(60, true)}, "ranks it higher": {roles: clerkAt(250, true)},
		"has retired it": {roles: clerkAt(150, false)}, "has taken the right back": {rights: []capabilityRow{takenBack}},
	}
	for _, tc := range []struct {
		name, ships string
		refused     bool
	}{
		{"below the administrators", clerkSeed + invitesSeed(invites, "clerk", ""), true},
		{"above them", strings.Replace(clerkSeed, "rank: 150", "rank: 250", 1) + invitesSeed(invites, "clerk", ""), false},
		{"for a role that it does not ship", invitesSeed(invites, "clerk", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerPack(t, "front", map[string]string{"seeds.memql": tc.ships})
			for instance, has := range instances {
				err, _ := startOnAnInstance(t, has.roles, has.rights...)
				if !tc.refused {
					require.NoError(t, err, instance)
					continue
				}
				require.ErrorContains(t, err, "3 skipped construct(s)", instance)
				for _, name := range overInvitations {
					require.ErrorContains(t, err, `query "`+name+`" shows the rows of one account to people of another: whoever has the role "clerk" `+itsRank(150), instance)
				}
			}
		})
	}
}

// A folder in MEMQL_DSL_PATH was not built with the node it meets: the node starts with it,
// and says once which of its concepts and queries show the rows of accounts to people of
// others, by its own rights too. They are there, and the line says what to write.
func TestAMountedFolderThatShowsRowsAcrossAccountsIsLoadedAndTold(t *testing.T) {
	authtest.RolesDecide(t)
	desk, memos, want := everyDeskQuery(), "", []string(nil)
	for i, tc := range rankRules {
		name := fmt.Sprintf("memo%02d", i)
		memos += ruledMemo(name, tc.rule, "@belongsTo(account)")
		if tc.does != "" {
			want = append(want, "v1:desk:"+name+" in desk/memos.memql")
		}
	}
	desk["memos.memql"] = memos
	var queries []string
	for _, q := range deskQueries {
		if q.shownTo != "" {
			queries = append(queries, "desk."+q.name+" in desk/queries.memql")
		}
	}
	slices.Sort(queries)
	want = append(want, queries...)

	mountBundle(t, accountDeskDomain, desk)
	engine, err, lines := startOverTree(t)
	require.NoError(t, err)
	require.Len(t, lines, 1, strings.Join(lines, "\n"))
	for _, says := range []string{
		"show the rows of one account to people of another", fmt.Sprintf("count=%d", len(want)), `shown="` + strings.Join(want, ", ") + `"`,
		"MEMQL_DSL_PATH", "rankVisible (with rankStrict and unowned=)", `account=\"accountId\" beside owner=\"<field>\" for the people of a row's account, who change it too`,
		`rankFloor=\"admin\" for the administrators where no higher role stands there`, "@serverWritten keeps the writing to the server, and @serverWritten(clusterOwner) to the owner of the instance", `@requiresRank(\"admin\")`, "on this instance that role ranks below the administrators",
	} {
		require.Contains(t, lines[0], says)
	}
	for i := range rankRules {
		_, err := concept.Get(fmt.Sprintf("v1:desk:memo%02d", i))
		require.NoError(t, err)
	}
	require.True(t, serversPlan(t, engine, "desk.notesForWriters").RowAuthzGated)
}

// inPlaceOf is what stands above a concept whose author writes what is shown in place of its
// rule. Who writes the rows stays as the concept says it, unless that is shown as well.
func inPlaceOf(rule, shown string) string {
	writers, _, _ := strings.Cut(rule, "@rowAuthz")
	readers, with, both := strings.Cut(shown, " with ")
	if both {
		writers = with
	}
	return strings.TrimSpace(writers) + "\n" + strings.ReplaceAll(readers, "<field>", "ownerUserId")
}

// An author writes what the refusal shows. So each of it is taken by the loader as it stands,
// and shows the rows of an account to nobody of another below the administrators.
func TestWhatIsShownToWriteInPlaceOfARankIsWhatTheLoaderTakes(t *testing.T) {
	authtest.RolesDecide(t)
	starts := func(t *testing.T, desk map[string]string) {
		t.Helper()
		registerPack(t, accountDeskDomain, desk)
		_, err, lines := startOverTree(t)
		require.NoError(t, err)
		require.Empty(t, lines)
	}
	t.Run("above a concept", func(t *testing.T) {
		memos := ""
		for i, tc := range rankRules {
			if tc.does == "" {
				continue
			}
			for j, shown := range []string{tc.people, tc.administrators} {
				write := inPlaceOf(tc.rule, shown)
				for _, belongs := range inAccounts {
					require.Empty(t, checkedMemo(t, write, belongs), "%s %s", write, belongs)
				}
				memos += ruledMemo(fmt.Sprintf("memo%02d%d", i, j), write, "@belongsTo(account)")
			}
			// That the rows are part of no account is shown just where the loader takes the
			// rule with it.
			told := checkedMemo(t, tc.rule, "@belongsTo(account)")[0].Err.Error()
			require.Equal(t, len(checkedMemo(t, tc.rule, "@belongsTo(cluster)")) == 0,
				strings.Contains(told, "If the rows are part of no account, write @belongsTo(cluster) in place of @belongsTo(account)"), told)
		}
		starts(t, map[string]string{"concepts.memql": memos})
	})

	// Each query that is refused, with who may call it, with its caller's own rows, and with
	// the rows of its caller's account.
	var called, own, theirs []string
	for _, q := range deskQueries {
		if q.shownTo == "" {
			continue
		}
		gate, readsActor := strings.TrimSuffix(q.gate, "\n@actor"), ""
		if gate != q.gate {
			readsActor = "@actor"
		}
		called = append(called,
			accountQuery(q.name+"ForAdministrators", "@requiresRank(\"admin\")\n"+readsActor, q.kind, q.filter),
			accountQuery(q.name+"ByARightOfTheirs", "@requiresCapability(\"read\", \"app:desk/drawer\")\n"+readsActor, q.kind, q.filter),
			accountQuery(q.name+"ForTheServer", gate+"\n@serverOnly\n"+readsActor, q.kind, q.filter))
		whose := strings.ReplaceAll(deskKinds[q.kind].whose, "<field>", "keeperId")
		own = append(own, accountQuery(q.name, gate+"\n@actor", q.kind, "row."+whose+" == actor.userId && ("+q.filter+")"))
		theirs = append(theirs, accountQuery(q.name, readsActor, q.kind, q.filter))
	}
	ownRows, accountsRows := accountDesk(own...), accountDesk(theirs...)
	for kind, write := range deskKinds {
		ruledDesk(t, ownRows, kind, write.own)
		ruledDesk(t, accountsRows, kind, write.people)
	}
	t.Run("about who may call a query", func(t *testing.T) { starts(t, accountDesk(called...)) })
	t.Run("for a query of its caller's own rows", func(t *testing.T) { starts(t, ownRows) })
	t.Run("for the people of a row's account", func(t *testing.T) { starts(t, accountsRows) })
	// A right of the app's own, which nobody else gives to them, and one that they have.
	for _, role := range []string{"admin", "developer"} {
		t.Run("in the seeds of a right, for the role "+role, func(t *testing.T) {
			desk := accountDesk(accountQuery("notesByARightOfTheDesk", `@requiresCapability("read", "app:desk/notes")`, "note", someText))
			given := desk["seeds.memql"]
			desk["seeds.memql"] = strings.Replace(given, `roleSlug: "user"`, `roleSlug: "`+role+`"`, 1) + invitesSeed("cap-desk-create-admission", role, "")
			require.NotContains(t, desk["seeds.memql"], `"user"`)
			starts(t, desk)
		})
	}
}

// A refused start leads with what it found: what shows too much is not called malformed,
// nor a concept that says too little.
func TestTheHeadingOfARefusedStartNamesConceptsThatShowRowsAcrossAccounts(t *testing.T) {
	shown := checkedMemo(t, `@rowAuthz(owner="ownerUserId", rankVisible)`, "@belongsTo(account)")
	unstated := checkedMemo(t, "", "@belongsTo(account)")
	require.Equal(t, "1 concept(s) that show the rows of one account to people of another", ConceptSkipsHeading(shown))
	require.Equal(t, "1 concept(s) without a whole rule about who reads and who writes their rows, and 1 concept(s) that show the rows of one account to people of another",
		ConceptSkipsHeading(append(shown, unstated...)))
}

// The engine has two concepts of accounts that say rankVisible. Nobody owns a row of either,
// so there is no rank to stand beside, and the word is there for the one that it carries:
// unowned="admin" shows such a row to the administrators. Whoever adds a third gives the
// reason here as well, and an entry whose reason has gone is taken out.
func TestOnlyTwoConceptsOfAccountsSayRankVisible(t *testing.T) {
	require.Equal(t, []string{"v1:identity:group", "v1:identity:groupMembership"}, slices.Sorted(maps.Keys(nobodysRows)))

	loadedConceptRegistry(t)
	fns := loadedTreeRegistry(t)
	for id, reason := range nobodysRows {
		require.NotEmpty(t, reason, id)
		c, err := concept.Get(id)
		require.NoError(t, err)
		require.Equal(t, memqldsl.SourceEngine, memqldsl.SourceOf(memqldsl.Tree(), c.DeclaredIn), id)
		require.NoError(t, errOf(unstatedRule(c)), id)

		// It is needed: by any other name the concept is refused, and for that word alone.
		other := *c
		other.Name = "v1:fixture:memo"
		require.ErrorContains(t, errOf(unstatedRule(&other)), RuleShownAcrossAccounts, id)
		tier := *c.RowAuthz
		tier.RankVisible = false
		other.RowAuthz = &tier
		require.NoError(t, errOf(unstatedRule(&other)), id)

		// Its reason holds: the word shows a row that is nobody's to the administrators, and
		// no mutation writes whose it is.
		require.Equal(t, auth.RoleRank(auth.RoleAdmin), auth.RoleRank(auth.Role(c.RowAuthz.Unowned)), id)
		require.True(t, c.ServerWritten, id)
		writers := 0
		fns.Range(func(key string, fn *Function) bool {
			if fn.MutationTemplate != nil && fn.MutationTemplate.Concept == id {
				writers++
				owner, writes := writtenTo(fn.MutationTemplate, c.RowAuthz.Owner)
				nobody, isLiteral := owner.(*ast.LiteralExpr)
				require.True(t, !writes || isLiteral && nobody.Value == "", "%s writes %v as the owner", key, owner)
			}
			return true
		})
		require.Positive(t, writers, id)
	}

	// It takes nothing else from the rule: a floor shows a row that is nobody's as well.
	group, err := concept.Get("v1:identity:group")
	require.NoError(t, err)
	floored, tier := *group, *group.RowAuthz
	tier.RankFloor = "writer"
	floored.RowAuthz = &tier
	require.ErrorContains(t, errOf(unstatedRule(&floored)), upFrom("writer", 100))
}

// errOf is a refusal as an error, and nil for none.
func errOf(refusal *gateLoadRefusal) error {
	if refusal == nil {
		return nil
	}
	return refusal
}
