package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// frontdoor_db_test.go -- the list of the live front doors as an engine gives it. An
// app declares the query, so a stand-in for one does here. POSTGRES-GATED for the
// reason session_standing_db_test.go gives.

const doorApp = "standindoors"

// ownersDoors keeps the rows of the doors for a cluster owner alone, so the node has to
// read them as itself.
const ownersDoors = "@rowAuthz(clusterOwner)"

// builtIn and mounted are the two ways in which an app reaches the engines that are
// built after it: with the program, and from the folder that MEMQL_DSL_PATH names.
func builtIn(t *testing.T, app fstest.MapFS) {
	t.Helper()
	memqldsl.RegisterTree(doorApp, app)
	t.Cleanup(func() { memqldsl.UnregisterTree(doorApp) })
}

func mounted(t *testing.T, app fstest.MapFS) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.CopyFS(filepath.Join(root, doorApp), app))
	t.Setenv("MEMQL_DSL_PATH", root)
	t.Cleanup(func() { memqldsl.UnregisterTree(doorApp) })
	require.Equal(t, []string{doorApp}, memqldsl.MountRuntimeDomainsFromEnv(nil))
}

// doorTree is an app that declares the query of the live doors. rule says who reads the
// rows and who writes them.
func doorTree(rule, before, clause string) fstest.MapFS {
	return fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql": {Data: []byte(rule + `
concept frontDoor {
  reservedName  string
  accountId     string
  status        string
}
`)},
		"shapes.memql": {Data: []byte(`use ` + doorApp + `.concepts.{ frontDoor }

@row
shape frontDoor frontDoorFull {
  row.id
  reservedName
  accountId
  status
}
`)},
		"queries.memql": {Data: []byte(`use ` + doorApp + `.concepts.{ frontDoor }
use ` + doorApp + `.shapes.{ frontDoorFull }

` + before + `query frontDoor accountFrontDoorsOpen {
  filter  row => row.status != "removed"
` + clause + `  shape   frontDoorFull
}
`)},
	}
}

// doorResource is the address of the made-up door i, and doorAccount its account.
func doorResource(i int) string { return fmt.Sprintf("https://api.memql.a%02d.test/mcp", i) }
func doorAccount(i int) string  { return fmt.Sprintf("a%02d", i) }

// writeDoor puts the live door i on the list, as whom ctx names.
func writeDoor(ctx context.Context, node *memqlengine.MemQLEngine, i int) error {
	_, err := node.Execute(ctx, fmt.Sprintf(
		`insert("v1:%s:frontDoor", id="d%02d", payload={"reservedName":"memql.a%02d.test","accountId":%q,"status":"live"})`, doorApp, i, i, doorAccount(i)))
	return err
}

// doorNodes are two nodes of an instance that loads such an app. opens has the server
// write a live door at one of them, and reads is the other.
func doorNodes(t *testing.T, load func(*testing.T, fstest.MapFS), rule, before, clause string) (opens func(i int), reads *memqlengine.MemQLEngine) {
	t.Helper()
	load(t, doorTree(rule, before, clause))
	_, writes, db := standingReplica(t)
	_, reads, _ = standingReplica(t)
	if writes == nil || reads == nil {
		return nil, nil
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept=?`, "v1:"+doorApp+":frontDoor")
	})
	instance, err := memqlengine.ContextAsInstance(context.Background(), "system:app:"+doorApp)
	require.NoError(t, err)
	return func(i int) {
		t.Helper()
		require.NoError(t, writeDoor(auth.ContextWithInternalOrigin(instance), writes, i))
	}, reads
}

// onThePage is what ASSISTANTS.md says, wherever its lines break.
func onThePage(t *testing.T) string {
	t.Helper()
	page, err := os.ReadFile("ASSISTANTS.md")
	require.NoError(t, err)
	return strings.Join(strings.Fields(string(page)), " ")
}

// doorRule is what an app says on the concept of its doors, and on the query of the live
// ones.
type doorRule struct{ concept, query string }

// rulesOfThePage are the two that the page gives an app, as they stand there and no more.
func rulesOfThePage(t *testing.T) (rules []doorRule) {
	t.Helper()
	asks := regexp.MustCompile(`the concept of the doors says (.+?), or (.+?)\. `).FindStringSubmatch(onThePage(t))
	require.NotEmpty(t, asks, "what an app is asked for")
	code := regexp.MustCompile("`[^`]+`")
	says := func(words string) string {
		return strings.ReplaceAll(strings.Join(code.FindAllString(words, -1), "\n"), "`", "")
	}
	for _, rule := range asks[1:] {
		concept, query, _ := strings.Cut(rule, " with ")
		rules = append(rules, doorRule{says(concept), says(query)})
	}
	return rules
}

// WHO READS THE LIST AND WHO WRITES IT IS THE APP'S TO SAY. Under each of the two rules
// that the page gives, and in both ways of loading the app, the sign-in node and the API
// node find a door that the server wrote. Nobody else writes one, except a cluster owner
// under the first.
func TestTheNodesReadTheDoorsUnderTheRulesOfThePage(t *testing.T) {
	cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
	rules := rulesOfThePage(t)
	for way, load := range map[string]func(*testing.T, fstest.MapFS){"built in": builtIn, "mounted": mounted} {
		for _, rule := range rules {
			t.Run(way+" "+rule.concept, func(t *testing.T) {
				opens, reads := doorNodes(t, load, rule.concept, rule.query+"\n", "")
				if reads == nil {
					return
				}
				opens(1)
				open, err := cfg.AssistantDoorOpen(context.Background(), NewDoorResolver(reads), doorResource(1), doorAccount(1))
				require.NoError(t, err)
				require.True(t, open, "the sign-in node")
				account, err := reads.DoorAccountAt(context.Background(), "api.memql.a01.test")
				require.NoError(t, err)
				require.Equal(t, doorAccount(1), account, "the API node")

				for i, role := range []auth.Role{auth.RoleReader, auth.RoleWriter, auth.RoleDeveloper, auth.RoleAdmin, auth.RoleOwner} {
					person := "v1:identity:user:a-" + string(role)
					ctx := auth.ContextWithAccess(auth.ContextWithUserActor(context.Background(), person), &auth.AccessContext{UserId: person, Role: role})
					err := writeDoor(ctx, reads, i+2)
					require.Equal(t, rule.concept == ownersDoors && role == auth.RoleOwner, err == nil, "a person with the role %q writes a door: %v", role, err)
				}
			})
		}
	}
}

// unreadGrants is a source of grants of which every read fails.
type unreadGrants struct{}

func (unreadGrants) ActiveGrantsForUser(context.Context, string) ([]auth.Grant, error) {
	return nil, errors.New("the grants could not be read")
}

func (unreadGrants) ActiveGrantsForGroups(context.Context, []string) ([]auth.Grant, error) {
	return nil, errors.New("the grants could not be read")
}

// A DOOR STAYS OPEN WHILE NOBODY CAN READ WHO MAY DO WHAT. A node reads the doors as itself,
// and no grant names a node, so it asks for none. The app here keeps its doors as an
// organization's own, where whoever reads the rows needs the right to.
func TestADoorStaysOpenWhileNoGrantCanBeRead(t *testing.T) {
	kind := "v1:" + doorApp + ":frontDoor"
	memqlengine.RegisterOrganizationOwned(kind, "app:doors")
	t.Cleanup(func() { memqlengine.UnregisterOrganizationOwned(kind) })
	opens, reads := doorNodes(t, builtIn, "@belongsTo(account)\n"+ownersDoors, "", "")
	if reads == nil {
		return
	}
	opens(1)
	grants := auth.InstalledGrantSource()
	auth.SetGrantSource(unreadGrants{})
	t.Cleanup(func() { auth.SetGrantSource(grants) })

	cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
	open, err := cfg.AssistantDoorOpen(context.Background(), NewDoorResolver(reads), doorResource(1), doorAccount(1))
	require.NoError(t, err)
	require.True(t, open, "the sign-in node")
	account, err := reads.DoorAccountAt(context.Background(), "api.memql.a01.test")
	require.NoError(t, err)
	require.Equal(t, doorAccount(1), account, "the API node")
}

// AN INSTANCE MAY HAVE MORE FRONT DOORS THAN ONE READ GIVES. The engine gives a list
// that declares no order no further than its first page, and says that it did. A
// connection at a door behind that is not refused: the node cannot tell. Any other
// list is read to its end, so each of its doors is open, and one that is not on it is
// gone.
func TestADoorBehindTheFirstPageIsNotGone(t *testing.T) {
	const page, live = 50, 60
	cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
	for name, tc := range map[string]struct {
		before, clause string
		whole          bool
	}{
		"with no order":  {"", "", false},
		"page by page":   {"", "  sort     \"row.createdAt\", \"desc\"\n  paginate 25\n", true},
		"with every row": {"@unbounded(\"every front door of the instance\")\n", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			opens, reads := doorNodes(t, builtIn, ownersDoors, tc.before, tc.clause)
			if reads == nil {
				return
			}
			for i := range live - 1 {
				opens(i)
			}
			doors := NewDoorResolver(reads)
			require.NoError(t, doors.Load(context.Background()))
			opens(live - 1) // after the other node read its list, and less than a minute ago

			said := map[string]int{}
			for i := range live + 1 { // and one door that nobody has
				switch open, err := cfg.AssistantDoorOpen(context.Background(), doors, doorResource(i), doorAccount(i)); {
				case err != nil:
					said["unknown"]++
				case open:
					said["open"]++
				default:
					said["gone"]++
				}
			}
			if tc.whole {
				require.Equal(t, map[string]int{"open": live, "gone": 1}, said)
			} else {
				require.Equal(t, map[string]int{"open": page, "unknown": live - page + 1}, said)
			}
		})
	}
}

// betweenTwoReads does something once the first part of the whole list was read.
type betweenTwoReads struct {
	EngineExecutor
	do    func()
	reads int
}

func (b *betweenTwoReads) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	res, err := b.EngineExecutor.Execute(ctx, query)
	if memqlengine.FreshReadFromContext(ctx) {
		if b.reads++; b.reads == 1 {
			b.do()
		}
	}
	return res, err
}

// A DOOR THAT IS WRITTEN WHILE THE LIST IS READ IS NOT GONE. A list with more doors than
// one read holds is read in several. In the order that an app is asked for, a door that
// is new or changed comes after all the others, so a later read has it. With the newest
// first it would come before those that were read already, and be on none.
func TestADoorWrittenBetweenTwoReadsIsNotGone(t *testing.T) {
	const order, oneRead = `sort "row.createdAt", "asc"`, 500
	require.Contains(t, onThePage(t), "needs `"+order+"`", "what an app is asked for")

	opens, reads := doorNodes(t, builtIn, ownersDoors, "", "  "+order+"\n")
	if reads == nil {
		return
	}
	for i := range oneRead + 1 {
		opens(i)
	}
	cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
	between := &betweenTwoReads{EngineExecutor: reads, do: func() {
		opens(oneRead + 1)
		opens(oneRead) // again: a new version of a row that is yet to be read
	}}
	doors := NewDoorResolver(between)
	for _, i := range []int{oneRead + 1, oneRead, 0} {
		open, err := cfg.AssistantDoorOpen(context.Background(), doors, doorResource(i), doorAccount(i))
		require.NoError(t, err)
		require.True(t, open, "the door %d", i)
	}
	require.Equal(t, 2, between.reads)
}
