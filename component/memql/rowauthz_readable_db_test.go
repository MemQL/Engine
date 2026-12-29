package memql

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// A READ COUNTS THE ROWS ITS READER IS SHOWN. The database counts them by the
// condition on a row's kind (readableKind), and the row gate decides which are
// shown, so the two answer alike for every row, whoever asks.

// everyRule is what a kind can say of its readers, one kind for each. No kind of
// the engine's says some of them.
var everyRule = []string{
	``,
	`@rowAuthz(public, reason="It is no secret.")`,
	`@rowAuthz(public, requiresIdentity, reason="It is no secret.")`,
	`@rowAuthz(gatedQueries)`,
	`@rowAuthz(via="everyruleReaders")`,
	`@rowAuthz(clusterOwner)`,
	`@rowAuthz(clusterOwner, rankFloor="developer")`,
	`@rowAuthz(owner="id")`,
	`@rowAuthz(owner="id", clusterOwner)`,
	`@rowAuthz(owner="ownerUserId")`,
	`@rowAuthz(owner="ownerUserId", gatedQueries)`,
	`@rowAuthz(owner="ownerUserId", clusterOwner)`,
	`@rowAuthz(owner="ownerUserId", rankFloor="admin")`,
	`@rowAuthz(owner="ownerUserId", rankVisible)`,
	`@rowAuthz(owner="ownerUserId", rankVisible, unowned="developer")`,
	`@rowAuthz(owner="ownerUserId", rankVisible, unowned="admin", clusterOwner)`,
	`@rowAuthz(owner="ownerUserId", rankVisible, unowned="reader", account="accountId")`,
	`@rowAuthz(owner="ownerUserId", account="accountId")`,
	`@rowAuthz(owner="ownerUserId", clusterOwner, account="accountIds")`,
	`@rowAuthz(owner="ownerUserId", rankVisible, clusterOwner, account="accountIds")`,
}

const everyRuleDomain = "everyrule"

// mountEveryRule adds a kind for each of them to the tree, the last with fields
// about a person and nobody named who reads it, and one that a connector fills.
func mountEveryRule(t *testing.T) {
	t.Helper()
	var body strings.Builder
	kind := func(name, says, more string) {
		fmt.Fprintf(&body, "/// A row for one rule.\n%s\nconcept %s {\n  ownerUserId string\n  accountId   string\n  accountIds  []string\n%s}\n\n", says, name, more)
	}
	for i, says := range everyRule {
		kind(fmt.Sprintf("rule%d", i), says, "")
	}
	kind("aboutSomebody", "", "  phone       string @pii\n")
	kind("mirrored", "@origin(\"probe\")\n@rowAuthz(clusterOwner)", "")
	// The tree is loaded first, so that what is put back at the end holds it.
	_, err := LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	mountBundle(t, everyRuleDomain, map[string]string{"concepts.memql": body.String()})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)
}

// rowsOfEveryKind writes rows of every kind there is, with each owner and each
// account that a row can hold, and returns every row that is stored.
func rowsOfEveryKind(t *testing.T, e *MemQLEngine) []memorynodes.MemoryNode {
	t.Helper()
	people := []string{"primary-owner", "own2", "dev", "adm", "wri", "client-owner", "member", "stranger"}
	owners := []any{nil, "", " \t", 7, userRef("nobody-known")}
	for i, person := range people {
		owners = append(owners, []any{person, userRef(person)}[i%2])
	}
	owners = append(owners, "wri", userRef("wri"), userRef("dev"), "adm")
	accounts := []map[string]any{
		{}, {"accountId": nil}, {"accountId": ""}, {"accountId": " "}, {"accountId": "self"}, {"accountId": "client"},
		{"accountId": "v1:accounts:account:client"}, {"accountId": "third"}, {"accountIds": []string{}}, {"accountIds": []string{"client"}},
		{"accountIds": []string{"third", "client"}}, {"accountIds": []string{"third"}, "accountId": "self"},
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	var rows []memorynodes.MemoryNode
	add := func(kind, id string, payload map[string]any) {
		encoded, err := json.Marshal(payload)
		require.NoError(t, err)
		rows = append(rows, memorynodes.MemoryNode{ID: kind + ":" + id, Concept: kind, Type: memorynodes.NodeTypeObject, CreatedAt: at,
			CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: encoded})
	}
	for _, kind := range e.knownKinds() {
		decl := rowAuthzDeclFor(kind)
		switch kind {
		case conceptIdentityUser:
			continue // the people of the fixture
		case "v1:rbac:role":
			add(kind, "nobodys", map[string]any{"slug": "nobodys", "name": "Nobody's", "rank": 1, "active": false})
			continue // a role decides what other rows somebody reads
		}
		for _, person := range people {
			add(kind, person, map[string]any{})
		}
		owner := "ownerUserId"
		if decl != nil && decl.Owner != "" && decl.Owner != langparser.RowAuthzSelfOwnedField {
			owner = decl.Owner
		}
		for i, account := range accounts {
			add(kind, fmt.Sprintf("nobodys-%d", i), account)
			for j, value := range owners {
				payload := map[string]any{owner: value}
				for name, held := range account {
					payload[name] = held
				}
				add(kind, fmt.Sprintf("held-%d-%d", i, j), payload)
			}
		}
	}
	for part := range slices.Chunk(rows, 500) {
		_, err := e.database().NewInsert().Model(&part).Exec(context.Background())
		require.NoError(t, err)
	}
	var stored []memorynodes.MemoryNode
	require.NoError(t, e.database().NewSelect().Model(&stored).DistinctOn("id").OrderExpr(`id, "createdAt" DESC`).Scan(context.Background()))
	return stored
}

// aReader is somebody who asks, and how the engine came to the read.
type aReader struct {
	name string
	ctx  context.Context
}

func everyReader(t *testing.T, e *MemQLEngine) []aReader {
	t.Helper()
	session := func(user string, role auth.Role) aReader { return aReader{user, ownSession(t, e, user, role)} }
	readers := []aReader{
		session("primary-owner", auth.RoleOwner), session("own2", auth.RoleOwner), session("dev", auth.RoleDeveloper),
		session("adm", auth.RoleAdmin), session("wri", auth.RoleWriter), session("client-owner", clientOwnerRole),
		session("member", clientOwnerRole), session("stranger", clientOwnerRole), session("developer-a", clientOwnerRole),
		{"stranger, on a session that says owner", ownSession(t, e, "stranger", auth.RoleOwner)},
		{"somebody the node does not know", ownSession(t, e, "nobody-stored", auth.RoleWriter)},
		mayNotReadData(t, e, "dev2", auth.RoleDeveloper),
		{"primary-owner, borrowed", borrowedRequest(e, "primary-owner")},
		{"wri, borrowed", borrowedRequest(e, "wri")},
		{"work in the third account", auth.ContextWithUnattendedAccount(borrowedRequest(e, "primary-owner"), "third")},
		{"the node itself", auth.ContextWithSystemActor(context.Background(), "test")},
		{"the node itself, under its own origin", auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))},
		{"a connector", auth.ContextWithConnectorActor(context.Background(), "probe")},
		{"nobody signed in", auth.ContextWithAnonymousActor(context.Background())},
		{"nobody at all", context.Background()},
	}
	for i := range readers {
		readers[i].ctx = contextWithAccountScopeMemo(contextWithRankScopeMemo(auth.ContextWithGrantMemo(readers[i].ctx), e), e)
	}
	return readers
}

// mayNotReadData is somebody whom a grant refuses what their role would let them
// read.
func mayNotReadData(t *testing.T, e *MemQLEngine, user string, role auth.Role) aReader {
	t.Helper()
	grants, members := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	e.InstallGrantResolution()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
	})
	seedPrincipal(t, e, user, role)
	writeGrant(t, e, auth.SubjectKindUser, user, auth.VerbRead, auth.ResourceData, auth.GrantDeny)
	ctx := ownSession(t, e, user, role)
	require.False(t, e.GlobalDataCapable(ctx, auth.VerbRead))
	return aReader{user + ", who may not read data", ctx}
}

func TestTheConditionOnAKindAdmitsWhatTheRowGateAdmits(t *testing.T) {
	authtest.RolesDecide(t)
	mountEveryRule(t)
	e := boundaryCast(t)
	var log bytes.Buffer
	e.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelError}))
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	readers := everyReader(t, e)
	stored := rowsOfEveryKind(t, e)
	// A running engine keeps the roles, and does not read them for each row.
	roles, err := e.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	e.rbacCatalog.Store(roles)
	kinds := e.knownKinds()
	require.GreaterOrEqual(t, len(kinds), len(everyRule)+30)
	of := map[string][]memorynodes.MemoryNode{}
	for _, node := range stored {
		of[node.Concept] = append(of[node.Concept], node)
	}

	// shown is the kinds that a row was shown of, hidden those that one was not
	// shown of, and some those that one read showed some rows of and not others.
	shown, hidden, some := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, reader := range readers {
		t.Run(reader.name, func(t *testing.T) {
			asks := func(ctx context.Context, rows []memorynodes.MemoryNode, kinds []string) map[string]int {
				counts := agreesWithTheRowGate(t, e, ctx, rows, kinds)
				for _, kind := range kinds {
					shown[kind] = shown[kind] || counts[kind] > 0
					hidden[kind] = hidden[kind] || counts[kind] < len(of[kind])
					some[kind] = some[kind] || counts[kind] > 0 && counts[kind] < len(of[kind])
				}
				return counts
			}
			// A statement of the reader's own is over no kind. A query is over
			// one, and a kind can leave its rows to that.
			ofTheirOwn := contextWithRowAuthzBinding(reader.ctx, "")
			want := asks(ofTheirOwn, stored, kinds)
			// One that goes by who made the rows finds those of a kind that is
			// open to everybody only for whoever is told that.
			for _, kind := range kinds {
				if openToEverybody(kind) && !mayReadPeople(ofTheirOwn) {
					delete(want, kind)
				}
			}
			require.Equal(t, want, asks(contextAskingWhoMade(ofTheirOwn), stored, kinds))
			for _, kind := range kinds {
				asks(contextWithRowAuthzBinding(reader.ctx, kind), of[kind], []string{kind})
				asks(contextWithGatedRead(reader.ctx, kind), of[kind], []string{kind})
			}
		})
	}
	for _, kind := range kinds {
		require.True(t, shown[kind], "nobody was shown a row of %s", kind)
		require.True(t, hidden[kind], "everybody was shown every row of %s", kind)
		if decl := rowAuthzDeclFor(kind); decl != nil && decl.Tier == langparser.RowAuthzOwned {
			require.True(t, some[kind], "nobody was shown some rows of %s and not others", kind)
		}
	}
	require.Empty(t, log.String(), "each of the rules is a condition, whoever reads")
}

// agreesWithTheRowGate asks both of these rows, the condition in SQL and in the
// process, and returns how many of each kind are shown.
func agreesWithTheRowGate(t *testing.T, e *MemQLEngine, ctx context.Context, rows []memorynodes.MemoryNode, kinds []string) map[string]int {
	t.Helper()
	filter := e.readableKinds(ctx, kinds)
	var counted []string
	require.NoError(t, e.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).ModelTableExpr(`"MemoryNodes" AS mn`).
		ColumnExpr("DISTINCT id").Where("concept IN (?)", bun.In(kinds)).Where(filter.sql, filter.args...).Scan(ctx, &counted))
	byCondition := map[string]bool{}
	for _, id := range counted {
		byCondition[id] = true
	}
	shown, problems := map[string]int{}, []string{}
	for _, node := range rows {
		gate := readerIsShown(ctx, node)
		inProcess, err := nodeMatchesExpression(node, e.readableKind(ctx, node.Concept).expr, map[string]map[string]any{})
		require.NoError(t, err)
		if gate != byCondition[node.ID] || gate != inProcess {
			problems = append(problems, fmt.Sprintf("%s %s: the row gate says %v, the condition says %v in the database and %v in the process", node.ID, node.Payload, gate, byCondition[node.ID], inProcess))
		}
		if gate {
			shown[node.Concept]++
		}
	}
	require.Empty(t, problems[:min(len(problems), 5)], "%d rows", len(problems))
	return shown
}

// ruleKind is the kind that says this of its readers.
func ruleKind(says string) string {
	return fmt.Sprintf("v1:%s:rule%d", everyRuleDomain, slices.Index(everyRule, says))
}

// TestWhichKindsShowTheInstanceEveryRow: a kind says so by its rule, and what it says is
// so, whoever has its rows and whichever account they are part of. The instance is shown
// some rows or none of every other kind.
func TestWhichKindsShowTheInstanceEveryRow(t *testing.T) {
	authtest.RolesDecide(t)
	mountEveryRule(t)
	e := boundaryCast(t)
	stored := map[string]int{}
	for _, node := range rowsOfEveryKind(t, e) {
		stored[node.Concept]++
	}
	e.config.MaxResults, e.config.MaxWindow = 5000, 5000
	instance, err := ContextAsInstance(context.Background(), "system:app:probe")
	require.NoError(t, err)
	says := map[bool]int{}
	for _, kind := range e.knownKinds() {
		require.NotZero(t, stored[kind], kind)
		every := ShowsTheInstanceEveryRow(rowAuthzDeclFor(kind))
		read := fmt.Sprint(counted(t, e, ContextWithFreshRead(instance), "count(concept=="+kind+")")["count"])
		assert.Equal(t, every, read == fmt.Sprint(stored[kind]), "%s: the instance reads %s of %d rows", kind, read, stored[kind])
		says[every]++
	}
	require.Greater(t, says[true], 10)
	require.Greater(t, says[false], 10)
}

// A row that has gone to somebody else takes no place on a page. Its versions
// from before are its first owner's, and a scan that is not over one kind finds
// them.
func TestARowThatWentToSomebodyElseTakesNoPlace(t *testing.T) {
	authtest.RolesDecide(t)
	mountEveryRule(t)
	e := boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	ctx := ownSession(t, e, "wri", auth.RoleWriter)
	open := ruleKind(`@rowAuthz(public, requiresIdentity, reason="It is no secret.")`)
	since := time.Now().UTC().Add(-time.Hour)
	for _, says := range everyRule {
		if !strings.Contains(says, `owner="ownerUserId"`) {
			continue
		}
		t.Run(says, func(t *testing.T) {
			kind := ruleKind(says)
			write := func(id, owner, held string, minute int) {
				seedRawRow(t, context.Background(), e.database(), kind, kind+":"+id, since.Add(time.Duration(minute)*time.Minute), "test-fixture",
					map[string]any{"ownerUserId": userRef(owner), "accountId": "self", "accountIds": []string{"self"}, "held": held})
			}
			write("kept", "wri", kind, 0)
			for i := range 8 {
				id, held := fmt.Sprintf("gone-%d", i), []string{kind, "something else"}[i%2]
				write(id, "wri", kind, 1+i)
				write(id, "primary-owner", held, 11+i)
			}
			for _, asked := range []string{
				`concept==%[1]s`,
				`concept==%[1]s || concept==%[2]s`,
				`payload.held==%[1]q`,
				`id in ["%[1]s:kept", "%[1]s:gone-0", "%[1]s:gone-1", "%[1]s:gone-2"]`,
			} {
				for rows := 1; rows <= 2; rows++ {
					statement := fmt.Sprintf("paginate("+asked+", %[3]d)", kind, open, rows)
					got, err := e.Execute(ctx, statement)
					require.NoError(t, err, statement)
					require.Equal(t, []string{kind + ":kept"}, got.Bundle.GetRootIds(), statement)
					require.Equal(t, rows == 1, got.Meta.HasMore, "%s: a page that is full says that there may be more", statement)
				}
			}

			naming := compiledExpression{sql: `payload->>'held' = ?`, args: []any{kind}}
			nodes, err := e.executeFilterQuery(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), []string{kind}, naming, nil, 1, nil)
			require.NoError(t, err)
			require.Len(t, nodes, 1, "a row that names the text is read past those that went to somebody else")
			require.Equal(t, kind+":kept", nodes[0].ID)
		})
	}
}

// A stored row can be of a kind that this engine did not load: an older tree
// wrote it. Nothing says who reads it, so it has no part in a read that names no
// kind, whoever asks and whatever it holds.
func TestARowOfAKindThatIsNotLoadedHasNoPartInARead(t *testing.T) {
	e := boundaryCast(t)
	const kind = "v1:long:gone"
	seedRawRow(t, context.Background(), e.database(), kind, kind+":left", time.Now().UTC(), "primary-owner", map[string]any{"held": "its text"})
	for _, reader := range []aReader{
		{"the owner", ownSession(t, e, "primary-owner", auth.RoleOwner)},
		{"an admin", ownSession(t, e, "adm", auth.RoleAdmin)},
		{"the node itself", auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))},
	} {
		t.Run(reader.name, func(t *testing.T) {
			for _, statement := range []string{
				`paginate(payload.held==%q, 1)`,
				`paginate(payload.held==%q || concept==v1:accounts:account, 2)`,
				`payload.held==%q`,
				`count(payload.held==%q)`,
				`parentOf(payload.held==%q)`,
				`ids(payload.held==%q)`,
			} {
				said := func(held string) string {
					got, err := e.Execute(reader.ctx, fmt.Sprintf(statement, held))
					require.NoError(t, err, statement)
					bundle, data, err := got.ToAPIResult()
					require.NoError(t, err)
					meta := *got.Meta
					meta.TookMs = 0
					return fmt.Sprint(bundle, data, meta)
				}
				require.Equal(t, said("another text"), said("its text"), statement)
			}
			_, err := e.Execute(reader.ctx, "concept=="+kind)
			require.ErrorContains(t, err, "not found in registry", "the kind is asked for by its name")
		})
	}
}

// The rows that name a row are read past those of others, however many of them
// stand in front of the reader's own.
func TestWhatNamesARowIsReadPastTheRowsOfOthers(t *testing.T) {
	const post, note = "v1:followed:post", "v1:followed:note"
	_, err := LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	registerPack(t, "followed", map[string]string{"concepts.memql": `/// A row that notes name.
@rowAuthz(public, requiresIdentity, reason="It is no secret.")
@serverWritten
concept post {
  label string

  @relationship(type="parent", field="postId", target=note, direction="incoming")
}

/// A note, for whoever wrote it.
@rowAuthz(owner="ownerUserId")
concept note {
  postId      string
  ownerUserId string
}
`})
	_, err = LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	e := boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	ctx := ownSession(t, e, "wri", auth.RoleWriter)
	e.config.MaxResults, e.config.MaxWindow = 2, 4

	at := time.Now().UTC().Add(-time.Hour)
	write := func(kind, id string, payload map[string]any) {
		at = at.Add(time.Minute)
		seedRawRow(t, context.Background(), e.database(), kind, kind+":"+id, at, "test-fixture", payload)
	}
	write(post, "one", map[string]any{"label": "one"})
	write(note, "mine", map[string]any{"postId": post + ":one", "ownerUserId": userRef("wri")})
	for i := range 3 * e.config.MaxWindow {
		write(note, fmt.Sprintf("theirs-%d", i), map[string]any{"postId": post + ":one", "ownerUserId": userRef("primary-owner")})
	}
	for _, statement := range []string{"paginate(childOf(concept==" + post + "), 1)", "childOf(concept==" + post + ")"} {
		got, err := e.Execute(ctx, statement)
		require.NoError(t, err, statement)
		require.Equal(t, []string{note + ":mine"}, got.Bundle.GetRootIds(), statement)
	}
}
