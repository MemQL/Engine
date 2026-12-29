package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// WHAT A READ OF AN EARLIER TIME SHOWS. A row is shown to whoever is shown it both
// as it was at that time and as it stands now. Of any other row the answer says
// nothing: its pages, its count and its cursors are what they are without it.

// aHolder is whom a row is for, in the fields that a rule reads.
type aHolder struct{ person, account string }

func (h aHolder) of(payload map[string]any) map[string]any {
	if h.person != "" {
		payload["ownerUserId"] = userRef(h.person)
	}
	if h.account != "" {
		payload["accountId"], payload["accountIds"] = h.account, []string{h.account}
	}
	return payload
}

func aVersion(t *testing.T, kind, id string, at time.Time, payload map[string]any) memorynodes.MemoryNode {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	return memorynodes.MemoryNode{ID: kind + ":" + id, Concept: kind, Type: memorynodes.NodeTypeObject, CreatedAt: at.UTC().Truncate(time.Microsecond),
		CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: encoded}
}

func writeVersions(t *testing.T, e *MemQLEngine, versions []memorynodes.MemoryNode) {
	t.Helper()
	for part := range slices.Chunk(versions, 500) {
		_, err := e.database().NewInsert().Model(&part).Exec(context.Background())
		require.NoError(t, err)
	}
}

// asOfThen is a condition asked for another time.
func asOfThen(what string, at time.Time) string {
	return fmt.Sprintf("asOf(%s, %q)", what, at.UTC().Format(time.RFC3339Nano))
}

// Asked of everybody, for every rule there is, about a row for each holder it can
// have had and each it can have now.
func TestAnEarlierTimeShowsARowToWhomItIsForThenAndNow(t *testing.T) {
	authtest.RolesDecide(t)
	mountEveryRule(t)
	e := boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	readers := everyReader(t, e)
	e.config.MaxResults, e.config.MaxWindow = 5000, 5000
	roles, err := e.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	e.rbacCatalog.Store(roles)

	var holders []aHolder
	people := []string{"primary-owner", "dev", "wri", "client-owner", "member"}
	for _, person := range append(people, "") {
		for _, account := range []string{"", "self", "client"} {
			holders = append(holders, aHolder{person, account})
		}
	}
	began := time.Now().Add(-time.Hour)
	type aRow struct{ then, now memorynodes.MemoryNode }
	kinds := slices.DeleteFunc(e.knownKinds(), func(kind string) bool { return !strings.HasPrefix(kind, "v1:"+everyRuleDomain+":") })
	require.Len(t, kinds, len(everyRule)+2)
	rows, versions := map[string][]aRow{}, []memorynodes.MemoryNode{}
	for _, kind := range kinds {
		add := func(id string, then, now aHolder) {
			row := aRow{aVersion(t, kind, id, began, then.of(map[string]any{"title": "then"})),
				aVersion(t, kind, id, began.Add(20*time.Minute), now.of(map[string]any{"title": "now"}))}
			rows[kind], versions = append(rows[kind], row), append(versions, row.then, row.now)
		}
		for i, then := range holders {
			for j, now := range holders {
				add(fmt.Sprintf("went-%d-%d", i, j), then, now)
			}
		}
		for _, person := range people { // a row that is the person, where the rule is about that
			add(person, holders[0], holders[len(holders)-1])
		}
	}
	writeVersions(t, e, versions)

	// kept is the kinds of which somebody was shown a row as it was, and withheld
	// those of which somebody was shown fewer than the versions of then alone say.
	kept, withheld := map[string]bool{}, map[string]bool{}
	for _, reader := range readers {
		t.Run(reader.name, func(t *testing.T) {
			gate := contextWithRowAuthzBinding(reader.ctx, "")
			for _, kind := range kinds {
				var want []string
				for _, row := range rows[kind] {
					then, now := readerIsShown(gate, row.then), readerIsShown(gate, row.now)
					if withheld[kind] = withheld[kind] || then && !now; then && now {
						want = append(want, row.then.ID)
					}
				}
				statement := fmt.Sprintf("paginate(%s, 5000)", asOfThen(rawRead(kind), began.Add(10*time.Minute)))
				got, err := e.Execute(reader.ctx, statement)
				require.NoError(t, err, statement)
				ids := got.Bundle.GetRootIds()
				without := func(all, those []string) []string {
					return slices.DeleteFunc(slices.Clone(all), func(id string) bool { return slices.Contains(those, id) })
				}
				more, missing := without(ids, want), without(want, ids)
				require.Empty(t, more[:min(len(more), 5)], "%s shows %d rows that are not for the reader both then and now", statement, len(more))
				require.Empty(t, missing[:min(len(missing), 5)], "%s leaves out %d of the rows that are for the reader then and now", statement, len(missing))
				for _, node := range got.Bundle.GetNodes() {
					require.Equal(t, "then", node.GetPayload().AsMap()["title"], "%s of %s", node.GetId(), statement)
				}
				kept[kind] = kept[kind] || len(want) > 0
			}
		})
	}
	if t.Failed() {
		return // a reader who stopped at one kind says nothing of the others
	}
	for _, kind := range kinds {
		decl := rowAuthzDeclFor(kind)
		if decl == nil || decl.Tier != "owned" || decl.Owner == "id" {
			continue // whom its rows are for is the same whatever they hold
		}
		require.True(t, kept[kind], "nobody was shown a row of %s as it was", kind)
		require.True(t, withheld[kind], "everybody was shown every row of %s that they were shown then", kind)
	}
}

// lending is a program whose kinds are read in every way there is: a book by
// whoever has it and by the people of its account, a loan by its person and by a
// query's gate, a stamp by whom a relationship says, and a shelf by everybody.
const lending = "lending"

const (
	shelfKind = "v1:" + lending + ":shelf"
	bookKind  = "v1:" + lending + ":book"
	loanKind  = "v1:" + lending + ":loan"
	stampKind = "v1:" + lending + ":stamp"
)

var lendingFiles = fstest.MapFS{
	"concepts.memql": {Data: []byte(`/// A shelf, which everybody who is signed in reads.
@rowAuthz(public, requiresIdentity, reason="It says where a book stands.")
@serverWritten
@belongsTo(cluster)
concept shelf {
  label  string

  @relationship(type="parent", field="shelfId", target=book, direction="incoming")
}

/// A book, for whoever has it and for the people of its account.
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account)
concept book {
  title        string
  label        string
  ownerUserId  string
  accountId    string
  shelfId      string
  followsId    string

  @relationship(type="parent", field="shelfId", target=shelf, direction="outgoing")
  @relationship(type="references", as="follows", field="followsId", target=book, direction="outgoing")
}

/// A loan, for its person and for the gate of a query.
@rowAuthz(owner="ownerUserId", gatedQueries)
@serverWritten
@belongsTo(cluster)
concept loan {
  title        string
  ownerUserId  string
}

/// A stamp, for whom a relationship says.
@rowAuthz(via="isValidStamp")
@serverWritten
@belongsTo(cluster)
concept stamp {
  title  string
  valid  bool
}
`)},
	"specs.memql": {Data: []byte(`use lending.concepts.{ book, stamp }

/// The stamp can be used.
spec stamp isValidStamp = row => row.valid == true

/// The book stands on a shelf that has a name.
spec book standsSomewhere = row => childOf(shelf => shelf.label != "")
`)},
	"queries.memql": {Data: []byte(`use lending.concepts.{ book, loan, stamp }

/// The books on a shelf, at the time that the call names.
query book booksOn {
  args {
    shelfId  string!
    at       datetime
  }
  asOf    args.at ?? latest
  filter  row => row.shelfId == args.shelfId
}

/// The books on a shelf, the oldest first.
query book booksInOrder {
  args {
    shelfId  string!
  }
  filter  row => row.shelfId == args.shelfId
  sort    "row.createdAt", "asc"
}

/// The books that stand somewhere.
query book standing {
  filter  row => row.title != "" && standsSomewhere(row)
}

/// Everybody's loans, from the admin rank up.
@requiresRank("admin")
query loan loans {
  filter  row => row.title != ""
}

/// Everybody's loans at the time that the call names, from the admin rank up.
@requiresRank("admin")
query loan loansAt {
  args {
    at  datetime
  }
  asOf    args.at ?? latest
  filter  row => row.title != ""
}

/// Everybody's loans, for the server.
@serverOnly
query loan loansForTheServer {
  filter  row => row.title != ""
}

/// The stamps.
query stamp stamps {
  filter  row => row.title != ""
}
`)},
}

// lendingEngine is an engine with that program, which reads few rows at a time.
func lendingEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	mountFixtureDomain(t, lending, lendingFiles)
	e := boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	e.config.MaxResults, e.config.MaxWindow = 4, 8
	return e
}

// said is all that an answer tells its reader, but for how long it took.
func said(t *testing.T, e *MemQLEngine, ctx context.Context, statement, cursor string) (words, next string) {
	t.Helper()
	got, err := e.Execute(ContextWithFreshRead(ContextWithCursor(ctx, cursor)), statement)
	require.NoError(t, err, statement)
	bundle, data, err := got.ToAPIResult()
	require.NoError(t, err)
	meta := *got.Meta
	meta.TookMs = 0
	return fmt.Sprint(bundle, data, meta), meta.Cursor
}

// counted is what a statement that counts answers with.
func counted(t *testing.T, e *MemQLEngine, ctx context.Context, statement string) map[string]any {
	t.Helper()
	got, err := e.Execute(ctx, statement)
	require.NoError(t, err, statement)
	number, _ := got.OutputPayload().(map[string]any)
	return number
}

// saidToTheEnd is what every page of a statement tells.
func saidToTheEnd(t *testing.T, e *MemQLEngine, ctx context.Context, statement string) []string {
	t.Helper()
	var all []string
	words, next := said(t, e, ctx, statement, "")
	for all = append(all, words); next != ""; all = append(all, words) {
		require.Less(t, len(all), 50, "%s has no last page", statement)
		words, next = said(t, e, ctx, statement, next)
	}
	return all
}

// waysToAskForThePast are the forms of a statement that take a time, over the
// books and what they lead to.
func waysToAskForThePast(at time.Time) []string {
	then := func(what string) string { return asOfThen(what, at) }
	books := "concept==" + bookKind
	some := fmt.Sprintf(`id in ["%[1]s:kept-1", "%[1]s:went-3", "%[1]s:went-4", "%[1]s:kept-2", "%[1]s:never"]`, bookKind)
	on := fmt.Sprintf(`shelfId: "%s:one"`, shelfKind)
	named := fmt.Sprintf(`%s, at: %q`, on, at.UTC().Format(time.RFC3339Nano))
	return []string{
		then(books),
		then(`payload.title=="then"`),
		then(books + ` || concept==` + shelfKind),
		then(books + ` && id=="` + bookKind + `:kept-1"`),
		then(books + ` && ` + some),
		then(some),
		then(books + ` && payload.label!="b"`),
		`count(` + then(books) + `)`,
		`count(` + then(some) + `)`,
		`count(` + then(`payload.title=="then" && payload.label!="b"`) + `)`,
		`paginate(` + then(books) + `, 1)`,
		`paginate(` + then(`payload.title=="then"`) + `, 2)`,
		then(`paginate(` + books + `, 3)`),
		`sort(paginate(` + then(books) + `, 1), "createdAt", "asc")`,
		`sort(paginate(` + then(books) + `, 2), "payload.label", "asc")`,
		`sort(paginate(` + then(books) + `, 2), "payload.label", "desc")`,
		`refine(paginate(` + then(books) + `, 2), row => row.label != "b")`,
		`withDepth(` + then(books) + `, 3)`,
		then(`parentOf(` + books + `)`),
		then(`childOf(concept==` + shelfKind + `)`),
		`paginate(` + then(`childOf(concept==`+shelfKind+`)`) + `, 2)`,
		`count(` + then(`childOf(concept==`+shelfKind+`)`) + `)`,
		then(`references(` + books + `)`),
		`withDepth(` + then(`concept==`+shelfKind) + `, 2)`,
		then(`query booksInOrder(` + on + `)`),
		`paginate(` + then(`query booksInOrder(`+on+`)`) + `, 1)`,
		`query booksOn(` + named + `)`,
		`count(query booksOn(` + named + `))`,
		`sort(paginate(query booksOn(` + named + `), 2), "payload.label", "asc")`,
		`refine(paginate(query booksOn(` + named + `), 3), row => row.label != "")`,
		`withDepth(query booksOn(` + named + `), 3)`,
	}
}

// The same statement is asked before the rows are there that went to somebody else
// and after, more of them than are read at a time. Every page of it says the same.
func TestNothingTellsOfARowThatWentToSomebodyElse(t *testing.T) {
	for _, tc := range []struct {
		name         string
		former, next aHolder
		asks         string
		role         auth.Role
	}{
		{"to another person", aHolder{"wri", ""}, aHolder{"primary-owner", ""}, "wri", auth.RoleWriter},
		{"to another account", aHolder{"client-owner", "client"}, aHolder{"client-owner", "third"}, "member", clientOwnerRole},
		{"out of the primary account", aHolder{"primary-owner", "self"}, aHolder{"client-owner", "client"}, "adm", auth.RoleAdmin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := lendingEngine(t)
			began := time.Now().Add(-10 * time.Hour)
			minute := func(n int) time.Time { return began.Add(time.Duration(n) * time.Minute) }
			var versions []memorynodes.MemoryNode
			write := func() {
				writeVersions(t, e, versions)
				versions = nil
			}
			book := func(id string, whose aHolder, title, label, shelf, follows string, at int) {
				versions = append(versions, aVersion(t, bookKind, id, minute(at), whose.of(map[string]any{
					"title": title, "label": label, "shelfId": shelfKind + ":" + shelf, "followsId": bookKind + ":" + follows})))
			}
			for i, shelf := range []string{"one", "two"} {
				versions = append(versions, aVersion(t, shelfKind, shelf, minute(i), map[string]any{"label": "shelf " + shelf}))
			}
			// Theirs then and now: three all along, and one that was somebody
			// else's in between.
			for i, label := range []string{"a", "b", "c"} {
				follows := []string{"kept-1", "went-0", "kept-0"}[i]
				book(fmt.Sprintf("kept-%d", i), tc.former, "then", label, "one", follows, 10+20*i)
				book(fmt.Sprintf("kept-%d", i), tc.former, "now", label, "one", follows, 300+i)
			}
			book("back", tc.former, "then", "d", "two", "kept-2", 20)
			book("back", tc.next, "elsewhere", "d", "two", "kept-2", 200)
			book("back", tc.former, "now", "d", "two", "kept-2", 310)
			// And one that has come to them since.
			book("came", tc.next, "then", "e", "one", "kept-2", 40)
			book("came", tc.former, "now", "e", "one", "kept-2", 311)
			write()

			ctx := ownSession(t, e, tc.asks, tc.role)
			statements := waysToAskForThePast(minute(100))
			before := map[string][]string{}
			for _, statement := range statements {
				before[statement] = saidToTheEnd(t, e, ctx, statement)
				told := strings.Join(before[statement], "\n")
				if strings.HasPrefix(statement, "count(") {
					require.NotZero(t, counted(t, e, ctx, statement)["count"], "%s counts nothing", statement)
				} else if !strings.Contains(statement, "parentOf") {
					require.Contains(t, told, "then", "%s shows nothing", statement)
				}
				require.NotContains(t, told, "elsewhere", statement)
				require.NotContains(t, told, bookKind+":came\"", statement)
			}

			for i := range 3 * e.config.MaxWindow {
				id, label, shelf := fmt.Sprintf("went-%d", i), []string{"a", "b", "c", "d"}[i%4], []string{"one", "two"}[i%2]
				book(id, tc.former, "then", label, shelf, "kept-2", 5+2*i)
				book(id, tc.next, "gone", label, shelf, "kept-2", 200+i)
			}
			for i := range e.config.MaxWindow { // theirs before that time and after it
				id := fmt.Sprintf("lent-%d", i)
				book(id, tc.former, "then", "a", "one", "kept-2", 6+5*i)
				book(id, tc.next, "elsewhere", "a", "one", "kept-2", 60+i)
				book(id, tc.former, "now", "a", "one", "kept-2", 400+i)
			}
			write()
			for _, statement := range statements {
				require.Equal(t, before[statement], saidToTheEnd(t, e, ctx, statement), "%s, with rows that went to somebody else", statement)
			}
			// While they were somebody else's, they were not theirs to read, and
			// afterwards what they were in between is nobody's.
			for _, statement := range waysToAskForThePast(minute(250)) {
				told := strings.Join(saidToTheEnd(t, e, ctx, statement), "\n")
				require.NotContains(t, told, "elsewhere", statement)
				require.NotContains(t, told, "gone", statement)
			}
		})
	}
}

// What a book follows is a book. One that names a loan is refused by the loan's name,
// at whatever time its reader is shown the loan. Of any other the answer says as much
// as of a name that is nobody's.
func TestARowOfAnotherKindIsNamedToWhomItIsShown(t *testing.T) {
	e := lendingEngine(t)
	ctx := ownSession(t, e, "wri", auth.RoleWriter)
	began := time.Now().Add(-time.Hour)
	var versions []memorynodes.MemoryNode
	for id, people := range map[string][]string{"kept": {"wri", "wri"}, "went": {"wri", "dev"}, "came": {"dev", "wri"}, "never": nil} {
		for i, person := range people {
			versions = append(versions, aVersion(t, loanKind, id, began.Add(time.Duration(i)*20*time.Minute), aHolder{person: person}.of(map[string]any{"title": "a loan"})))
		}
		versions = append(versions, aVersion(t, bookKind, id, began, aHolder{person: "wri"}.of(map[string]any{"title": "a book", "followsId": loanKind + ":" + id})))
	}
	writeVersions(t, e, versions)
	then := began.Add(10 * time.Minute)
	for id, want := range map[string]struct{ then, now bool }{"kept": {true, true}, "went": {false, false}, "came": {false, true}, "never": {false, false}} {
		what := fmt.Sprintf(`references(concept==%s && id==%q)`, bookKind, id)
		for asks, named := range map[string]bool{asOfThen(what, then): want.then, what: want.now} {
			got, err := e.Execute(ContextWithFreshRead(ctx), asks)
			if named {
				require.ErrorContains(t, err, loanKind+":"+id, asks)
				continue
			}
			require.NoError(t, err, asks)
			require.Empty(t, got.Bundle.GetNodes(), asks)
		}
	}
}

// A read ends where its page is full, and a count at the widest window. One of an
// earlier time ends there too, however many windows it has read by then. The rows of a
// statement in two parts tell: as many of each part are joined as the page has.
func TestAnEarlierTimeEndsWhereThePresentDoes(t *testing.T) {
	e := lendingEngine(t)
	ctx := ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter))
	began, window := time.Now().Add(-10*time.Hour), e.config.MaxWindow
	then := began.Add(200 * time.Minute)
	var versions []memorynodes.MemoryNode
	for i := range window + 1 {
		versions = append(versions, aVersion(t, shelfKind, fmt.Sprint(i), began, map[string]any{"label": "a shelf"}))
	}
	theirs := 0
	add := func(id string, minute int, person string) {
		book := aHolder{person: person}.of(map[string]any{"title": "a book", "shelfId": fmt.Sprintf("%s:%d", shelfKind, (theirs+1)/2)})
		versions = append(versions, aVersion(t, bookKind, fmt.Sprintf("%s-%d", id, theirs), began.Add(time.Duration(minute)*time.Minute), book))
	}
	for _, many := range []int{window - 1, window, 2 * window} {
		for ; theirs < many; theirs++ {
			add("kept", theirs, "wri")
			for _, id := range []string{"went", "left"} {
				add(id, theirs, "wri")
				add(id, 300, "primary-owner")
			}
		}
		writeVersions(t, e, versions)
		versions = nil
		now := counted(t, e, ctx, "count(concept=="+bookKind+")")
		require.EqualValues(t, min(many, window), now["count"])
		require.Equal(t, many > window, now["atLeast"] == true, "%d of theirs", many)
		require.Equal(t, now, counted(t, e, ctx, "count("+asOfThen("concept=="+bookKind, then)+")"), "%d of theirs", many)
	}
	// Of their two newest, one stands on this shelf, beside an older one.
	both := fmt.Sprintf(`concept==%s && childOf(concept==%s && id=="%[2]s:%d")`, bookKind, shelfKind, window-1)
	for _, statement := range []string{"paginate(" + both + ", 2)", "paginate(" + asOfThen(both, then) + ", 2)"} {
		got, err := e.Execute(ctx, statement)
		require.NoError(t, err, statement)
		require.Equal(t, []string{fmt.Sprintf("%s:kept-%d", bookKind, 2*window-2)}, got.Bundle.GetRootIds(), statement)
	}
}

// A relation finds a book by the shelf that it names, and so also by one that it has
// left. Told of an earlier time is the book as it stood then, as the same question told
// at that time.
func TestWhatARelationLeadsToIsToldAsItStoodThen(t *testing.T) {
	e := lendingEngine(t)
	ctx := ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter))
	began := time.Now().Add(-time.Hour)
	book := func(minute int, title, shelf string) memorynodes.MemoryNode {
		return aVersion(t, bookKind, "moved", began.Add(time.Duration(minute)*time.Minute), aHolder{person: "wri"}.of(map[string]any{"title": title, "shelfId": shelfKind + ":" + shelf}))
	}
	versions := []memorynodes.MemoryNode{book(1, "at first", "one"), book(2, "then", "two")}
	for _, shelf := range []string{"one", "two"} {
		versions = append(versions, aVersion(t, shelfKind, shelf, began, map[string]any{"label": "a shelf"}))
	}
	writeVersions(t, e, versions)
	titles := func(asks string) (all []any) {
		got, err := e.Execute(ctx, asks)
		require.NoError(t, err, asks)
		for _, node := range got.Bundle.GetNodes() {
			if node.GetConcept() == bookKind {
				all = append(all, node.GetPayload().AsMap()["title"])
			}
		}
		return all
	}
	asks := func(shelf string) string { return fmt.Sprintf(`childOf(concept==%s && id==%q)`, shelfKind, shelf) }
	told := map[string][]any{"one": titles(asks("one")), "two": titles(asks("two"))}
	require.Equal(t, []any{"then"}, told["two"])
	writeVersions(t, e, []memorynodes.MemoryNode{book(40, "now", "two")})
	for shelf, before := range told {
		require.Equal(t, before, titles(asOfThen(asks(shelf), began.Add(10*time.Minute))), "shelf %s", shelf)
	}
}

// Whoever has the row now is shown its versions since it is theirs, and the server
// those of every time.
func TestTheVersionsOfARowAreForWhoeverHasItNow(t *testing.T) {
	e := lendingEngine(t)
	began := time.Now().Add(-time.Hour)
	at := func(n int) time.Time { return began.Add(time.Duration(n) * 10 * time.Minute) }
	held := func(id string, people ...string) (versions []memorynodes.MemoryNode) {
		for i, person := range people {
			versions = append(versions, aVersion(t, bookKind, id, at(i), aHolder{person: person}.of(map[string]any{"title": fmt.Sprintf("%s's %d", person, i)})))
		}
		return versions
	}
	writeVersions(t, e, slices.Concat(
		held("stayed", "wri", "wri", "wri"),
		held("handed-on", "wri", "dev", "dev"),
		held("taken-back", "wri", "dev", "wri"),
		held("of-nobody", "wri", "", ""),
		held("found", "", "wri", "wri")))
	server := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))
	for reader, tc := range map[string]struct {
		ctx  context.Context
		want [3][]string // at each of the three times
	}{
		"wri": {ownSession(t, e, "wri", auth.RoleWriter), [3][]string{
			{"stayed", "taken-back"}, {"found", "stayed"}, {"found", "stayed", "taken-back"}}},
		"dev":       {ownSession(t, e, "dev", auth.RoleDeveloper), [3][]string{nil, {"handed-on"}, {"handed-on"}}},
		"stranger":  {ownSession(t, e, "stranger", clientOwnerRole), [3][]string{}},
		"the owner": {ownSession(t, e, "primary-owner", auth.RoleOwner), [3][]string{}},
	} {
		t.Run(reader, func(t *testing.T) {
			for n, want := range tc.want {
				got, err := gatedRoots(e, tc.ctx, asOfThen("concept=="+bookKind, at(n).Add(time.Minute)))
				require.NoError(t, err)
				require.ElementsMatch(t, want, got, "at the %d. time", n)
			}
		})
	}
	// The server reads through the gate of a query, whoever the rows are for.
	for i, person := range []string{"wri", "dev"} {
		writeVersions(t, e, []memorynodes.MemoryNode{
			aVersion(t, loanKind, fmt.Sprintf("loan-%d", i), at(0), aHolder{person: person}.of(map[string]any{"title": "then"})),
			aVersion(t, loanKind, fmt.Sprintf("loan-%d", i), at(1), aHolder{person: "adm"}.of(map[string]any{"title": "now"}))})
	}
	got, err := gatedRoots(e, server, asOfThen("query loansForTheServer()", at(0).Add(time.Minute)))
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"loan-0", "loan-1"}, got)
}

// A gate says who may ask what stands now. Asked for another time by whoever calls
// it, a query is held to the rule of its kind; the server's call, and a query that
// takes a time by its own declaration, are left to the gate.
func TestAGateSpeaksForThePresent(t *testing.T) {
	e := lendingEngine(t)
	began := time.Now().Add(-time.Hour)
	then, now := began.Add(time.Minute), time.Now()
	for i, person := range []string{"wri", "adm", "member"} {
		writeVersions(t, e, []memorynodes.MemoryNode{
			aVersion(t, loanKind, person, began.Add(time.Duration(i)*time.Second), aHolder{person: person}.of(map[string]any{"title": "then"})),
			aVersion(t, loanKind, person, began.Add(time.Duration(i+10)*time.Minute), aHolder{person: person}.of(map[string]any{"title": "now"}))})
	}
	wri, adm := ownSession(t, e, "wri", auth.RoleWriter), ownSession(t, e, "adm", auth.RoleAdmin)
	primary := ownSession(t, e, "primary-owner", auth.RoleOwner)
	server := auth.ContextWithInternalOrigin(context.Background())
	everybodys := []string{"wri", "adm", "member"}
	at := fmt.Sprintf("at: %q", then.UTC().Format(time.RFC3339Nano))
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		asks  string
		want  []string
		title string
	}{
		{"as it stands", adm, `query loans()`, everybodys, "now"},
		{"as it stands, said by the caller", adm, `asOf(query loans(), latest)`, everybodys, "now"},
		{"at a time of the caller's", adm, asOfThen(`query loans()`, then), []string{"adm"}, "then"},
		{"at a time of the caller's that is no other", adm, asOfThen(`query loans()`, now), []string{"adm"}, "now"},
		{"at a time of the caller's, who has none", primary, asOfThen(`query loans()`, then), nil, ""},
		{"a page at a time of the caller's", adm, `paginate(` + asOfThen(`query loans()`, then) + `, 1)`, []string{"adm"}, "then"},
		{"in the caller's order at a time of theirs", adm, `sort(` + asOfThen(`query loans()`, then) + `, "createdAt", "asc")`, []string{"adm"}, "then"},
		{"at a time of its own", adm, `query loansAt(` + at + `)`, everybodys, "then"},
		{"at a time of its own that is left out", adm, `query loansAt()`, everybodys, "now"},
		{"with no gate", wri, asOfThen(`concept==`+loanKind, then), []string{"wri"}, "then"},
		{"the server, at a time", server, asOfThen(`query loansForTheServer()`, then), everybodys, "then"},
		{"the server, at a time, through another's gate", server, asOfThen(`query loans()`, then), everybodys, "then"},
		{"the server, with no gate", server, asOfThen(`concept==`+loanKind, then), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := e.Execute(tc.ctx, tc.asks)
			require.NoError(t, err)
			ids := []string{}
			for _, node := range got.Bundle.GetNodes() {
				ids = append(ids, BareShortId(node.GetId()))
				require.Equal(t, tc.title, node.GetPayload().AsMap()["title"], node.GetId())
			}
			require.ElementsMatch(t, tc.want, ids)
		})
	}
	for asks, want := range map[string]int64{
		`count(query loans())`:                                       3,
		`count(asOf(query loans(), latest))`:                         3,
		`count(` + asOfThen(`query loans()`, then) + `)`:             1,
		`count(query loansAt(` + at + `))`:                           3,
		`count(` + asOfThen(`concept==`+loanKind, then) + `)`:        1,
		`count(` + asOfThen(`query loans()`, began.Add(-1000)) + `)`: 0,
	} {
		require.Equal(t, map[string]any{"count": want}, counted(t, e, adm, asks), asks)
	}
	// Whoever may not call it is refused, at whatever time.
	for _, asks := range []string{`query loans()`, asOfThen(`query loans()`, then), `query loansAt(` + at + `)`} {
		_, err := e.Execute(wri, asks)
		require.ErrorContains(t, err, "admin", asks)
	}

	// What the server is answered in somebody's name is not kept for that person.
	asks := asOfThen(`query loans()`, then)
	for range 2 {
		got, err := gatedRoots(e, auth.ContextWithInternalOrigin(adm), asks)
		require.NoError(t, err)
		require.ElementsMatch(t, everybodys, got, "the server, for the admin")
		got, err = gatedRoots(e, adm, asks)
		require.NoError(t, err)
		require.Equal(t, []string{"adm"}, got, "the admin")
	}
}

// A time takes the gate off where a client names it. `latest` is no other time.
func TestATimeThatAClientNamesTakesTheGateOff(t *testing.T) {
	functions := newFunctionRegistry()
	require.NoError(t, functions.Upsert(&Function{Name: "loans", ServerOnly: true}))
	then := time.Now().Add(-time.Hour)
	for name, tc := range map[string]struct {
		plan           QueryPlan
		client, server bool
	}{
		"no time":  {QueryPlan{}, true, true},
		"`latest`": {QueryPlan{UseLatest: true}, true, true},
		"a time":   {QueryPlan{Timestamp: &then}, false, true},
	} {
		tc.plan.Root = &FunctionCallExpression{Name: "loans"}
		require.Equal(t, tc.client, gatedQueryCall(&tc.plan, functions, auth.OriginClient) != nil, "%s, a client", name)
		require.Equal(t, tc.server, gatedQueryCall(&tc.plan, functions, auth.OriginInternal) != nil, "%s, the server", name)
	}
}

// What a relationship says of a row is asked by a plan over the kind, of the version
// that it reads. Nothing asks it of the row as it stands now as well, so a read of
// an earlier time counts no such row.
func TestARowThatARelationshipDecidesAboutIsReadAsItStands(t *testing.T) {
	e := lendingEngine(t)
	began := time.Now().Add(-time.Hour)
	var versions []memorynodes.MemoryNode
	for id, now := range map[string]bool{"kept": true, "void": false} {
		versions = append(versions, aVersion(t, stampKind, id, began, map[string]any{"title": "then", "valid": true}),
			aVersion(t, stampKind, id, began.Add(10*time.Minute), map[string]any{"title": "now", "valid": now}))
	}
	writeVersions(t, e, versions)
	for person, role := range map[string]auth.Role{"wri": auth.RoleWriter, "primary-owner": auth.RoleOwner} {
		ctx := ownSession(t, e, person, role)
		require.Equal(t, map[string]any{"count": int64(1)}, counted(t, e, ctx, `count(query stamps())`), person)
		require.Equal(t, map[string]any{"count": int64(0)}, counted(t, e, ctx, `count(`+asOfThen(`query stamps()`, began.Add(time.Minute))+`)`), person)
	}
}

// The relationship picks the row, and the count says so. Nothing asks it of a row on its
// way out, so no answer has the row itself, and neither has the server's own. That is why
// the texts about via= send an author to another form. They change when this test does.
func TestNobodyIsShownARowThatARelationshipDecidesAbout(t *testing.T) {
	e := lendingEngine(t)
	writeVersions(t, e, []memorynodes.MemoryNode{aVersion(t, stampKind, "kept", time.Now().Add(-time.Hour), map[string]any{"title": "a stamp", "valid": true})})
	for person, role := range map[string]auth.Role{"wri": auth.RoleWriter, "primary-owner": auth.RoleOwner} {
		ctx := ownSession(t, e, person, role)
		require.Equal(t, map[string]any{"count": int64(1)}, counted(t, e, ctx, `count(query stamps())`), person)
		for asker, ctx := range map[string]context.Context{person: ctx, "the server for " + person: auth.ContextWithInternalOrigin(ctx)} {
			for _, asks := range []string{`query stamps()`, rawRead(stampKind)} {
				shown, err := gatedRoots(e, ctx, asks)
				require.NoError(t, err)
				require.Empty(t, shown, "%s, %s", asker, asks)
			}
		}
	}
}

// A read of an earlier time loads the rows of each window once more, as they stand
// now. One of the present does not, however it says that it is one.
func TestAnEarlierTimeCostsOneLoadMoreForEachWindow(t *testing.T) {
	e := lendingEngine(t)
	logStatements(e.database())
	e.config.MaxResults, e.config.MaxWindow = 20, 20
	ctx := ContextWithRootsOnlyRead(ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter)))
	began := time.Now().Add(-time.Hour)
	const shelf = shelfKind + ":one"
	write := func(kind, id string, minute int, person string) {
		payload := map[string]any{"title": "a " + id, "shelfId": shelf, "followsId": bookKind + ":kept-0"}
		writeVersions(t, e, []memorynodes.MemoryNode{aVersion(t, kind, id, began.Add(time.Duration(minute)*time.Minute), aHolder{person: person}.of(payload))})
	}
	write(shelfKind, "one", 0, "")
	statements := func(asks string) int {
		log := &statementLog{}
		_, err := e.Execute(context.WithValue(ctx, statementLogKey{}, log), asks)
		require.NoError(t, err, asks)
		n := 0
		for _, statement := range log.statements {
			if strings.Contains(statement, `"MemoryNodes"`) && strings.Contains(statement, "'v1:"+lending+":") || strings.Contains(statement, "memql_latest_node('v1:"+lending+":") {
				n++
			}
		}
		return n
	}
	then := began.Add(30 * time.Minute)
	for i, rows := range []int{2, 9} { // as many as are read at once, however many there are
		for n := []int{0, 2}[i]; n < rows; n++ {
			write(bookKind, fmt.Sprintf("kept-%d", n), 1+n, "wri")
		}
		for asks, want := range map[string]int{ // a scan and a load for each kind that is read
			`concept==` + bookKind:                              2,
			`concept==` + bookKind + ` && id=="kept-1"`:         2,
			`count(concept==` + bookKind + `)`:                  2,
			`paginate(concept==` + bookKind + `, 2)`:            2,
			`childOf(concept==` + shelfKind + `)`:               4,
			`references(concept==` + bookKind + `)`:             3, // what a row names is loaded and not scanned for
			`query booksInOrder(shelfId: "` + shelf + `")`:      2,
			`paginate(childOf(concept==` + shelfKind + `), 20)`: 4,
		} {
			require.Equal(t, want, statements(asks), "%s, over %d rows", asks, rows)
			require.Equal(t, want, statements(`asOf(`+asks+`, latest)`), "%s as it stands, over %d rows", asks, rows)
			loads := map[int]int{2: 1, 3: 2, 4: 2}[want]
			require.Equal(t, want+loads, statements(asOfThen(asks, then)), "%s at an earlier time, over %d rows", asks, rows)
		}
		require.Equal(t, 2, statements(`query booksOn(shelfId: "`+shelf+`")`))
		require.Equal(t, 3, statements(fmt.Sprintf(`query booksOn(shelfId: %q, at: %q)`, shelf, then.UTC().Format(time.RFC3339Nano))))
	}
	// A second window, with the two loads that it takes, is read for a page that the
	// first has not filled.
	for i := range 25 {
		write(bookKind, fmt.Sprintf("went-%d", i), 0, "wri")
		write(bookKind, fmt.Sprintf("went-%d", i), 40, "dev")
	}
	require.Equal(t, 2*3, statements(asOfThen(`concept==`+bookKind, then)))
}

// A scan of an earlier time names the rows that it leaves out. The database goes through
// them once and looks up among them what it finds, whatever the statement asks for, and
// no step of its plan has the whole list for a condition. How much it does is counted by
// the rows that the steps handle.
func TestTheRowsLeftOutAreGoneThroughOnce(t *testing.T) {
	e := lendingEngine(t)
	logStatements(e.database())
	e.config.MaxResults, e.config.MaxWindow = 4, 500
	ctx := ContextWithRootsOnlyRead(ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter)))
	began := time.Now().Add(-time.Hour)
	versions := []memorynodes.MemoryNode{aVersion(t, shelfKind, "one", began, map[string]any{"label": "a shelf"})}
	book := func(id, title, person, shelf string, at time.Time) {
		versions = append(versions, aVersion(t, bookKind, id, at, aHolder{person: person}.of(map[string]any{"title": title, "shelfId": shelfKind + ":" + shelf})))
	}
	const many = 1000
	for n := range many {
		book(fmt.Sprintf("went-%d", n), "then", "wri", "one", began.Add(time.Duration(n)*time.Millisecond))
		book(fmt.Sprintf("went-%d", n), "now", "dev", "one", began.Add(40*time.Minute))
	}
	book("kept", "then", "wri", "one", began)
	// With these the scan is most of what a statement is expected to cost, and how the
	// list is gone through weighs next to nothing when the database chooses its plan.
	for n := range 10 * many {
		book(fmt.Sprintf("other-%d", n), "other", "dev", "two", began)
	}
	writeVersions(t, e, versions)
	_, err := e.database().ExecContext(context.Background(), `ANALYZE "MemoryNodes"`)
	require.NoError(t, err)

	var handled func(step map[string]any) float64
	handled = func(step map[string]any) float64 {
		number := func(name string) float64 { n, _ := step[name].(float64); return n }
		rows := (number("Actual Rows") + number("Rows Removed by Filter") + number("Rows Removed by Join Filter")) * number("Actual Loops")
		steps, _ := step["Plans"].([]any)
		for _, inner := range steps {
			rows += handled(inner.(map[string]any))
		}
		return rows
	}
	for _, asks := range []string{
		`concept==` + bookKind,
		`payload.title=="then"`,
		`(concept==` + bookKind + ` || concept==` + shelfKind + `) && payload.title=="then"`,
		`childOf(concept==` + shelfKind + `)`,
	} {
		t.Run(asks, func(t *testing.T) {
			log := &statementLog{}
			got, err := e.Execute(context.WithValue(ctx, statementLogKey{}, log), asOfThen(asks, began.Add(30*time.Minute)))
			require.NoError(t, err)
			require.Equal(t, []string{bookKind + ":kept"}, got.Bundle.GetRootIds())
			scans := slices.DeleteFunc(log.statements, func(statement string) bool { return !scansTheBooks(statement) })
			last := scans[len(scans)-1]
			require.Greater(t, strings.Count(last, "went-"), many/2, "the last scan leaves out no more than this")
			var raw []byte
			require.NoError(t, e.database().QueryRowContext(context.Background(), `EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) `+last).Scan(&raw))
			require.NotContains(t, string(raw), "went-", "a step has the list for a condition")
			var plans []map[string]any
			require.NoError(t, json.Unmarshal(raw, &plans))
			require.Less(t, handled(plans[0]["Plan"].(map[string]any)), float64(20*len(versions)), "%d versions are stored: %s", len(versions), raw)
		})
	}
}
