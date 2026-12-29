package memql

import (
	"context"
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

// WHAT A STATEMENT ASKS FOR IS ABOUT ITS OWN ROWS: the place that they go on from,
// their order, how many there are. What is read on the way to them is another read, that
// of a builtin or a logic, that of the rows a relation starts from, that of a rule. It
// finds what it finds when nothing is asked for.

const (
	kiosk     = "kiosk"
	standKind = "v1:" + kiosk + ":stand"
	paperKind = "v1:" + kiosk + ":paper"
	passKind  = "v1:" + kiosk + ":pass"
)

var kioskFiles = fstest.MapFS{
	"concepts.memql": {Data: []byte(`/// A stand, which everybody who is signed in reads.
@rowAuthz(public, requiresIdentity, reason="It says where a paper lies.")
@serverWritten
@belongsTo(cluster)
concept stand {
  label  string

  @relationship(type="parent", field="standId", target=paper, direction="incoming")
  @relationship(type="parent", field="admitsAt", target=pass, direction="incoming")
}

/// A paper, for whoever has it.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept paper {
  title        string
  ownerUserId  string
  standId      string

  @relationship(type="parent", field="standId", target=stand, direction="outgoing")
}

/// A pass, for whoever its stand is there for.
@rowAuthz(via="atAStand")
@serverWritten
@belongsTo(cluster)
concept pass {
  title     string
  admitsAt  string

  @relationship(type="parent", field="admitsAt", target=stand, direction="outgoing")
}
`)},
	"specs.memql": {Data: []byte(`use kiosk.concepts.{ paper, pass }

/// The pass is one of a stand that has a name.
spec pass atAStand = row => childOf(stand => stand.label != "")

/// The paper lies at a stand that has a name.
spec paper lies = row => childOf(stand => stand.label != "")
`)},
	"queries.memql": {Data: []byte(`use kiosk.concepts.{ paper, pass }

/// The papers at a stand, the oldest first.
query paper papersAt {
  args {
    standId  string!
  }
  filter  row => row.standId == args.standId
  sort    "row.createdAt", "asc"
}

/// The papers that lie at a stand.
query paper papersThatLie {
  filter  row => row.title != "" && lies(row)
}

/// The passes.
query pass passes {
  filter  row => row.title != ""
}
`)},
	"builtins.memql": {Data: []byte(`/// Look what is at the kiosk.
@executor("integration.kiosk.look")
@args(profile="object")
builtin look {
}
`)},
	"logic.memql": {Data: []byte(`use kiosk.queries.{ papersThatLie }

/// Look what is at the kiosk, one thing after the other.
logic lookAround {
  papers := query papersThatLie()
  return papers
}
`)},
}

// aKiosk is an engine with that program, five stands with a paper and a pass each, and
// somebody who looks for themselves what is there: the handler of the builtin, and what
// runs the logic.
type aKiosk struct {
	*MemQLEngine
	began time.Time
	found []string
}

func kioskEngine(t *testing.T) (*aKiosk, context.Context) {
	t.Helper()
	mountFixtureDomain(t, kiosk, kioskFiles)
	k := &aKiosk{MemQLEngine: boundaryCast(t), began: time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)}
	seedPrincipal(t, k.MemQLEngine, "wri", auth.RoleWriter)
	var versions []memorynodes.MemoryNode
	for i := range 5 {
		at := k.began.Add(time.Duration(i) * time.Minute)
		stand := fmt.Sprintf("%s:%d", standKind, i)
		versions = append(versions,
			aVersion(t, standKind, fmt.Sprint(i), at, map[string]any{"label": "a stand"}),
			aVersion(t, paperKind, fmt.Sprint(i), at, aHolder{person: "wri"}.of(map[string]any{"title": "a paper", "standId": stand})),
			aVersion(t, passKind, fmt.Sprint(i), at, map[string]any{"title": "a pass", "admitsAt": stand}))
	}
	writeVersions(t, k.MemQLEngine, versions)
	require.NoError(t, k.initBuiltinExecutorHandlers())
	k.builtinExecutorHandlers["integration.kiosk.look"] = func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
		k.look(ctx)
		return nil, nil
	}
	k.SetLogicRunner(k)
	return k, ContextWithFreshRead(ownSession(t, k.MemQLEngine, "wri", auth.RoleWriter))
}

func (k *aKiosk) RunLogicBody(ctx context.Context, _ string, _ []map[string]any, _ map[string]any) (any, error) {
	k.look(ctx)
	return true, nil
}

// look asks what is there in every way that a read finds its rows by, and keeps what it
// is told.
func (k *aKiosk) look(ctx context.Context) {
	for _, statement := range []string{
		"concept==" + standKind,
		`id=="` + standKind + `:0"`,
		`query papersAt(standId: "` + standKind + `:0")`,
		"childOf(concept==" + standKind + ")",
		"paginate(concept==" + paperKind + ", 3)",
		"count(concept==" + paperKind + ")",
	} {
		got, err := k.Execute(ctx, statement)
		if err != nil {
			k.found = append(k.found, fmt.Sprintf("%s: %v", statement, err))
			continue
		}
		number, _ := got.OutputPayload().(map[string]any)
		k.found = append(k.found, fmt.Sprintf("%s: %v %v", statement, got.Bundle.GetRootIds(), number))
	}
}

// placesIn are cursors that a statement takes: none, one at the beginning of time, behind
// which nothing is left where the newest come first, and one among its rows.
func (k *aKiosk) placesIn(t *testing.T, statement string) map[string]string {
	t.Helper()
	sorter, err := compileSortFields(mustPlan(t, k.MemQLEngine, statement).Sort)
	require.NoError(t, err)
	if sorter.needsIntrinsicValueKeyset() {
		require.NoError(t, sorter.enablePayloadKeyset(nil))
	}
	places := map[string]string{"no cursor": ""}
	for name, at := range map[string]time.Time{"a cursor at the beginning": time.Unix(1, 0), "a cursor among the rows": k.began.Add(150 * time.Second)} {
		places[name], err = encodePageCursor(memorynodes.MemoryNode{ID: standKind + ":x", Concept: standKind, Type: memorynodes.NodeTypeObject, CreatedBy: "test-fixture", CreatedAt: at}, sorter)
		require.NoError(t, err)
	}
	return places
}

// However a statement is asked, what a builtin or a logic looks up in it is what it
// finds by itself.
func TestWhatIsLookedUpInAStatementIsFoundWhateverIsAskedOfIt(t *testing.T) {
	k, ctx := kioskEngine(t)
	k.look(ctx)
	byItself := k.found
	require.Contains(t, byItself[0], standKind+":0")
	require.Contains(t, byItself[len(byItself)-1], "count:5")

	statements := []string{"builtin look()", "logic lookAround()", "ids(builtin look())", "childOf(builtin look())", "paginate(concept==" + standKind + " && builtin look(), 2)"}
	for _, asked := range []string{
		"paginate(%s, 2)",
		`sort(paginate(%s, 2), "createdAt", "asc")`,
		`sort(paginate(%s, 2), "createdBy", "asc")`,
		`refine(paginate(%s, 2), row => row.label == "another")`,
		fmt.Sprintf("asOf(%%s, %q)", k.began.Add(-time.Minute).Format(time.RFC3339Nano)),
		"withDepth(%s, 3)",
		"count(%s)",
	} {
		statements = append(statements, fmt.Sprintf(asked, "builtin look() || concept=="+standKind))
	}
	for _, statement := range statements {
		for place, cursor := range k.placesIn(t, statement) {
			k.found = nil
			_, err := k.Execute(ContextWithCursor(ctx, cursor), statement)
			require.NoError(t, err, "%s, with %s", statement, place)
			require.Equal(t, byItself, k.found, "%s, with %s", statement, place)
		}
	}

	// And a count of the statement's rows is as sure as it is without what was looked up.
	require.Equal(t, map[string]any{"count": int64(5)}, counted(t, k.MemQLEngine, ctx, "count(builtin look() || concept=="+standKind+")"))
}

// A cursor is a place among the rows that one read finds. A statement whose rows are put
// together from several has none: what a relation starts from, each half of a condition
// and what a rule goes by are read from the front.
func TestACursorIsAPlaceAmongTheRowsOfOneRead(t *testing.T) {
	k, ctx := kioskEngine(t)
	for _, statement := range []string{
		"paginate(childOf(concept==" + standKind + "), 2)",
		"paginate(childOf(concept==" + standKind + ") && concept==" + paperKind + ", 2)",
		"paginate(concept==" + paperKind + " && childOf(concept==" + standKind + "), 2)",
		"paginate(concept==" + standKind + " || childOf(concept==" + standKind + "), 3)",
		"paginate(ids(parentOf(concept==" + paperKind + ")), 2)",
		"paginate(query papersThatLie(), 2)",
		"count(query papersThatLie())",
		"count(childOf(concept==" + standKind + "))",
		"count(query passes())",
	} {
		var first string
		places := k.placesIn(t, statement)
		for _, place := range []string{"no cursor", "a cursor at the beginning", "a cursor among the rows"} {
			words, _ := said(t, k.MemQLEngine, ctx, statement, places[place])
			if place == "no cursor" {
				first = words
				require.Regexp(t, `:4"|number_value:5`, words, "%s finds nothing", statement)
			}
			require.Equal(t, first, words, "%s, with %s", statement, place)
		}
	}

	// ids() hands on the rows of its condition, so they are the rows of one read.
	var walked []string
	for cursor := ""; ; {
		got, err := k.Execute(ContextWithCursor(ctx, cursor), "paginate(ids(concept=="+standKind+"), 2)")
		require.NoError(t, err)
		walked = append(walked, got.Bundle.GetRootIds()...)
		if cursor = got.Meta.Cursor; cursor == "" || len(walked) > 5 {
			break
		}
	}
	require.Equal(t, []string{standKind + ":4", standKind + ":3", standKind + ":2", standKind + ":1", standKind + ":0"}, walked)

	// Nor is the order of what a relation leads to one of where it starts. Who made a
	// stand is for whoever may read people, and nobody asks for that here.
	got, err := k.Execute(ctx, "sort(paginate(childOf(concept=="+standKind+`), 2), "createdBy", "asc")`)
	require.NoError(t, err)
	require.Equal(t, []string{paperKind + ":4", paperKind + ":3"}, got.Bundle.GetRootIds())
}

// The rights that a list is read by are looked up while it is read, on every page anew.
// Whoever reads and whatever a kind says of its readers, the pages hold together what one
// page holds that is large enough.
func TestEveryPageOfAListIsReadByTheSameRights(t *testing.T) {
	authtest.RolesDecide(t)
	mountEveryRule(t)
	e := boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	readers := everyReader(t, e)
	roles, err := e.loadRbacCatalog(context.Background())
	require.NoError(t, err)
	e.rbacCatalog.Store(roles)

	kinds := slices.DeleteFunc(e.knownKinds(), func(kind string) bool { return !strings.HasPrefix(kind, "v1:"+everyRuleDomain+":") })
	require.Len(t, kinds, len(everyRule)+2)
	began, at := time.Now().Add(-time.Hour), 0
	var versions []memorynodes.MemoryNode
	for _, kind := range kinds {
		add := func(id string, holder aHolder) {
			at++
			versions = append(versions, aVersion(t, kind, id, began.Add(time.Duration(at)*time.Second), holder.of(map[string]any{})))
		}
		for _, account := range []string{"self", "client", ""} {
			for _, person := range []string{"primary-owner", "dev", "wri", "client-owner", ""} {
				add(fmt.Sprintf("of-%s-in-%s", person, account), aHolder{person, account})
			}
		}
		for _, person := range []string{"dev", "wri", "member"} { // rows that are the person
			add(person, aHolder{})
		}
	}
	writeVersions(t, e, versions)

	// A request of its own, which has looked nothing up yet.
	request := func(reader aReader) context.Context {
		ctx, _ := auth.ContextWithReadFailures(ContextWithFreshRead(reader.ctx))
		ctx = context.WithValue(ctx, rankScopeMemoKey{}, &rankScopeMemo{engine: e})
		return context.WithValue(ctx, accountScopeMemoKey{}, &accountScopeMemo{engine: e})
	}
	readOn := map[string]bool{} // the kinds of which somebody read more than one page
	for _, reader := range readers {
		t.Run(reader.name, func(t *testing.T) {
			for _, kind := range kinds {
				read := func(cursor string, rows int) ([]string, string) {
					got, err := e.Execute(ContextWithCursor(request(reader), cursor), fmt.Sprintf("paginate(%s, %d)", rawRead(kind), rows))
					require.NoError(t, err)
					return got.Bundle.GetRootIds(), got.Meta.Cursor
				}
				whole, _ := read("", 100)
				page := max(2, len(whole)/2+1)
				pages, cursor := read("", page)
				if cursor != "" {
					// A count looks the rights up no sooner than the rows, so with a place among them.
					rest := counted(t, e, ContextWithCursor(request(reader), cursor), "count("+rawRead(kind)+")")
					require.EqualValues(t, len(whole)-len(pages), rest["count"], kind)
				}
				for cursor != "" {
					require.LessOrEqual(t, len(pages), len(whole), "%s has no last page", kind)
					var more []string
					more, cursor = read(cursor, page)
					pages, readOn[kind] = append(pages, more...), readOn[kind] || len(more) > 0
				}
				require.Equal(t, whole, pages, kind)
			}
		})
	}
	for _, says := range everyRule {
		switch says {
		case `@rowAuthz(gatedQueries)`, `@rowAuthz(via="everyruleReaders")`, `@rowAuthz(owner="id")`:
			continue // a statement of somebody's own finds none of its rows, or the one that is them
		}
		require.True(t, readOn[ruleKind(says)], "nobody read a second page of a kind that says %q", says)
	}
}
