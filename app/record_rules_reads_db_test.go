package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/memql/rowauthztest"
)

// WHO READS A RECORD, ASKED OF EVERY KIND THERE IS.
//
// The kinds, their queries and who may call one are read from the node's own
// registry, so a kind or a query declared tomorrow is asked without anybody
// adding it here. A person of each role asks for rows of each kind in every form
// a client's own statement has, and with every query there is, over both of the
// node's routes. What a person is shown has to be what the declarations say, and of
// the rows that a kind leaves to its queries, what the list of these queries says
// (rowauthztest): whose rows each shows, and which fields.

// aForm is one form of a client's own statement about some rows of a kind.
type aForm struct {
	name string
	// says has {rows} for the rows asked about, and {those} for the condition
	// alone that finds them.
	says string
	// about is what its answer is about: the rows, their ids alone, how many they
	// are, or, for a form that follows a relationship, the rows they lead to.
	about string
}

const (
	theRows   = "the rows"
	theMakers = "the rows, by who made them"
	theIds    = "their ids"
	theNumber = "how many"
)

var forms = []aForm{
	{"a filter", `{rows}`, theRows},
	{"a filter that names no kind", `{those}`, theRows},
	{"a page in order", `sort(paginate({rows}, 500), "createdAt", "asc")`, theRows},
	{"with what they refer to", `withDepth({rows}, 3)`, theRows},
	{"as they are now", `asOf({rows}, latest)`, theRows},
	{"as they were at a time", `asOf({rows}, "` + laterOn + `")`, theRows},
	{"a page, refined", `refine(paginate({rows}, 500), row => row.id != "")`, theRows},
	{"in the order of their makers", `sort(paginate({rows}, 500), "createdBy", "asc")`, theMakers},
	{"by who did not make them, naming no kind", `({those}) && createdBy!="nobody"`, theMakers},
	{"ids", `ids({rows})`, theIds},
	{"counted", `count({rows})`, theNumber},
	{"parentOf", `parentOf({rows})`, "parent outgoing"},
	{"childOf", `childOf({rows})`, "parent incoming"},
	{"aliasOf", `aliasOf({rows})`, "alias"},
	{"equals", `equals({rows})`, "equals"},
	{"references", `references({rows})`, "references"},
	{"contains", `contains({rows})`, "contains outgoing"},
	{"owns", `owns({rows})`, "owns"},
	{"createdBy", `createdBy({rows})`, "createdBy"},
}

// around are the directives a client may put around a query. Of each query the
// askers take one each, in turn.
var around = []string{
	`withDepth(%s, 3)`, `count(%s)`, `sort(%s, "createdAt", "asc")`, `asOf(%s, latest)`,
	`refine(paginate(%s, 50), row => row.id != "")`,
}

// whatOneSignsInWith is a field that holds the digest of a token, a code or a
// key: something that finds the row it belongs to.
var whatOneSignsInWith = regexp.MustCompile(`(?i)(token|code|key|binding)hash$`)

func TestARecordIsReadByWhomItsKindNames(t *testing.T) {
	aRecordIsReadByWhomItsKindNames(t, ownedByOne)
}

func aRecordIsReadByWhomItsKindNames(t *testing.T, apart bool) {
	r := newRecordRulesOf(t, apart)
	r.takeStock(t)
	saw := newTally() // what showed somebody something
	for _, c := range r.kinds {
		t.Run(c.Name, func(t *testing.T) {
			var all []*madeRow
			for _, row := range r.held {
				if row.kind == c {
					all = append(all, row)
				}
			}
			require.Less(t, len(all), 500, "one page does not hold them")
			some := r.samples(c)
			r.everybody(func(p *rulePerson) {
				whole := fmt.Sprintf(`sort(paginate(concept==%s, 500), "createdAt", "asc")`, c.Name)
				for _, fields := range r.judge(t, p, "the whole kind", nil, r.ask(t, p, whole), all) {
					if fields[itsMaker] {
						saw.note("who made a row of " + c.Name)
					}
				}
				if r.anotherAsks(p, c) {
					return // the whole kind is what they ask for
				}
				for _, form := range forms {
					if r.judgeForm(t, p, form, r.ask(t, p, form.over(c.Name, some)), some) {
						saw.note(form.name)
					}
				}
				for _, theirs := range []bool{true, false} {
					at := slices.IndexFunc(some, func(row *madeRow) bool { return row.word != "" && r.reads(p, row) == theirs })
					if at < 0 {
						continue
					}
					search := fmt.Sprintf("builtin conceptRowsSearch(conceptId: %q, search: %q)", c.Name, some[at].word+".")
					if len(r.judge(t, p, "a search", nil, r.ask(t, p, search), some[at:at+1])) > 0 {
						saw.note("a search")
					}
				}
			})
			for i, fn := range r.queriesOf(c) {
				r.askedWith(t, fn, i, some, saw)
			}
		})
	}
	t.Run("rows of every kind in one statement", func(t *testing.T) {
		var some []*madeRow
		for _, c := range r.kinds {
			some = append(some, r.samples(c)...)
		}
		r.everybody(func(p *rulePerson) {
			for part := range slices.Chunk(some, 40) {
				r.judge(t, p, "a filter over every kind", nil, r.ask(t, p, forms[1].over("", part)), part)
			}
		})
	})

	// The other side: what was asked was asked in a way that works, so none of
	// the rows above is missing because nobody could have been shown it.
	saw.want(t, "a search")
	for _, form := range forms {
		if !form.leadsOn() || r.leads(form) {
			saw.want(t, form.name)
		}
	}
	for _, c := range r.kinds {
		// A person is their own row, and nobody who asks is one of those made here.
		if c.RowAuthz.Tier != langparser.RowAuthzGatedQueries && c.RowAuthz.Owner != langparser.RowAuthzSelfOwnedField {
			saw.want(t, "who made a row of "+c.Name)
		}
	}
	for name := range rowauthztest.Reads {
		saw.want(t, name+" was asked")
	}
	for _, fn := range r.calls {
		if fn.FunctionKind != "query" {
			continue
		}
		name := callName(fn)
		if saw.want(t, name+" was asked"); fn.ServerOnly {
			continue
		}
		if _, listed := rowauthztest.Reads[name]; !listed && r.leftToItsGate(fn) {
			t.Errorf("%s shows somebody the rows of others and is not in rowauthztest.Reads", name)
		}
		if !gated(fn) {
			saw.want(t, name)
			continue
		}
		for _, p := range r.askers {
			if r.mayCall(p, fn) {
				saw.want(t, name+" as the "+p.who())
			}
		}
	}
	// And a personal field that no query of its kind showed was looked for in vain.
	for _, c := range r.kinds {
		for _, field := range c.PIIFields() {
			if c.RowAuthz.AdmitsGatedQueries() {
				saw.want(t, aPersonal(c, field))
			}
		}
	}
}

// aPersonal names a field of somebody else's row that is marked @pii.
func aPersonal(c *concept.Concept, field string) string {
	return "somebody else's " + field + " of " + c.Name
}

// askedWith has everybody ask with a query, the at-th of its kind. Whoever may
// not call it is refused for a rule, however it is called. The others ask for
// every sample row, and for more until the query shows them one. A query that
// the kind leaves its rows to is there to show somebody else's, so one's own is
// not enough of it. One that is about a person or a row shows what the call names
// and nothing else, and one that finds a row by its id finds nobody anything
// without an id, the server included. Then each asks what showed somebody else
// something, so that whoever is shown nothing was asked about a row that the query
// does find.
func (r *recordRules) askedWith(t *testing.T, fn *memqlengine.Function, at int, some []*madeRow, saw *tally) {
	t.Helper()
	name := callName(fn)
	saw.note(name + " was asked")
	// What each has asked, with the row it was about where it showed something.
	asked := map[*rulePerson]map[string]*madeRow{}
	for _, p := range r.askers {
		asked[p] = map[string]*madeRow{}
	}
	ask := func(p *rulePerson, about *madeRow) bool {
		statement := callFor(fn, about)
		if _, again := asked[p][statement]; again {
			return false
		}
		asked[p][statement] = nil
		got := r.ask(t, p, statement)
		shown := r.judge(t, p, name, fn, got, nil)
		showsWhatItAsksFor(t, p, fn, about, got, shown)
		if len(shown) == 0 && aCount(got) == 0 {
			return false
		}
		asked[p][statement] = about
		if !r.leftToItsGate(fn) || aCount(got) > 0 {
			return true
		}
		others := false
		for row, fields := range shown {
			if row.kind.Name != fn.BoundConcept || row.whose == p.user {
				continue
			}
			others = true
			for field := range fields {
				saw.note(aPersonal(row.kind, field))
			}
		}
		return others
	}
	r.everybody(func(p *rulePerson) {
		if !r.mayCall(p, fn) {
			got := r.ask(t, p, callFor(fn, some[0]))
			assert.True(t, namesARule(got.refused), "%s, as the %s over %s: %s was not refused for a rule: %s%s", name, p.who(), got.route, got.statement, got.text, got.refused)
			return
		}
		about, showed := some[0], false
		for i, row := range r.inTurn(p, fn, some) {
			if i >= len(some) && showed || i >= len(some)+24 && !gated(fn) {
				break // a query with no gate may be for somebody else alone
			}
			if ask(p, row) {
				about, showed = row, true
			}
		}
		if showed {
			saw.note(name)
			saw.note(name + " as the " + p.who())
		}
		for _, statement := range withoutAnId(fn, about) {
			got := r.ask(t, p, statement)
			assert.True(t, len(r.shown(t, got, fn)) == 0 && aCount(got) == 0, "%s, as the %s over %s: %s: without an id it finds nothing: %.300s", name, p.who(), got.route, got.statement, got.text)
		}
	})
	for _, statement := range withoutAnId(fn, some[0]) {
		got, err := r.app.engine.Execute(auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test")), statement)
		if err == nil { // else it is refused, which finds nothing either
			assert.Empty(t, got.Bundle.GetNodes(), "%s, as the server: %s: without an id it finds nothing", name, statement)
		}
	}
	rows := map[string]*madeRow{} // that a statement was about and showed something for
	for _, statements := range asked {
		for statement, about := range statements {
			if about != nil {
				rows[statement] = about
			}
		}
	}
	found := slices.Sorted(maps.Keys(rows))
	r.everybody(func(p *rulePerson) {
		about := some[0]
		if len(found) > 0 {
			about = rows[found[0]]
		}
		wrapped := fmt.Sprintf(around[(at+slices.Index(r.askers, p))%len(around)], callFor(fn, about))
		if !r.mayCall(p, fn) {
			// Refused for the rule, or as a statement where the query has such
			// a directive of its own.
			got := r.ask(t, p, wrapped)
			assert.NotEmpty(t, got.refused, "%s, as the %s over %s: %s: %s", name, p.who(), got.route, got.statement, got.text)
			return
		}
		for _, statement := range found {
			ask(p, rows[statement])
		}
		if len(found) > 0 && !slices.ContainsFunc(found, func(statement string) bool { return !r.closed(p, rows[statement]) }) {
			saw.note(name + " as the " + p.who()) // all that it finds is the organization's, and none of it theirs to see
		}
		got := r.ask(t, p, wrapped)
		shown := r.judge(t, p, name+", called with more around it", fn, got, nil)
		if r.leftToItsGate(fn) {
			showsWhatItAsksFor(t, p, fn, about, got, shown)
		}
	})
}

// showsWhatItAsksFor holds the rows in the answer to a call that asks for a row to
// those that such a call is about.
func showsWhatItAsksFor(t *testing.T, p *rulePerson, fn *memqlengine.Function, about *madeRow, got asked, shown map[*madeRow]map[string]bool) {
	t.Helper()
	var others []string
	for row := range shown {
		if !isAskedFor(fn, askingFor(fn, about), row) {
			others = append(others, row.id)
		}
	}
	slices.Sort(others)
	assert.Empty(t, others, "%s, as the %s over %s: %s shows rows that it does not ask for", callName(fn), p.who(), got.route, got.statement)
}

// inTurn is the sample rows, then the others that the query may show the
// person, their own first.
func (r *recordRules) inTurn(p *rulePerson, fn *memqlengine.Function, some []*madeRow) []*madeRow {
	out := slices.Clone(some)
	for _, own := range []bool{true, false} {
		for _, row := range r.rows[fn.BoundConcept] {
			if (row.whose == p.user) == own && (r.reads(p, row) || r.leftToItsGate(fn)) {
				out = append(out, row)
			}
		}
	}
	return out
}

// aCount is the number a counting statement answers with, 0 for an answer that
// is none.
func aCount(got asked) float64 {
	if len(got.rows) != 1 {
		return 0
	}
	n, _ := got.rows[0]["count"].(float64)
	return n
}

// queriesOf are the queries over a kind.
func (r *recordRules) queriesOf(c *concept.Concept) []*memqlengine.Function {
	var out []*memqlengine.Function
	for _, fn := range r.calls {
		if fn.FunctionKind == "query" && fn.BoundConcept == c.Name {
			out = append(out, fn)
		}
	}
	return out
}

// leadsOn says whether the form asks for what the rows refer to.
func (f aForm) leadsOn() bool {
	return !slices.Contains([]string{theRows, theMakers, theIds, theNumber}, f.about)
}

// follows says whether the kind has a relationship that the form follows.
func (f aForm) follows(c *concept.Concept) bool {
	sort, direction, _ := strings.Cut(f.about, " ")
	return slices.ContainsFunc(c.Relationships, func(rel concept.RelationshipDefinition) bool {
		return rel.Type == sort && strings.HasPrefix(rel.Direction, direction)
	})
}

// leads says whether some kind has a relationship that the form follows.
func (r *recordRules) leads(form aForm) bool {
	return slices.ContainsFunc(r.kinds, form.follows)
}

// tally is what happened at least once, noted by many at the same time.
type tally struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newTally() *tally { return &tally{seen: map[string]bool{}} }

// note notes it, and says whether nobody had before.
func (y *tally) note(what string) (first bool) {
	y.mu.Lock()
	defer y.mu.Unlock()
	first = !y.seen[what]
	y.seen[what] = true
	return first
}

func (y *tally) want(t *testing.T, what string) {
	t.Helper()
	assert.True(t, y.seen[what], "%s: nobody was shown anything", what)
}

// everybody lets the askers ask at the same time.
func (r *recordRules) everybody(asks func(p *rulePerson)) { together(r.askers, asks) }

func together(people []*rulePerson, ask func(p *rulePerson)) {
	var all sync.WaitGroup
	for _, p := range people {
		all.Go(func() { ask(p) })
	}
	all.Wait()
}

// asked is an answer with the statement it is to.
type asked struct {
	ruleAnswer
	statement string
}

// ask puts a statement to the node, over one route and the other in turn.
func (r *recordRules) ask(t *testing.T, p *rulePerson, statement string) asked {
	t.Helper()
	p.turn++
	if p.turn%2 == 0 {
		return asked{p.overHTTP(t, statement), statement}
	}
	return asked{p.overTheStream(t, statement), statement}
}

// over is the form's statement about these rows of a kind.
func (f aForm) over(kind string, rows []*madeRow) string {
	those := make([]string, len(rows))
	for i, row := range rows {
		those[i] = fmt.Sprintf("id==%q", row.id)
	}
	condition := strings.Join(those, " || ")
	return strings.NewReplacer("{rows}", fmt.Sprintf("concept==%s && (%s)", kind, condition), "{those}", condition).Replace(f.says)
}

// judgeForm holds a form's answer against the declarations, and says whether it
// showed anything.
func (r *recordRules) judgeForm(t *testing.T, p *rulePerson, form aForm, got asked, some []*madeRow) bool {
	t.Helper()
	switch form.about {
	case theRows:
		return len(r.judge(t, p, form.name, nil, got, some)) > 0
	case theMakers:
		told := func(row *madeRow) bool { return r.toldWhoMade(p, row) }
		shown := r.judge(t, p, form.name, nil, got, slices.DeleteFunc(slices.Clone(some), func(row *madeRow) bool { return !told(row) }))
		for row := range shown {
			assert.True(t, told(row), "%s: the %s, who is not told who made %s, found it by that over %s: %s", form.name, p.who(), row.id, got.route, got.statement)
		}
		return len(shown) > 0
	case theNumber:
		want := 0
		for _, row := range some {
			if r.reads(p, row) {
				want++
			}
		}
		assert.EqualValues(t, want, aCount(got), "%s, as the %s over %s: %s: %s%s", form.name, p.who(), got.route, got.statement, got.text, got.refused)
		return want > 0
	}
	return len(r.judge(t, p, form.name, nil, got, nil)) > 0
}

// judge holds an answer against what the declarations say, and gives the rows it
// shows. Each is the person's to read, by its own kind or because the kind leaves
// it to the query's gate. The answer of such a query has the fields that the list has
// for its shape, by their names, or says how many rows there are, and no text of any
// other field stands under one of these names. Of the rows wanted, each that is
// theirs is in it. Nobody is shown what somebody else signs in with, and who made a
// row is told to whom its kind says. A logic or a builtin may tell more of a row than
// its kind shows somebody, by a rule of its own (toldBesides).
func (r *recordRules) judge(t *testing.T, p *rulePerson, what string, with *memqlengine.Function, got asked, wanted []*madeRow) map[*madeRow]map[string]bool {
	t.Helper()
	shown := r.shown(t, got, with)
	if with != nil && r.leftToItsGate(with) {
		more := map[string]bool{}
		for _, answered := range got.rows {
			for name := range answered {
				if !mayName(with, name) && !(name == "count" && len(answered) == 1) {
					more[name] = true
				}
			}
		}
		assert.Empty(t, slices.Sorted(maps.Keys(more)), "%s: the %s was answered over %s with fields that rowauthztest.Shapes does not have for its shape: %s",
			what, p.who(), got.route, got.statement)
	}
	for row, fields := range shown {
		theirs := r.reads(p, row)
		byQuery := !theirs && with != nil && row.kind.Name == with.BoundConcept && r.leftToItsGate(with) && !r.closed(p, row)
		var besides []string
		if !theirs && !byQuery && with != nil && with.FunctionKind != "query" {
			besides = r.toldBesides(p, row)
		}
		assert.True(t, theirs || byQuery || len(besides) > 0, "%s: the %s was shown %s over %s, which is not theirs to read: %s", what, p.who(), row.id, got.route, got.statement)
		for field := range fields {
			if row.whose != p.user && whatOneSignsInWith.MatchString(field) {
				t.Errorf("%s: the %s was shown the %s of %s over %s: %s", what, p.who(), field, row.id, got.route, got.statement)
			}
			if field == itsMaker && !r.toldWhoMade(p, row) {
				t.Errorf("%s: the %s was told who made %s over %s: %s", what, p.who(), row.id, got.route, got.statement)
			}
			if byQuery && !mayShow(with, row, field) {
				t.Errorf("%s: the %s was shown the %s of %s over %s, which rowauthztest.Shapes does not have for its shape: %s", what, p.who(), field, row.id, got.route, got.statement)
			}
			if !theirs && !byQuery && !slices.Contains(besides, field) {
				t.Errorf("%s: the %s was told the %s of %s over %s: %s", what, p.who(), field, row.id, got.route, got.statement)
			}
		}
	}
	for _, row := range wanted {
		if r.reads(p, row) && shown[row] == nil {
			t.Errorf("%s: the %s was not shown %s over %s, which is theirs to read: %s: %.300s%s", what, p.who(), row.id, got.route, got.statement, got.text, got.refused)
		}
	}
	return shown
}

// leftToItsGate says whether the kind of this query's rows leaves them to the
// gate that the query states.
func (r *recordRules) leftToItsGate(fn *memqlengine.Function) bool {
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == fn.BoundConcept })
	return at >= 0 && r.kinds[at].RowAuthz != nil && r.kinds[at].RowAuthz.AdmitsGatedQueries() && gated(fn)
}

// unseen is why a call moves none of the rows that it was not to look at: there is no such
// row, which it says of one that is not the caller's too, or no row of that kind goes
// anywhere. It repeats the id that it was asked about, and shows nothing.
var unseen = []string{"not_found", "stays"}

// shown is which rows an answer holds, and of each the fields whose text is in
// it. A row is told by its kind and its id, by its id alone where a query's
// shape leaves the kind out, a made one by its words too, and one of the node's own
// by the texts that stand in no other.
func (r *recordRules) shown(t *testing.T, got asked, with *memqlengine.Function) map[*madeRow]map[string]bool {
	t.Helper()
	out := map[*madeRow]map[string]bool{}
	see := func(row *madeRow) map[string]bool {
		if out[row] == nil {
			out[row] = map[string]bool{}
		}
		return out[row]
	}
	var look func(value any)
	look = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			kind, _ := value["concept"].(string)
			id, _ := value["id"].(string)
			if row := r.rowOf(t, kind, id); row != nil && !slices.Contains(unseen, fmt.Sprint(value["reason"])) {
				see(row)
			}
			for _, inner := range value {
				look(inner)
			}
		case []any:
			for _, inner := range value {
				look(inner)
			}
		}
	}
	var answer any
	if json.Unmarshal([]byte(got.text), &answer) == nil {
		look(answer)
	}
	for _, entry := range got.rows {
		if id, _ := entry["id"].(string); with != nil {
			if row := r.rowOf(t, with.BoundConcept, id); row != nil {
				see(row)
			}
		}
	}
	for _, found := range ownWord.FindAllString(got.text, -1) {
		if word, field, ok := strings.Cut(found, "."); ok && r.word[word] != nil {
			see(r.word[word])[field] = true
		}
	}
	for text, stands := range r.said {
		if strings.Contains(got.text, text) {
			see(stands.row)[stands.field] = true
		}
	}
	return out
}

// rowOf is the row of a kind by an id as a client is sent it, looked up where
// the node wrote it after the stock was taken. nil for what is no row.
func (r *recordRules) rowOf(t *testing.T, kind, id string) *madeRow {
	t.Helper()
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == kind })
	if at < 0 || id == "" {
		return nil
	}
	id = kind + ":" + memqlengine.BareShortId(id)
	if row := r.held[id]; row != nil {
		return row
	}
	var nodes []concept.MemoryNode
	if !assert.NoError(t, r.db.NewSelect().Model(&nodes).Where("concept = ?", kind).Where("id = ?", id).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background())) || len(nodes) == 0 {
		return nil
	}
	var fields map[string]any
	assert.NoError(t, json.Unmarshal(nodes[0].Payload, &fields))
	return nodesOwn(r.kinds[at], id, fields)
}
