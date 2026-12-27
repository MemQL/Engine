package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// WHO READS WHAT A RECORD WAS, ASKED OF EVERY KIND THERE IS.
//
// A statement may ask how the rows stood at an earlier time. What a row held then
// is for whoever is shown it as it was and as it stands now, by what its kind says
// of both. The rows asked about here have held something else three times, all of it
// before the node was started, so a question about one of the first two times finds
// them and nothing that the node stored.

// aPast is a row and what it held each time, the last of it until now. Each version
// has a word of its own, so an answer tells which rows it shows and which of their
// versions.
type aPast struct {
	row    *madeRow // whatever it held
	held   [3]*madeRow
	whose  [3]aHolder
	filled *aFilling // rows filled in alike hold the same, but for whose they are
}

// aHolder is whom a version of a row is for: a person or nobody, and the account it
// is recorded under where that is said.
type aHolder struct {
	person  *rulePerson
	account string
}

// aFilling is what a version of a row holds beside whose it is, the way makeRows fills
// its rows: everything, or sparse, with the optional times empty and every yes or no a
// no.
type aFilling struct {
	choice map[string]any
	sparse bool
}

// pastRules is a node on which rows of every kind have a past.
type pastRules struct {
	*recordRules
	client *rulePerson // a person of a client's account
	began  time.Time
	pasts  map[string][]*aPast // by kind
	of     map[*madeRow]*aPast // by the row, and by each of its versions
}

// newPastRules starts one. The rows of a kind have changed hands in every way that
// its rule knows. Where its queries are asked, the ways are fewer and there are rows
// for each query to find.
func newPastRules(t *testing.T, apart, itsQueriesAreAsked bool) *pastRules {
	t.Helper()
	r := &pastRules{began: time.Now().Add(-35 * time.Minute), pasts: map[string][]*aPast{}, of: map[*madeRow]*aPast{}}
	r.recordRules = newRecordRulesOf(t, apart)
	r.client, _ = r.aClient(t)
	r.takeStock(t)
	for _, c := range r.kinds {
		add := func(row *madeRow, filled *aFilling, story [3]aHolder) {
			r.pasts[c.Name] = append(r.pasts[c.Name], r.aPast(c, row, filled, story))
		}
		stories, fillings := r.stories(c), []*aFilling{{choice: choices(t, c)[0]}}
		if itsQueriesAreAsked && c.Name != personKind {
			stories, fillings = r.storiesInShort(c), r.fillings(t, c)
		}
		for _, filled := range fillings {
			for _, story := range stories {
				var row *madeRow
				if c.Name == personKind {
					row = r.held[story[0].person.user]
				}
				add(row, filled, story)
			}
		}
		for _, row := range r.rows[c.Name] {
			if row.id != c.Name+":"+row.word { // it has a name of its own, and there is one of it
				one := aHolder{person: r.others[0]}
				add(row, fillings[0], [3]aHolder{one, one, one})
			}
		}
	}
	r.writePast(t)
	return r
}

// fillings are for a kind whose queries are asked: one for each value of its enums, and
// one with the texts that a query asks for. The first and those of the queries are there
// sparse as well.
func (r *pastRules) fillings(t *testing.T, c *concept.Concept) []*aFilling {
	t.Helper()
	var out []*aFilling
	some, asked := choices(t, c), r.asksFor(t, c)
	for _, choice := range slices.Concat(some, asked) {
		out = append(out, &aFilling{choice: choice})
	}
	for _, choice := range slices.Concat(some[:1], asked) {
		out = append(out, &aFilling{choice: choice, sparse: true})
	}
	return out
}

// asOf asks something for the middle of the first or the second time.
func (r *pastRules) asOf(what string, n int) string { return asOfTime(what, r.during(n)) }

func (r *pastRules) during(n int) time.Time { return r.began.Add(time.Duration(10*n+5) * time.Minute) }

func asOfTime(what string, at time.Time) string {
	return fmt.Sprintf("asOf(%s, %q)", what, at.UTC().Format(time.RFC3339Nano))
}

// people are those who have a past of their own.
func (r *pastRules) people() []*rulePerson {
	return append(slices.Clone(r.askers), r.client, r.others[0], r.others[1])
}

// stories are whom the rows of a kind were for, each time.
func (r *pastRules) stories(c *concept.Concept) [][3]aHolder {
	var stories [][3]aHolder
	if c.Name == personKind {
		for _, p := range r.people() {
			stories = append(stories, [3]aHolder{{person: p}, {person: p}, {person: p}})
		}
		return stories
	}
	one, other, nobody := aHolder{person: r.others[0]}, aHolder{person: r.others[1]}, aHolder{}
	stories = [][3]aHolder{{one, one, one}, {one, other, other}}
	if personField(c) != "" {
		for i, p := range r.asking() {
			theirs, others := aHolder{person: p}, []aHolder{one, other}[i%2]
			theirStories := [][3]aHolder{
				{theirs, theirs, theirs},
				{theirs, others, others},
				{others, theirs, theirs},
				{theirs, others, theirs},
				{theirs, nobody, nobody},
				{nobody, theirs, theirs},
			}
			if i >= len(r.everyone()) {
				theirStories = theirStories[:2] // one answer holds the rows of all of them
			}
			stories = append(stories, theirStories...)
		}
	}
	if hasAnAccount(c) {
		primary, client := aHolder{account: primaryAccount}, aHolder{account: r.ofAClient(r.client.user)}
		if r.apart { // a row comes to the organization, and one leaves it
			theirs := aHolder{person: r.admin}
			its := aHolder{person: r.admin, account: primaryAccount}
			stories = append(stories, [3]aHolder{theirs, its, its}, [3]aHolder{primary, nobody, nobody})
		}
		stories = append(stories,
			[3]aHolder{primary, primary, primary},
			[3]aHolder{client, client, client},
			[3]aHolder{primary, client, client},
			[3]aHolder{client, primary, primary},
			[3]aHolder{client, primary, client},
			[3]aHolder{other, client, client},
		)
	}
	return stories
}

// storiesInShort are enough of them for a kind that has rows of many fillings.
func (r *pastRules) storiesInShort(c *concept.Concept) [][3]aHolder {
	one, other := aHolder{person: r.others[0]}, aHolder{person: r.others[1]}
	stories := [][3]aHolder{{one, other, other}}
	if personField(c) != "" {
		for _, p := range r.asking() {
			theirs := aHolder{person: p}
			stories = append(stories, [3]aHolder{theirs, theirs, theirs}, [3]aHolder{theirs, other, other})
		}
	}
	return stories
}

func hasAnAccount(c *concept.Concept) bool { return slices.Contains(c.DeclaredFields(), "accountId") }

// aPast is a row with this story, without its fields and not yet written. A row that is
// there already, like that of a person, keeps what it holds now.
func (r *pastRules) aPast(c *concept.Concept, row *madeRow, filled *aFilling, story [3]aHolder) *aPast {
	past := &aPast{row: row, whose: story, filled: filled}
	for n, holder := range story {
		if n == 2 && row != nil {
			past.held[n] = row
			break
		}
		held := &madeRow{kind: c, word: fmt.Sprintf("held%dx", len(r.word)+1)}
		r.word[held.word], past.held[n] = held, held
		if personField(c) != "" && holder.person != nil {
			held.whose = holder.person.user
		}
		if held.id = c.Name + ":" + past.held[0].word; row != nil {
			held.id = row.id
		}
	}
	if row == nil {
		past.row = &madeRow{kind: c, id: past.held[0].id}
		r.held[past.row.id] = past.row
	}
	r.of[past.row] = past
	for _, held := range past.held {
		r.of[held] = past
	}
	return past
}

// writePast fills the versions of every row and stores them. One that refers to a row
// of another kind names one that has a past, so what was referred to then can be
// asked for as well.
func (r *pastRules) writePast(t *testing.T) {
	t.Helper()
	var nodes []concept.MemoryNode
	for _, c := range r.kinds {
		targets := map[string]string{}
		for _, rel := range c.Relationships {
			targets[rel.Field] = rel.TargetConcept
		}
		for i, past := range r.pasts[c.Name] {
			for n, held := range past.held {
				if held == past.row {
					continue
				}
				held.fields = r.fieldsOf(t, c, held.word, past.filled.choice, past.filled.sparse, past.whose[n].person)
				for field, target := range targets {
					if some := r.pasts[target]; len(some) > 0 && held.fields[field] != nil && target != personKind && !strings.HasSuffix(target, ":account") {
						held.fields[field] = some[i%len(some)].row.id
					}
				}
				if account := past.whose[n].account; account != "" {
					if targets["accountId"] != "" {
						account = targets["accountId"] + ":" + account
					}
					held.fields["accountId"] = account
				}
				payload, err := json.Marshal(held.fields)
				require.NoError(t, err)
				nodes = append(nodes, concept.MemoryNode{
					ID: held.id, Concept: c.Name, Type: "object", CreatedAt: r.began.Add(time.Duration(10*n)*time.Minute + time.Duration(i)*100*time.Millisecond),
					CreatedBy: held.word + "." + itsMaker, Schema: json.RawMessage(`{}`), Payload: payload,
					Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
				})
			}
		}
	}
	for part := range slices.Chunk(nodes, 200) {
		_, err := r.db.NewInsert().Model(&part).Exec(context.Background())
		require.NoError(t, err)
	}
	for _, c := range r.kinds {
		r.app.engine.InvalidateCacheForConcept(c.Name)
	}
}

// readsThen says whether a person is shown what a row held at one of the times: by
// what its kind says of that and of what it holds now. An administrator who has a
// place in an account is shown its row for that, whatever the row holds.
func (r *pastRules) readsThen(p *rulePerson, past *aPast, n int) bool {
	inIt := past.row.kind.Name == clientAccount && p.role == "admin" && past.held[2].whose == p.user
	return r.reads(p, past.held[2]) && (inIt || r.reads(p, past.held[n]))
}

// everybodyAsks lets the client's own person ask beside the others.
func (r *pastRules) everybodyAsks(asks func(p *rulePerson)) {
	together(append(slices.Clone(r.askers), r.client), asks)
}

// repeatsARole says whether the person's role is another name of one that asks the
// same.
func (r *pastRules) repeatsARole(p *rulePerson) bool {
	return slices.Index(r.askers, p) >= len(r.asking())
}

// pastsIn is which rows an answer shows, with their versions.
func (r *pastRules) pastsIn(t *testing.T, got asked, with *memqlengine.Function) (rows map[*aPast]bool, versions map[*madeRow]bool) {
	t.Helper()
	rows, versions = map[*aPast]bool{}, map[*madeRow]bool{}
	for row := range r.shown(t, got, with) {
		if versions[row] = true; r.of[row] == nil {
			t.Errorf("%s was shown over %s, which there was not at that time: %s", row.id, got.route, got.statement)
			continue
		}
		rows[r.of[row]] = true
	}
	return rows, versions
}

// judgeThen holds an answer about one of the times against what the kinds say, and
// gives the rows it shows. Each is one that this person is shown, as it was at that
// time, and of the rows wanted each that is theirs is in it.
func (r *pastRules) judgeThen(t *testing.T, p *rulePerson, what string, with *memqlengine.Function, got asked, n int, wanted []*aPast) map[*aPast]bool {
	t.Helper()
	rows, versions := r.pastsIn(t, got, with)
	for past := range rows {
		assert.True(t, r.readsThen(p, past, n), "%s: the %s was shown %s over %s, which is not theirs to read as it was: %s", what, p.who(), past.row.id, got.route, got.statement)
	}
	for version := range versions {
		if past := r.of[version]; past != nil {
			assert.True(t, version == past.row || version == past.held[n], "%s: the %s was shown what %s held at another time, over %s: %s", what, p.who(), past.row.id, got.route, got.statement)
		}
	}
	for _, past := range wanted {
		if r.readsThen(p, past, n) && !versions[past.held[n]] {
			t.Errorf("%s: the %s was not shown what %s held over %s, which is theirs to read: %s: %.300s%s", what, p.who(), past.row.id, got.route, got.statement, got.text, got.refused)
		}
	}
	return rows
}

func TestAnEarlierVersionIsReadByWhomItsKindNamesThenAndNow(t *testing.T) {
	anEarlierVersionIsReadByWhomItsKindNamesThenAndNow(t, ownedByOne)
}

func anEarlierVersionIsReadByWhomItsKindNamesThenAndNow(t *testing.T, apart bool) {
	r := newPastRules(t, apart, false)
	saw := newTally() // what showed somebody something
	for at, c := range r.itsKinds() {
		t.Run(c.Name, func(t *testing.T) {
			pasts := r.pasts[c.Name]
			var rows []*madeRow
			for _, past := range pasts {
				rows = append(rows, past.row)
			}
			require.Less(t, len(rows), 100, "one answer does not hold them")
			r.everybodyAsks(func(p *rulePerson) {
				for n := range 2 {
					whole := fmt.Sprintf(`sort(paginate(%s, 500), "createdAt", "asc")`, r.asOf("concept=="+c.Name, n))
					r.judgeThen(t, p, "the whole kind", nil, r.ask(t, p, whole), n, pasts)
				}
				if r.repeatsARole(p) {
					return
				}
				for _, form := range forms {
					if saysATime(form.says) {
						continue
					}
					if r.judgeFormThen(t, p, form, r.ask(t, p, r.asOf(form.over(c.Name, rows), 0)), pasts) {
						saw.note(form.name)
					}
				}
				if turn := at + slices.Index(r.askers, p); turn%2 == 0 {
					r.walksThen(t, p, pasts, "paginate("+r.asOf("concept=="+c.Name, 0)+", 2)", 2)
				} else {
					r.walksThen(t, p, pasts, r.asOf("paginate("+forms[1].over(c.Name, rows)+", 5)", 0), 5)
				}

				// A row that is not theirs, asked for by its id, is answered like one that
				// there never was: one that was theirs then, where the kind has any.
				i := slices.IndexFunc(pasts, func(past *aPast) bool { return r.reads(p, past.held[0]) && !r.reads(p, past.held[2]) })
				if i >= 0 {
					saw.note("a row that went to somebody else")
				} else if i = slices.IndexFunc(pasts, func(past *aPast) bool { return !r.readsThen(p, past, 0) }); i < 0 {
					return
				}
				ways := []string{"concept==" + c.Name + " && id==%q", "id==%q", "count(id==%q)", "id in [%q]"}
				for j := range 2 {
					way, route := ways[(at+slices.Index(r.askers, p)+1+j)%len(ways)], []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP}[j]
					is, never := route(t, r.asOf(fmt.Sprintf(way, pasts[i].row.id), 0)), route(t, r.asOf(fmt.Sprintf(way, c.Name+":never"), 0))
					assert.Equal(t, butForTheTime(never.text), butForTheTime(is.text), "the %s asks for %s: %s", p.who(), pasts[i].row.id, way)
				}
			})
		})
	}
	saw.want(t, "a row that went to somebody else")
	for _, form := range forms {
		if !saysATime(form.says) && (!form.leadsOn() || r.leads(form) && !r.apart) { // the few kinds that are asked about there lead to little
			saw.want(t, form.name)
		}
	}
	t.Run("a row that is handed on", func(t *testing.T) {
		server, handed := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test")), 0
		for _, c := range r.itsKinds() {
			if c.RowAuthz.Tier != langparser.RowAuthzOwned || c.Name == personKind || c.Name == clientAccount {
				continue // whoever is given an account is connected anew
			}
			at := slices.IndexFunc(r.pasts[c.Name], func(past *aPast) bool {
				return past.whose == [3]aHolder{{person: r.admin}, {person: r.admin}, {person: r.admin}}
			})
			past := r.pasts[c.Name][at]
			asks := func(wanted ...*aPast) {
				t.Helper()
				for _, statement := range []string{r.asOf(fmt.Sprintf("id==%q", past.row.id), 0), r.asOf("concept=="+c.Name, 1)} {
					for _, got := range r.admin.everyRoute(t, statement) {
						r.judgeThen(t, r.admin, "a row that is handed on", nil, asked{got, statement}, strings.Count(statement, "concept=="), wanted)
					}
				}
			}
			asks(past)
			asks(past) // out of the answers that the node has kept
			was := past.held[2]
			fields := maps.Clone(was.fields)
			fields[personField(c)] = r.owner.user
			_, err := r.app.engine.Execute(server, bareInsert(t, c.Name, past.row.id, fields))
			require.NoError(t, err)
			past.held[2] = &madeRow{kind: c, id: was.id, whose: r.owner.user, fields: fields}
			require.False(t, r.readsThen(r.admin, past, 0), c.Name)
			asks(past)
			handed++
		}
		require.True(t, handed > 5 || r.apart && handed > 2, "%d", handed)
	})
}

func saysATime(statement string) bool { return strings.Contains(statement, "asOf(") }

var itsTime = regexp.MustCompile(`"tookMs":\s*("[^"]*"|[0-9.]+)`)

func butForTheTime(text string) string { return itsTime.ReplaceAllString(text, "") }

// judgeFormThen holds the answer to a form about the first time against what the kind
// says, and says whether it showed anything.
func (r *pastRules) judgeFormThen(t *testing.T, p *rulePerson, form aForm, got asked, pasts []*aPast) bool {
	t.Helper()
	switch form.about {
	case theRows:
		return len(r.judgeThen(t, p, form.name, nil, got, 0, pasts)) > 0
	case theMakers:
		told := slices.DeleteFunc(slices.Clone(pasts), func(past *aPast) bool { return !r.toldWhoMade(p, past.row) })
		return len(r.judgeThen(t, p, form.name, nil, got, 0, told)) > 0
	case theNumber:
		theirs := len(r.theirsThen(p, pasts, 0))
		assert.EqualValues(t, theirs, aCount(got), "%s, as the %s over %s: %s: %s%s", form.name, p.who(), got.route, got.statement, got.text, got.refused)
		return theirs > 0
	}
	return len(r.judgeThen(t, p, form.name, nil, got, 0, nil)) > 0
}

// theirsThen are the rows that a person is shown as they were at one of the times.
func (r *pastRules) theirsThen(p *rulePerson, pasts []*aPast, n int) []*aPast {
	return slices.DeleteFunc(slices.Clone(pasts), func(past *aPast) bool { return !r.readsThen(p, past, n) })
}

// walksThen goes from page to page of a statement about the first time, of so many
// rows each and up to five of them. The pages are those of the rows that this person
// is shown, as if there were no others.
func (r *pastRules) walksThen(t *testing.T, p *rulePerson, pasts []*aPast, statement string, rows int) {
	t.Helper()
	var ids []string
	for _, past := range r.theirsThen(p, pasts, 0) {
		ids = append(ids, memqlengine.BareShortId(past.row.id))
	}
	slices.Reverse(ids) // each was written later than the one before
	var want, read []aPageRead
	for part := range slices.Chunk(ids, rows) {
		want = append(want, aPageRead{part, len(part) == rows})
	}
	if len(ids)%rows == 0 {
		want = append(want, aPageRead{}) // a page that is full says that there may be more
	}
	want = want[:min(len(want), 5)]
	for cursor, more := "", true; more && len(read) < 5; more = cursor != "" {
		page, next, err := p.readsOn(statement, cursor)
		if !assert.NoError(t, err, "the %s: %s", p.who(), statement) {
			return
		}
		read, cursor = append(read, page), next
	}
	assert.Equal(t, want, read, "the %s goes from page to page of %s", p.who(), statement)
}

// asTheServer is what the node answers to a call of its own.
func (r *pastRules) asTheServer(t *testing.T, statement string) asked {
	t.Helper()
	result, err := r.app.engine.Execute(auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test")), statement)
	require.NoError(t, err, statement)
	bundle, data, err := result.ToAPIResult()
	require.NoError(t, err, statement)
	raw, err := json.Marshal(map[string]any{"bundle": bundle, "data": data})
	require.NoError(t, err)
	got := asked{ruleAnswer{route: "a call of its own", text: string(raw)}, statement}
	raw, err = json.Marshal(result.OutputPayload())
	require.NoError(t, err)
	if json.Unmarshal(raw, &got.rows) != nil { // it is one, like the row of a count
		got.rows = make([]map[string]any, 1)
		require.NoError(t, json.Unmarshal(raw, &got.rows[0]), statement)
	}
	return got
}

// A query says who may ask what stands now. Asked for an earlier time by a client, it
// is held to its kind, and so is one that takes a time itself and says nothing of who
// may call it. What the server asks for is left to the query.
func TestAQueryAskedForAnEarlierTimeKeepsToItsKind(t *testing.T) {
	aQueryAskedForAnEarlierTimeKeepsToItsKind(t, ownedByOne)
}

func aQueryAskedForAnEarlierTimeKeepsToItsKind(t *testing.T, apart bool) {
	if apart {
		takesOrders(t) // before a query is added for every kind
	}
	mountQueriesOfATime(t)
	r := newPastRules(t, apart, true)
	saw, kinds := newTally(), r.itsKinds()
	for _, c := range kinds {
		t.Run(c.Name, func(t *testing.T) {
			for at, fn := range r.queriesOf(c) {
				if strings.HasPrefix(callName(fn), ofATime) {
					r.askedForItsOwnTime(t, fn, saw)
				} else {
					r.askedForATime(t, fn, at, saw)
				}
			}
		})
	}
	for _, fn := range r.calls {
		if r.apart && !slices.ContainsFunc(kinds, func(c *concept.Concept) bool { return c.Name == fn.BoundConcept }) {
			continue
		}
		if name := callName(fn); fn.FunctionKind == "query" && !fn.ServerOnly && !saysATime(fn.ExprSource) {
			if gated(fn) {
				name += ", asked by the server"
			}
			saw.want(t, name)
		}
	}
	for _, c := range kinds {
		if c.RowAuthz.Tier != langparser.RowAuthzGatedQueries { // of those a query with no gate shows none
			saw.want(t, "a query with a time of "+c.Name)
		}
	}
}

// askedForATime has everybody ask a query, the at-th of its kind, how it was the first
// time. Whoever may not call it is refused for that. The others are shown what is
// theirs by the kind, also where the query itself would show them the row as it
// stands now.
func (r *pastRules) askedForATime(t *testing.T, fn *memqlengine.Function, at int, saw *tally) {
	t.Helper()
	name, pasts := callName(fn), r.pasts[fn.BoundConcept]
	then := func(past *aPast) string { return r.asOf(callFor(fn, past.held[0]), 0) }
	refused := func(p *rulePerson) bool {
		if r.mayCall(p, fn) {
			return false
		}
		got := r.ask(t, p, then(pasts[0]))
		assert.True(t, namesARule(got.refused), "%s, as the %s over %s: %s was not refused for a rule: %s%s", name, p.who(), got.route, got.statement, got.text, got.refused)
		return true
	}
	if fn.ServerOnly {
		r.everybodyAsks(func(p *rulePerson) { refused(p) })
		return
	}
	if saysATime(fn.ExprSource) {
		_, err := r.app.engine.Execute(auth.ContextWithInternalOrigin(context.Background()), then(pasts[0]))
		require.ErrorContains(t, err, "multiple asOf()", name)
		return
	}
	// What the server is shown is what the question finds, whoever a row is for.
	var found *aPast
	for _, past := range pasts {
		got := r.asTheServer(t, then(past))
		if rows, _ := r.pastsIn(t, got, fn); rows[past] || aCount(got) > 0 {
			found = past
			saw.note(name + ", asked by the server")
			break
		}
	}
	r.everybodyAsks(func(p *rulePerson) {
		if refused(p) || r.repeatsARole(p) {
			return
		}
		var about []*aPast
		for _, past := range pasts {
			if past == found || past.held[0].whose == p.user && (found == nil || past.filled == found.filled) {
				about = append(about, past)
			}
		}
		if len(about) == 0 {
			about = pasts[:1]
		}
		theirs := len(r.theirsThen(p, pasts, 0))
		asks := func(statement string) (got asked, shown map[*aPast]bool) {
			got = r.ask(t, p, statement)
			itsOwn := strings.Contains(got.refused, "directives are not supported") || // the query has such a one itself
				r.apart && strings.Contains(got.refused, "refine cannot be combined with count") // or it counts
			if !itsOwn {
				assert.Empty(t, got.refused, "%s, as the %s over %s: %s", name, p.who(), got.route, statement)
			}
			shown = r.judgeThen(t, p, name, fn, got, 0, nil)
			assert.LessOrEqual(t, aCount(got), float64(theirs), "%s, as the %s over %s: %s counts what is not theirs", name, p.who(), got.route, statement)
			if len(shown) > 0 || aCount(got) > 0 {
				saw.note(name)
			}
			return got, shown
		}
		for _, past := range about {
			got, shown := asks(then(past))
			if !r.readsThen(p, past, 0) || shown[past] || len(got.rows) >= 50 || aCount(got) > 0 {
				continue
			}
			finds, _ := r.pastsIn(t, r.asTheServer(t, then(past)), fn)
			assert.False(t, finds[past], "%s, as the %s over %s: %s does not show what is theirs: %.300s", name, p.who(), got.route, got.statement, got.text)
		}
		with := []string{`count(%s)`, `withDepth(%s, 3)`, `sort(%s, "createdAt", "asc")`, `refine(paginate(%s, 50), row => row.id != "")`}
		asks(fmt.Sprintf(with[(at+slices.Index(r.askers, p)+1)%len(with)], then(about[0])))
	})
}

// ofATime begins the names of the domains that mountQueriesOfATime adds.
const ofATime = "ofatime"

var aKind = regexp.MustCompile(`(?m)^concept (\w+) \{`)

// mountQueriesOfATime adds a query for every kind of the tree that takes a time by its
// own declaration and says nothing of who may call it.
func mountQueriesOfATime(t *testing.T) {
	t.Helper()
	files, err := fs.Glob(memqldsl.Tree(), "*/concepts.memql")
	require.NoError(t, err)
	for _, file := range files {
		source, err := fs.ReadFile(memqldsl.Tree(), file)
		require.NoError(t, err)
		var kinds []string
		var queries strings.Builder
		for _, found := range aKind.FindAllStringSubmatch(string(source), -1) {
			kinds = append(kinds, found[1])
			fmt.Fprintf(&queries, "\n/// The rows of the kind at the time that the call names.\nquery %[1]s %[1]sAtATime {\n"+
				"  args {\n    at  datetime\n  }\n  asOf      args.at ?? latest\n  filter    row => row.id != \"\"\n  paginate  500\n}\n", found[1])
		}
		if len(kinds) == 0 {
			continue
		}
		domain := path.Dir(file)
		memqldsl.RegisterTree(ofATime+domain, fstest.MapFS{
			dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
			"queries.memql":    {Data: []byte("use " + domain + ".concepts.{ " + strings.Join(kinds, ", ") + " }\n" + queries.String())},
		})
		t.Cleanup(func() { memqldsl.UnregisterTree(ofATime + domain) })
	}
}

// askedForItsOwnTime has everybody ask a query that takes a time itself for each of
// the first two. It shows what is theirs by the kind.
func (r *pastRules) askedForItsOwnTime(t *testing.T, fn *memqlengine.Function, saw *tally) {
	t.Helper()
	r.everybodyAsks(func(p *rulePerson) {
		for n := range 2 {
			got := r.ask(t, p, rendered("query", callName(fn), map[string]any{"at": r.during(n).UTC().Format(time.RFC3339Nano)}))
			if len(r.judgeThen(t, p, callName(fn), nil, got, n, r.pasts[fn.BoundConcept])) > 0 {
				saw.note("a query with a time of " + fn.BoundConcept)
			}
		}
	})
}

// What the node held of a person before they changed their name is theirs to read. What
// it held of somebody who was erased stays in the store, and no client is told it.
func TestWhatWasHeldOfAPersonIsTheirsWhileTheyAreThere(t *testing.T) {
	whatWasHeldOfAPersonIsTheirsWhileTheyAreThere(t, ownedByOne)
}

func whatWasHeldOfAPersonIsTheirsWhileTheyAreThere(t *testing.T, apart bool) {
	r := newRecordRulesOf(t, apart)
	renamed, erased := r.someone(t, "writer"), r.someone(t, "writer")
	r.askers = append(r.askers, r.someone(t, "writer"))
	was := map[*rulePerson]string{renamed: "held90001x", erased: "held90002x"}
	for p, word := range was {
		r.change(t, p.user, map[string]any{"displayName": word + ".displayName", "firstName": word + ".firstName", "lastName": word + ".lastName",
			"primaryEmail": word + "@example.test"})
	}
	r.takeStock(t)
	then := time.Now()
	time.Sleep(20 * time.Millisecond)

	changes := renamed.overTheStream(t, `mutation identity.updateMyName(firstName: "Now", lastName: "", displayName: "Now")`)
	require.Empty(t, changes.refused, changes.text)
	r.change(t, renamed.user, map[string]any{"primaryEmail": "now@example.test"})
	server := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))
	_, err := r.app.engine.Execute(server, rendered("mutation", "identity.deleteUserHard", map[string]any{"userId": erased.user}))
	require.NoError(t, err)
	now := r.stored(t, personKind)
	require.Equal(t, "Now", now[renamed.user]["displayName"])
	require.NotContains(t, fmt.Sprint(now[erased.user]), was[erased])
	require.Contains(t, fmt.Sprint(r.held[erased.user].fields), was[erased])

	rows := []*madeRow{r.held[renamed.user], r.held[erased.user]}
	var statements []string
	for _, form := range forms {
		if !saysATime(form.says) && form.about != theNumber {
			statements = append(statements, asOfTime(form.over(personKind, rows), then))
		}
	}
	counts := []string{asOfTime(forms[slices.IndexFunc(forms, func(form aForm) bool { return form.about == theNumber })].over(personKind, rows), then)}
	for _, word := range was {
		called := fmt.Sprintf(`payload.displayName==%q`, word+".displayName")
		statements = append(statements, asOfTime(called, then), asOfTime(fmt.Sprintf(`concept==%s && payload.primaryEmail==%q`, personKind, word+"@example.test"), then))
		counts = append(counts, "count("+asOfTime(called, then)+")")
	}
	calls := map[string]*memqlengine.Function{}
	told := map[*rulePerson]bool{}
	for _, fn := range r.queriesOf(rows[0].kind) {
		for i, p := range []*rulePerson{renamed, erased} {
			if fn.ServerOnly || saysATime(fn.ExprSource) {
				continue
			}
			statement := asOfTime(callFor(fn, rows[i]), then)
			calls[statement] = fn
			result, err := r.app.engine.Execute(server, statement)
			require.NoError(t, err, statement)
			answer, err := json.Marshal(result)
			require.NoError(t, err)
			told[p] = told[p] || strings.Contains(string(answer), was[p])
		}
	}
	require.True(t, told[renamed] && told[erased], "no query finds them at that time")

	r.everybody(func(p *rulePerson) {
		tells := func(got asked) {
			for _, word := range was {
				assert.NotContains(t, got.text, word, "the %s was told over %s what somebody was called: %s", p.who(), got.route, got.statement)
			}
		}
		for _, statement := range statements {
			tells(r.ask(t, p, statement))
		}
		for _, statement := range counts {
			got := r.ask(t, p, statement)
			assert.True(t, got.refused == "" && aCount(got) == 0, "the %s over %s: %s: %s%s", p.who(), got.route, statement, got.text, got.refused)
		}
		for statement, fn := range calls {
			if r.mayCall(p, fn) {
				tells(r.ask(t, p, statement))
			}
		}
	})

	// The one who changed their name asks for their own past, by a statement and by a
	// query.
	for _, statement := range []string{
		asOfTime("concept=="+personKind, then),
		asOfTime(fmt.Sprintf("id==%q", renamed.user), then),
		asOfTime(fmt.Sprintf(`payload.displayName==%q`, was[renamed]+".displayName"), then),
		asOfTime("query identity.currentUser()", then),
	} {
		for _, got := range renamed.everyRoute(t, statement) {
			require.Empty(t, got.refused, statement)
			require.Contains(t, got.text, was[renamed]+".displayName", "%s over %s", statement, got.route)
			require.NotContains(t, got.text, was[erased], "%s over %s", statement, got.route)
		}
	}
	// The one who was erased is nobody who asks: the token they had is refused.
	body, err := json.Marshal(map[string]string{"query": asOfTime("concept=="+personKind, then)})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "http://"+r.app.httpServer.Address()+memqlgrpc.GatewayPath, bytes.NewReader(body))
	require.NoError(t, err)
	carryInHeader(req, erased.first)
	resp, err := (&http.Client{Timeout: patient}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
