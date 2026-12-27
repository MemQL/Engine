package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A PAGE COUNTS THE ROWS ITS READER IS SHOWN, ASKED OF EVERY KIND THERE IS.
//
// A statement may ask for several kinds at once, or name none, so the rows it
// finds can be some that its reader is shown and some that they are not. The
// second sort has no place on a page: a page of three rows holds three wherever
// the reader has three, whatever else the statement finds, and its order, its
// cursor and what it says about more to come are told by the reader's own rows.

// aPage is a statement that finds rows of an open kind and one row more, which
// is not the reader's.
type aPage struct {
	name string
	// says has {open} for rows of a kind that everybody reads, {late} for some
	// that were written last, {own} for a row of the reader's own, {theirs} for
	// the row that is not, told by a text it holds, {text} for that text alone,
	// {kind} for its kind, {id} for its id, {field} for where the text stands,
	// and {n} for how many rows a page has.
	says string
	// full says whether the page is as long as it was asked for, by the rows the
	// reader is shown.
	full bool
}

var pages = []aPage{
	{"one kind or the other", `paginate({open} || {theirs}, {n})`, true},
	{"a list of kinds", `paginate(concept in ["v1:rbac:role", "{kind}"] && ({open} || {text}), {n})`, true},
	{"a field of no kind", `paginate({text} || {open}, {n})`, true},
	{"an id of no kind", `paginate({open} || id=={id} && {text}, {n})`, true},
	{"an id alone", `paginate({open} || id=={id}, {n})`, true},
	{"beside a row of one's own", `paginate({own} || {theirs}, {n})`, false},
	{"the oldest first", `sort(paginate({late} || {theirs}, {n}), "createdAt", "asc")`, true},
	{"in the order of a field", `sort(paginate({open} || {theirs}, {n}), "payload.{field}", "asc")`, true},
	{"in the order of a field, the last first", `sort(paginate({open} || {theirs}, {n}), "payload.{field}", "desc")`, true},
	{"with a part that is read by itself", `paginate(({open} || {theirs}) || parentOf({own}), {n})`, true},
	{"what they refer to", `paginate(parentOf({own} || {theirs}), {n})`, false},
	{"what they refer to, or an open kind", `paginate({open} || parentOf({own} || {theirs}), {n})`, true},
	{"with what they refer to", `withDepth(paginate({open} || {theirs}, {n}), 3)`, true},
	{"refined", `refine(paginate({open} || {theirs}, {n}), row => row.id != "")`, true},
	{"as they were at a time", `asOf(paginate({open} || {theirs}, {n}), "` + laterOn + `")`, true},
	{"ids", `paginate(ids({open} || {theirs}), {n})`, true},
	{"counted", `count({open} || {theirs})`, false},
	{"counted by a field of no kind", `count({text} || {open})`, false},
}

func TestAPageCountsTheRowsItsReaderIsShown(t *testing.T) {
	aPageCountsTheRowsItsReaderIsShown(t, ownedByOne)
}

func aPageCountsTheRowsItsReaderIsShown(t *testing.T, apart bool) {
	r := newRecordRulesOf(t, apart)
	r.inFront(t, 1)
	r.askForPages(t, r.itsKinds())
}

// readsAtATime is how many rows a node that is told so reads at a time.
const readsAtATime = 60

// The number of rows a node reads at a time has an end. A page is filled past
// more rows of others than that. It is asked of a kind for each rule there is.
func TestAPageIsFilledPastTheRowsOfOthers(t *testing.T) {
	aPageIsFilledPastTheRowsOfOthers(t, ownedByOne)
}

func aPageIsFilledPastTheRowsOfOthers(t *testing.T, apart bool) {
	t.Setenv("MEMQL_MEMORY_ENGINE_MAX_RESULTS", strconv.Itoa(readsAtATime-1))
	t.Setenv("MEMQL_MEMORY_ENGINE_MAX_WINDOW", strconv.Itoa(readsAtATime))
	r := newRecordRulesOf(t, apart)
	r.inFront(t, readsAtATime+1)
	rules := map[string]bool{}
	r.askForPages(t, slices.DeleteFunc(slices.Clone(r.itsKinds()), func(c *concept.Concept) bool {
		rule := fmt.Sprintf("%+v", c.RowAuthz)
		again := rules[rule]
		rules[rule] = true
		return again
	}))
}

// askForPages has a person of each role ask for the first rows of each of these
// kinds, and people of two roles in turn for each of the pages beside a row of
// the kind that is not theirs to read.
func (r *recordRules) askForPages(t *testing.T, kinds []*concept.Concept) {
	r.takeStock(t)
	saw := newTally()
	for at, c := range kinds {
		t.Run(c.Name, func(t *testing.T) {
			readers, others := r.halves(c)
			r.everybody(func(p *rulePerson) {
				if slices.Index(r.askers, p) >= len(r.asking()) {
					return // another name of a role that asks the rest
				}
				r.asksForTheFirst(t, p, c, at, saw)
				if row := others[p]; row != nil {
					r.asksBesideWhatIsNotTheirs(t, p, row, at, r.turns(p, others), saw)
				}
				if row := readers[p]; row != nil {
					r.asksWhatOneRefersTo(t, p, row, at, r.turns(p, readers), saw)
				}
			})
		})
	}
	t.Run("rows of every kind", func(t *testing.T) {
		r.everybody(func(p *rulePerson) {
			r.walks(t, p, "", `paginate(createdAt < "`+laterOn+`", 3)`, 3, 30)
		})
	})
	for _, page := range pages {
		saw.want(t, page.name)
	}
	for _, c := range kinds {
		if c.RowAuthz == nil || c.RowAuthz.Tier != langparser.RowAuthzPublic {
			saw.want(t, "a page beside "+c.Name)
		}
	}
	saw.want(t, "some of a kind")
	for _, form := range forms {
		if r.leads(form) && !r.apart { // the few kinds that are asked about there lead to little
			saw.want(t, form.name)
		}
	}
}

// halves is a row of the kind for each person who reads one, and a row for each
// person who does not read them all.
func (r *recordRules) halves(c *concept.Concept) (readers, others map[*rulePerson]*madeRow) {
	readers, others = map[*rulePerson]*madeRow{}, map[*rulePerson]*madeRow{}
	for _, p := range r.asking() {
		for _, row := range r.samples(c) {
			half := others
			if r.reads(p, row) {
				half = readers
			}
			if half[p] == nil && row.word != "" {
				half[p] = row
			}
		}
	}
	return readers, others
}

// inTurns says whether the i-th question is this person's to ask, where so many
// people ask each.
type inTurns func(i, many int) bool

// turns has the people who have a row take turns.
func (r *recordRules) turns(p *rulePerson, among map[*rulePerson]*madeRow) inTurns {
	var people []*rulePerson
	for _, other := range r.asking() {
		if among[other] != nil {
			people = append(people, other)
		}
	}
	at := slices.Index(people, p)
	return func(i, many int) bool { return (at+i)%len(people) < many }
}

// asksBesideWhatIsNotTheirs asks each statement twice: with a text that this row
// holds, which is not this person's to read, and with one that no row holds. The
// answers are one and the same, and the page is full.
func (r *recordRules) asksBesideWhatIsNotTheirs(t *testing.T, p *rulePerson, row *madeRow, at int, turn inTurns, saw *tally) {
	t.Helper()
	field, text := ownText(row)
	require.NotEmpty(t, field, "%s holds no text of its own", row.id)
	saw.note("a page beside " + row.kind.Name)
	for i, page := range pages {
		if !turn(i, 2) {
			continue
		}
		// Each role asks for another number of rows than the next, and each by
		// the other route for the next statement.
		n := 1 + (at+i+slices.Index(r.askers, p))%3
		route := p.overTheStream
		if (at+i)%2 == 0 {
			route = p.overHTTP
		}
		var said []string
		for _, holds := range []*madeRow{row, nil} {
			statement := r.over(page, p, row, holds, n)
			got := asked{route(t, statement), statement}
			assert.Empty(t, got.refused, "%s: refused, as the %s over %s: %s", page.name, p.who(), got.route, statement)
			said = append(said, howLongItTook.ReplaceAllString(got.text, ""))
			first := firstOf(t, got)
			if page.full {
				assert.Len(t, first, n, "%s: the page of the %s over %s: %s", page.name, p.who(), got.route, statement)
			}
			if len(first) > 0 || strings.HasPrefix(page.says, "count") {
				saw.note(page.name)
			}
		}
		assert.Equal(t, said[1], said[0], "%s: the %s is told something else of %q than of a text that no row holds: %s",
			page.name, p.who(), text, r.over(page, p, row, row, n))
	}
}

// howLongItTook is what differs between two answers that say the same.
var howLongItTook = regexp.MustCompile(`,?"tookMs":"\d+"`)

// over is the page's statement for a person, about a row that is not theirs, or
// about none where holds is nil.
func (r *recordRules) over(page aPage, p *rulePerson, row, holds *madeRow, n int) string {
	field, text := ownText(row)
	id := row.id
	if holds == nil {
		nobodys := strings.NewReplacer(row.word, "held0x")
		text, id = nobodys.Replace(text), nobodys.Replace(id)
	}
	says := fmt.Sprintf("payload.%s==%q", field, text)
	own := r.rows["v1:identity:identity"]
	at := slices.IndexFunc(own, func(row *madeRow) bool { return row.whose == p.user })
	var late []string
	for _, row := range r.rows[anOpenKind] {
		late = append(late, fmt.Sprintf("id==%q", row.id))
	}
	return strings.NewReplacer(
		"{open}", "concept==v1:rbac:role",
		"{late}", "("+strings.Join(late, " || ")+")",
		"{own}", fmt.Sprintf("concept==v1:identity:identity && id==%q", own[at].id),
		"{theirs}", fmt.Sprintf("concept==%s && %s", row.kind.Name, says),
		"{text}", says,
		"{kind}", row.kind.Name,
		"{id}", strconv.Quote(id),
		"{field}", field,
		"{n}", strconv.Itoa(n),
	).Replace(page.says)
}

// anOpenKind is one whose rows are written after all others.
const anOpenKind = "v1:rbac:capability"

// ownText is a field of the row that holds a text no other row holds, and the
// text: where the kind has one, a field that finds the row by a secret.
func ownText(row *madeRow) (path, text string) {
	var look func(at string, fields map[string]any)
	look = func(at string, fields map[string]any) {
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			switch value := fields[name].(type) {
			case string:
				if strings.HasPrefix(value, row.word+".") && (path == "" || whatOneSignsInWith.MatchString(name) && !whatOneSignsInWith.MatchString(path)) {
					path, text = at+name, value
				}
			case map[string]any:
				look(at+name+".", value)
			}
		}
	}
	look("", row.fields)
	return path, text
}

// asksForTheFirst asks for the first rows of a kind, and goes on to the last
// where the kind holds some that are theirs and some that are not.
func (r *recordRules) asksForTheFirst(t *testing.T, p *rulePerson, c *concept.Concept, at int, saw *tally) {
	t.Helper()
	n := 1 + (at+slices.Index(r.askers, p))%3
	var got asked
	var first, whole []string
	r.whileTheyStandStill(t, c.Name, func(written map[string]time.Time) {
		got = r.ask(t, p, fmt.Sprintf("paginate(concept==%s, %d)", c.Name, n))
		first, whole = firstOf(t, got), r.theirs(p, c.Name, written)
	})
	assert.Equal(t, whole[:min(n, len(whole))], first, "the %s over %s: %s%s", p.who(), got.route, got.statement, got.refused)
	all := 0
	for _, row := range r.held {
		if row.kind == c {
			all++
		}
	}
	if len(whole) > 0 && len(whole) < all {
		saw.note("some of a kind")
		n := min(1+len(whole)/5, readsAtATime-10)
		r.walks(t, p, c.Name, fmt.Sprintf("paginate(concept==%s, %d)", c.Name, n), n, len(whole))
	}
}

// aPageRead is what one page tells: the ids of its rows, without the rows that
// they refer to, and whether there are more.
type aPageRead struct {
	rows []string
	more bool
}

// readsOn reads the page of a statement that stands behind the cursor. Each page
// is a question of its own, and has a question's time.
func (p *rulePerson) readsOn(statement, cursor string) (page aPageRead, next string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*patient)
	defer cancel()
	reply, err := p.conn.Dispatcher().SendAndWait(ctx, &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{ExecuteQuery: &memqlv1.ExecuteQueryMsg{Query: statement, Cursor: cursor}}})
	if err != nil {
		return aPageRead{}, "", err
	}
	if refused := reply.GetQueryError(); refused != nil {
		return aPageRead{}, "", errors.New(refused.String())
	}
	result := reply.GetQueryResult().GetResult()
	return aPageRead{result.GetBundle().GetRootIds(), result.GetMeta().GetHasMore()}, result.GetMeta().GetCursor(), nil
}

// walks goes from page to page of a statement, of n rows each, up to so many
// rows of a kind, or of every kind. It is shown the rows that are theirs and no
// others, each page full but the last.
func (r *recordRules) walks(t *testing.T, p *rulePerson, kind, statement string, n, rows int) {
	t.Helper()
	var want, read []aPageRead
	r.whileTheyStandStill(t, kind, func(written map[string]time.Time) {
		want, read = nil, nil
		for part := range slices.Chunk(r.theirs(p, kind, written)[:rows], n) {
			want = append(want, aPageRead{part, len(part) == n})
		}
		cursor := ""
		for range want {
			page, next, err := p.readsOn(statement, cursor)
			if !assert.NoError(t, err, "the %s: %s", p.who(), statement) {
				return
			}
			read, cursor = append(read, page), next
		}
	})
	assert.Equal(t, want, read, "the %s goes from page to page of %s", p.who(), statement)
}

// whileTheyStandStill asks again where a row of the kind, or of any kind, was
// written meanwhile: a node writes its own now and then, to say that it is there.
func (r *recordRules) whileTheyStandStill(t *testing.T, kind string, ask func(written map[string]time.Time)) {
	t.Helper()
	for range 10 {
		before := r.written(t, kind)
		ask(before)
		if maps.EqualFunc(before, r.written(t, kind), time.Time.Equal) {
			return
		}
	}
	t.Errorf("the rows of %q were written each time they were asked for", kind)
}

// asksWhatOneRefersTo asks what a row of theirs refers to, a few rows at a time:
// they are the first of all it refers to. A relationship that its kind has is
// asked for by everybody, any other in turn.
func (r *recordRules) asksWhatOneRefersTo(t *testing.T, p *rulePerson, row *madeRow, at int, turn inTurns, saw *tally) {
	t.Helper()
	for j, form := range forms {
		if !form.leadsOn() || !form.follows(row.kind) && !turn(j, 1) {
			continue
		}
		statement := form.over(row.kind.Name, []*madeRow{row})
		got := r.ask(t, p, fmt.Sprintf("paginate(%s, 50)", statement))
		whole := firstOf(t, got)
		if len(whole) == 0 {
			continue
		}
		saw.note(form.name)
		n := 1 + (at+j+slices.Index(r.askers, p))%3
		some := r.ask(t, p, fmt.Sprintf("paginate(%s, %d)", statement, n))
		assert.Equal(t, whole[:min(n, len(whole))], firstOf(t, some), "%s, as the %s over %s: %s%s", form.name, p.who(), some.route, some.statement, some.refused)
	}
}

// firstOf is the ids of the rows an answer is about, in its order, without the
// rows that they refer to.
func firstOf(t *testing.T, got asked) []string {
	t.Helper()
	type rows struct {
		Bundle struct {
			RootIds []string `json:"rootIds"`
		} `json:"bundle"`
	}
	var answer struct {
		rows
		Result rows `json:"result"`
	}
	if got.refused == "" {
		require.NoError(t, json.Unmarshal([]byte(got.text), &answer), got.text)
	}
	return append(append([]string{}, answer.Bundle.RootIds...), answer.Result.Bundle.RootIds...)
}

// theirs is the ids of the rows this person reads, of a kind or of every kind,
// as a client is sent them, in the order a page has them: the newest first.
func (r *recordRules) theirs(p *rulePerson, kind string, written map[string]time.Time) []string {
	var rows []*madeRow
	for _, row := range r.held {
		if (kind == "" || row.kind.Name == kind) && r.reads(p, row) {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b *madeRow) int {
		return cmp.Or(written[b.id].Compare(written[a.id]), cmp.Compare(a.id, b.id))
	})
	ids := []string{}
	for _, row := range rows {
		ids = append(ids, memqlengine.BareShortId(row.id))
	}
	return ids
}

// written is when each row of a kind, or of every kind, was written last, by its
// id.
func (r *recordRules) written(t *testing.T, kind string) map[string]time.Time {
	t.Helper()
	var rows []struct {
		ID string    `bun:"id"`
		At time.Time `bun:"at"`
	}
	require.NoError(t, r.db.NewRaw(`SELECT id, max("createdAt") AS at FROM "MemoryNodes" WHERE concept = ?0 OR ?0 = '' GROUP BY id`, kind).
		Scan(context.Background(), &rows))
	out := map[string]time.Time{}
	for _, row := range rows {
		out[row.ID] = row.At
	}
	return out
}

// inFront writes the sample rows of every kind once more, so that they stand in
// front of all others, with as many like each of them as are asked for. The rows
// of an open kind are written after them. Where the organization has an owner of its
// own there are as many like the first of a kind alone, which is one of the organization's.
func (r *recordRules) inFront(t *testing.T, like int) {
	t.Helper()
	r.takeStock(t)
	var rows []*madeRow
	add := func(row *madeRow, id string) {
		rows = append(rows, &madeRow{kind: row.kind, id: id, fields: row.fields})
	}
	for _, c := range r.kinds {
		if c.Name == anOpenKind || c.Name == "v1:rbac:role" {
			continue
		}
		for at, row := range r.samples(c) {
			if row.word == "" {
				continue
			}
			for i := range like - 1 {
				if r.apart && at > 0 {
					break
				}
				add(row, fmt.Sprintf("%sand%d", row.id, i))
			}
			add(row, row.id)
		}
	}
	for _, row := range r.rows[anOpenKind] {
		add(row, row.id)
	}
	var nodes []concept.MemoryNode
	for _, row := range rows {
		payload, err := json.Marshal(row.fields)
		require.NoError(t, err)
		nodes = append(nodes, concept.MemoryNode{
			ID: row.id, Concept: row.kind.Name, Type: "object", CreatedAt: time.Now(), CreatedBy: "system:test",
			Schema: json.RawMessage(`{}`), Payload: payload, Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
		})
	}
	for part := range slices.Chunk(nodes, 200) {
		_, err := r.db.NewInsert().Model(&part).Exec(context.Background())
		require.NoError(t, err)
	}
	for _, c := range r.kinds {
		r.app.engine.InvalidateCacheForConcept(c.Name)
	}
}
