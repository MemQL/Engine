package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/memql/rowauthztest"
)

// THE ROWS EVERYBODY ASKS ABOUT, AND WHAT THEIR KINDS SAY.
//
// The rows are made from the schema of each kind the node loaded, so a kind
// has them the day it is declared. Every text a row holds begins with a word of
// that row's own, which is its id too, and so does the name of its maker. So no
// two rows say the same, and an answer tells whose rows it shows, which of their
// fields, and who made them.

// madeRow is one of them, or one the node stored itself.
type madeRow struct {
	kind *concept.Concept
	id   string // as it is stored
	word string // the row's own, also its bare id. "" for one of the node's
	// whose is the person this row names as theirs: "" where it names nobody,
	// and where the kind has no field for one.
	whose  string
	fields map[string]any
}

// aText says where a text stands.
type aText struct {
	row   *madeRow
	field string
}

// ownWord finds the rows' words, and the field after one, in what a client was
// sent. A word alone is a reference from another row.
var ownWord = regexp.MustCompile(`held\d+x(\.[A-Za-z0-9_.]+)?`)

const (
	itsMaker = "createdBy" // what the word of a row stands before in the name of its maker

	primaryAccount = "self"

	aTime   = "2031-01-01T00:00:00Z"
	laterOn = "2099-01-01T00:00:00Z" // later than every time a row holds
)

// recordRules is a node with a few rows of every kind on it, and what the
// kinds, the queries and the mutations say about who may read and write them.
type recordRules struct {
	*ruleNode
	kinds []*concept.Concept // by name
	calls []*memqlengine.Function
	rows  map[string][]*madeRow // by kind
	word  map[string]*madeRow
	// held is every row the node holds, the made ones and its own, by the id it
	// is stored under (takeStock).
	held map[string]*madeRow
	// askers are a person of each role, and one of each other name a role has.
	askers []*rulePerson
	// others are two people nobody asks as: one of the highest role that more
	// than one person holds and one of the lowest, so that a rule by rank has
	// both sides.
	others []*rulePerson
	ranks  map[string]int
	holds  map[string]bool // "<role>/<verb>/<resource>", as the roles are seeded
	// said are the texts of the node's own rows that stand in no other (tells).
	said map[string]aText

	// apart says that the instance's own account has an owner of its own (ownedByTwo).
	apart bool
	// byPlace says that places decide, and who may do what stands in the tables of
	// record_rules_by_place_db_test.go.
	byPlace bool
	// in is the role that an account gave each of its people, by the account's bare id
	// and the person's id, where a test puts somebody into one. subjects are the
	// people whom its calls are about, and elsewhere some of them with an account that
	// they are not in (arrange).
	in                  map[string]map[string]auth.AccountRole
	subjects, elsewhere []*aSubject
	// upTo is the last line read of what the store has written down, and telling are
	// the goroutines that told somebody of something before it began (writesDown).
	upTo    int64
	telling map[string]bool
	// cursors are places from which a list is read on: before every row, and in the
	// middle of the rows of each kind that calls read to decide (placesCursors).
	cursors []aCursor

	// known are the versions changedBy has given, since is the newest of them,
	// and user is the person behind each name a version is written by.
	known map[string]bool
	since time.Time
	user  map[string]string
}

func newRecordRules(t *testing.T) *recordRules { return newRecordRulesOf(t, ownedByOne) }

// newRecordRulesOf is that for an instance with one owner, or with two. The rules of a kind
// tell people apart by their roles, which decide where places do not.
func newRecordRulesOf(t *testing.T, apart bool) *recordRules {
	t.Helper()
	rolesDecide(t)
	if apart {
		takesOrders(t)
	}
	r := emptyRecordRules(t)
	r.apart = apart
	r.others = []*rulePerson{r.someone(t, "developer"), r.someone(t, "reader")}
	if apart {
		r.askers = append(r.everyone(), r.handsOver(t)...)
	} else {
		r.askers = append(r.everyone(), r.someone(t, "user"), r.someone(t, "viewer"))
	}
	r.fills(t)
	return r
}

func emptyRecordRules(t *testing.T) *recordRules {
	t.Helper()
	return &recordRules{ruleNode: startRuleNode(t), rows: map[string][]*madeRow{}, word: map[string]*madeRow{}, in: map[string]map[string]auth.AccountRole{}}
}

// fills reads what there is to ask about from the node, and makes the rows.
func (r *recordRules) fills(t *testing.T) {
	t.Helper()
	for _, c := range concept.All() {
		r.kinds = append(r.kinds, c)
	}
	sort.Slice(r.kinds, func(i, j int) bool { return r.kinds[i].Name < r.kinds[j].Name })
	r.app.engine.Functions().Range(func(_ string, fn *memqlengine.Function) bool {
		r.calls = append(r.calls, fn)
		return true
	})
	sort.Slice(r.calls, func(i, j int) bool { return callName(r.calls[i]) < callName(r.calls[j]) })
	r.readRoles(t)
	if r.apart || r.byPlace {
		r.filesNothing(t) // a row that is in no account stays in none, where who reads it goes by the account
	}
	r.makeRows(t)
}

// callName is a construct as a statement and a failure name it.
func callName(fn *memqlengine.Function) string {
	return memqlengine.QualifyConstruct(memqlengine.ConstructNamespaceForOrigin(fn.Origin), fn.Name)
}

// readRoles takes the ladder and what each role holds from the seeded rows.
func (r *recordRules) readRoles(t *testing.T) {
	t.Helper()
	r.ranks, r.holds = map[string]int{}, map[string]bool{}
	slugs := map[string][]string{}
	for _, row := range r.stored(t, "v1:rbac:role") {
		slug, _ := row["slug"].(string)
		rank, _ := row["rank"].(float64)
		slugs[slug] = []string{slug}
		aliases, _ := row["aliases"].([]any)
		for _, alias := range aliases {
			slugs[slug] = append(slugs[slug], fmt.Sprint(alias))
		}
		for _, name := range slugs[slug] {
			r.ranks[name] = int(rank)
		}
	}
	denied := map[string]bool{}
	for _, row := range r.stored(t, "v1:rbac:capability") {
		for _, name := range slugs[fmt.Sprint(row["roleSlug"])] {
			held := fmt.Sprintf("%s/%s/%s", name, row["verb"], row["resourceType"])
			if row["effect"] == "deny" {
				denied[held] = true
			} else {
				r.holds[held] = true
			}
		}
	}
	maps.DeleteFunc(r.holds, func(held string, _ bool) bool { return denied[held] })
	for _, p := range r.askers {
		require.NotZero(t, r.ranks[p.role], "the seeded ladder has no rung for %s", p.role)
	}
}

// makeRows puts the rows of every kind into the store as they stand: who may
// write one is what the test asks later.
//
// A kind gets one for each value of its enums: each with every field set and every
// yes or no a yes, and again with the optional times empty and every one a no. The
// two others own them in turn. One more for each query of the kind says what that
// asks for, so that the query finds it. A kind whose rows name a person as theirs
// gets one that names nobody, one that says it is nobody's, and some of each
// person's who asks. Where the organization has an owner of its own, and where places decide,
// one of nobody's and one of each person's are recorded under it besides, and where places
// decide as many under a client's account.
func (r *recordRules) makeRows(t *testing.T) {
	t.Helper()
	next := 0
	var only []string // the ids of rows there is one of, by a name of their own
	var fill []func() // once every row has its id, so that one can name any other
	add := func(c *concept.Concept, choice map[string]any, sparse bool, whose *rulePerson) {
		next++
		row := &madeRow{kind: c, word: fmt.Sprintf("held%dx", next)}
		row.id = c.Name + ":" + row.word
		if len(only) > 0 {
			row.id, only = c.Name+":"+only[0], only[1:]
		}
		r.rows[c.Name], r.word[row.word] = append(r.rows[c.Name], row), row
		fill = append(fill, func() { row.fields = r.fieldsOf(t, c, row.word, choice, sparse, whose) })
		switch field := personField(c); {
		case field == langparser.RowAuthzSelfOwnedField:
			row.whose = row.id
		case field != "" && whose != nil:
			row.whose = whose.user
		}
	}
	for _, c := range r.kinds {
		some := choices(t, c)
		for only = r.onlyIds(t, c); len(only) > 0; {
			add(c, some[0], false, r.others[0])
		}
		for i, choice := range some {
			add(c, choice, false, r.others[i%2])
			add(c, choice, true, r.others[(i+1)%2])
		}
		for _, texts := range r.asksFor(t, c) {
			add(c, texts, false, r.others[0])
		}
		if field := personField(c); field != "" && field != langparser.RowAuthzSelfOwnedField {
			some = some[:min(len(some), 12)]
			add(c, some[0], false, nil)
			add(c, some[0], false, nil)
			nobodys := r.rows[c.Name][len(r.rows[c.Name])-1]
			fill = append(fill, func() { nobodys.fields[field] = "" })
			for _, p := range r.askers {
				add(c, some[0], true, p)
				for _, choice := range some {
					add(c, choice, false, p)
				}
			}
			under := func(account func() any) {
				for _, p := range append([]*rulePerson{nil}, r.askers...) {
					add(c, some[0], false, p)
					its := r.rows[c.Name][len(r.rows[c.Name])-1]
					fill = append(fill, func() { its.fields["accountId"] = account() })
				}
			}
			if (r.apart || r.byPlace) && c.AccountScoped() {
				under(func() any { return r.rows[c.Name][0].fields["accountId"] })
			}
			if r.byPlace && c.AccountScoped() {
				under(func() any { return r.rows[clientAccount][0].id })
			}
		}
	}
	for _, one := range fill {
		one()
	}
	var nodes []concept.MemoryNode
	for _, c := range r.kinds {
		for _, row := range r.rows[c.Name] {
			payload, err := json.Marshal(row.fields)
			require.NoError(t, err)
			nodes = append(nodes, concept.MemoryNode{
				ID: row.id, Concept: c.Name, Type: "object", CreatedAt: time.Now(), CreatedBy: row.word + "." + itsMaker,
				Schema: json.RawMessage(`{}`), Payload: payload, Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
			})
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

// onlyIds are the rows a mutation of the kind names itself, the way it names
// the one row of the instance's settings. A row that the node stored when it
// started is there already.
func (r *recordRules) onlyIds(t *testing.T, c *concept.Concept) []string {
	t.Helper()
	var out []string
	stored := r.stored(t, c.Name)
	for _, fn := range r.calls {
		if fn.MutationTemplate == nil || fn.BoundConcept != c.Name {
			continue
		}
		if id, ok := fn.MutationTemplate.IDTemplate.(ast.ExpressionNode); ok {
			named, err := strconv.Unquote(ast.FormatExpr(id))
			named = memqlengine.BareShortId(named)
			if err == nil && !slices.Contains(out, named) && stored[c.Name+":"+named] == nil {
				out = append(out, named)
			}
		}
	}
	return out
}

// asksFor is what each query of the kind compares fields with: the first text for
// each, the name of a setting, say, or the values of two enums at once.
func (r *recordRules) asksFor(t *testing.T, c *concept.Concept) []map[string]any {
	t.Helper()
	var out []map[string]any
	schema := schemaOf(t, c)
	for _, fn := range r.queriesOf(c) {
		texts := map[string]any{}
		for _, found := range aFieldIsAText.FindAllStringSubmatch(fn.ExprSource, -1) {
			if field, text := found[1], found[2]; schema[field] != nil && texts[field] == nil {
				texts[field] = text
			}
		}
		if len(texts) > 0 && !slices.ContainsFunc(out, func(other map[string]any) bool { return maps.Equal(texts, other) }) {
			out = append(out, texts)
		}
	}
	return out
}

var aFieldIsAText = regexp.MustCompile(`row\.(\w+)\s*(?:==|in)\s*\[?\s*"([^"]+)"`)

// personField is the field that names whose a row is: the one its kind's
// declaration compares with the caller, or userId where it compares none.
func personField(c *concept.Concept) string {
	if c.RowAuthz != nil && c.RowAuthz.Tier == langparser.RowAuthzOwned {
		return c.RowAuthz.Owner
	}
	for _, rel := range c.Relationships {
		if rel.Field == "userId" && rel.TargetConcept == personKind {
			return rel.Field
		}
	}
	return ""
}

// schemaOf is the kind's fields as its schema describes them.
func schemaOf(t *testing.T, c *concept.Concept) map[string]map[string]any {
	t.Helper()
	raw, err := c.DefinitionSchema()
	require.NoError(t, err, c.Name)
	var schema struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema), c.Name)
	return schema.Properties
}

// choices is what the rows of a kind say in its enums: each value of each has one
// that says it. A kind without any has one that says nothing.
func choices(t *testing.T, c *concept.Concept) []map[string]any {
	t.Helper()
	enums, most := map[string][]any{}, 1
	for field, schema := range schemaOf(t, c) {
		if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
			enums[field], most = values, max(most, len(values))
		}
	}
	out := make([]map[string]any, most)
	for i := range out {
		out[i] = map[string]any{}
		for field, values := range enums {
			out[i][field] = values[i%len(values)]
		}
	}
	return out
}

// fieldsOf fills a row. A field that refers to a person names whose they are.
// One that refers to another kind names a row of it. The rows of the two others
// are recorded under the primary account where their kind records one, and the
// rest under none.
func (r *recordRules) fieldsOf(t *testing.T, c *concept.Concept, word string, choice map[string]any, sparse bool, whose *rulePerson) map[string]any {
	t.Helper()
	person := r.others[0]
	if whose != nil && slices.Contains(r.others, whose) {
		person = whose
	}
	targets := map[string]string{}
	for _, rel := range c.Relationships {
		targets[rel.Field] = rel.TargetConcept
	}
	fields := map[string]any{}
	for field, schema := range schemaOf(t, c) {
		switch target := targets[field]; {
		case field == "separateOwnership":
			continue // the instance's own account alone says that, and the node stored it
		case field == personField(c):
			if whose != nil {
				fields[field] = whose.user
			}
		case target == personKind:
			fields[field] = person.user
		case strings.HasSuffix(target, ":account"), field == "accountId":
			if sparse || !slices.Contains(r.others, whose) {
				continue
			}
			fields[field] = primaryAccount
			if target != "" {
				fields[field] = target + ":" + primaryAccount
			}
		case target != "":
			if made := r.rows[target]; len(made) > 0 {
				fields[field] = made[0].id
			}
		default:
			if value, set := made(field, schema, choice, word, sparse); set {
				fields[field] = value
			}
		}
	}
	return fields
}

// made is a value the field's schema admits: a text in the row's own words, a
// time, a number.
func made(field string, schema map[string]any, choice map[string]any, word string, sparse bool) (any, bool) {
	if value, chosen := choice[field]; chosen {
		return value, true
	}
	if alternatives, ok := schema["oneOf"].([]any); ok && len(alternatives) > 0 {
		if chooses, _ := schema["x-discriminator"].(string); chooses != "" {
			for _, entry := range alternatives {
				if alternative, _ := entry.(map[string]any); alternative["title"] == choice[chooses] {
					return made(field, alternative, choice, word, sparse)
				}
			}
		}
		if sparse {
			return "", true // a time not set yet
		}
		first, _ := alternatives[0].(map[string]any)
		return made(field, first, choice, word, sparse)
	}
	switch schema["type"] {
	case "string":
		if schema["format"] == "date-time" || strings.HasSuffix(field, "At") {
			return aTime, true
		}
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(field, "s")), "domain") {
			return word + ".domain", true // one name, wherever a row says its domain
		}
		return word + "." + field, true
	case "integer", "number":
		if sparse {
			return 9, true
		}
		return 1, true
	case "boolean":
		return !sparse, true
	case "array":
		items, _ := schema["items"].(map[string]any)
		value, set := made(field, items, choice, word, sparse)
		if !set {
			return []any{}, true
		}
		return []any{value}, true
	case "object":
		out := map[string]any{}
		properties, _ := schema["properties"].(map[string]any)
		for name, entry := range properties {
			property, _ := entry.(map[string]any)
			if value, set := made(name, property, nil, word, sparse); set {
				out[name] = value
			}
		}
		return out, true
	}
	return nil, false
}

// at follows a path into a row's fields.
func (m *madeRow) at(path string) any {
	if m == nil {
		return nil
	}
	if path == "id" {
		return memqlengine.BareShortId(m.id)
	}
	var value any = m.fields
	for _, part := range strings.Split(path, ".") {
		object, _ := value.(map[string]any)
		value = object[part]
	}
	return value
}

// fieldsWith are the fields, by path, in which a text of the row's own stands.
func (m *madeRow) fieldsWith(text string) []string {
	if text == itsMaker || m.word == "" {
		return []string{text}
	}
	var out []string
	var look func(path string, value any)
	look = func(path string, value any) {
		switch value := value.(type) {
		case string:
			if value == m.word+"."+text {
				out = append(out, path)
			}
		case []any:
			for _, one := range value {
				look(path, one)
			}
		case map[string]any:
			for name, one := range value {
				look(strings.TrimPrefix(path+"."+name, "."), one)
			}
		}
	}
	look("", m.fields)
	return out
}

// tells are the fields of the node's own rows by whose texts an answer is known to tell of
// one: who somebody is, how to reach them and when they were born, and with what and
// until when they are signed in. The digests of what one signs in with do so too.
var tells = map[string][]string{
	personKind:  {"displayName", "primaryEmail", "phone", "birthdate"},
	sessionKind: {"clientLabel", "expiresAt"},
}

// takeStock learns every row the node holds.
func (r *recordRules) takeStock(t *testing.T) {
	t.Helper()
	r.held, r.said = map[string]*madeRow{}, map[string]aText{}
	for _, c := range r.kinds {
		for _, row := range r.rows[c.Name] {
			r.held[row.id] = row
		}
		for id, fields := range r.stored(t, c.Name) {
			if r.held[id] != nil {
				continue
			}
			row := nodesOwn(c, id, fields)
			r.held[id] = row
			for field, value := range fields {
				if text, _ := value.(string); text != "" && (slices.Contains(tells[c.Name], field) || whatOneSignsInWith.MatchString(field)) {
					r.said[text] = aText{row, field}
				}
			}
		}
	}
	for id, row := range r.held {
		raw, err := json.Marshal(row.fields)
		require.NoError(t, err)
		maps.DeleteFunc(r.said, func(text string, stands aText) bool {
			return stands.row.id != id && strings.Contains(string(raw), text)
		})
	}
}

// nodesOwn is a row the node stored itself.
func nodesOwn(c *concept.Concept, id string, fields map[string]any) *madeRow {
	row := &madeRow{kind: c, id: id, fields: fields}
	switch field := personField(c); field {
	case "":
	case langparser.RowAuthzSelfOwnedField:
		row.whose = id
	default:
		if whose, _ := fields[field].(string); whose != "" {
			row.whose = personKind + ":" + memqlengine.BareShortId(whose)
		}
	}
	return row
}

// samples are the rows of a kind that differ in who may read them: one of each
// person's, those of nobody's, and a person's own row where the kind is people.
func (r *recordRules) samples(c *concept.Concept) []*madeRow {
	seen := map[string]bool{}
	var out []*madeRow
	for _, row := range r.rows[c.Name] {
		_, named := row.at(personField(c)).(string)
		whose := fmt.Sprint(row.whose, named)
		if r.apart || r.byPlace {
			whose = fmt.Sprint(whose, row.at("accountId"))
		}
		if row.whose == row.id && len(out) < 2 || row.whose != row.id && !seen[whose] {
			seen[whose] = true
			out = append(out, row)
		}
	}
	for _, p := range r.askers {
		if c.Name == personKind && !slices.Contains(out, r.held[p.user]) {
			out = append(out, r.held[p.user])
		}
	}
	return out
}

// rank says whether the person stands at a role or above it.
func (r *recordRules) rank(p *rulePerson, role string) bool {
	return r.ranks[role] > 0 && r.ranks[p.role] >= r.ranks[role]
}

// reads is what the row's kind says about who reads it: whether this person
// does, by what they are. The rows a kind leaves to the gate of a query are
// asked with the queries.
func (r *recordRules) reads(p *rulePerson, row *madeRow) bool {
	if r.byPlace {
		return r.readsByPlace(p, row)
	}
	says := row.kind.RowAuthz
	if says == nil {
		return false // it does not say who reads it
	}
	account, _ := row.at(says.Account).(string)
	switch account = memqlengine.BareShortId(account); {
	case r.closed(p, row):
		return false
	case row.kind.Name == clientAccount && (r.isIn(p.user, memqlengine.BareShortId(row.id)) || row.whose == p.user && r.rankOf(p.user) >= r.ranks["admin"]):
		return true // whoever is in an account reads it, and so does its owner who looks after the instance, with a badge too
	case row.kind.Name == clientAccount && !r.rank(p, "admin"):
		return false // and below an operator nobody reads another one
	case row.kind.Name == clientAccount && r.rank(p, "developer"):
		return true // an account is looked after by every operator of this rank
	case account != "" && account != primaryAccount && r.in[account] != nil:
		return r.in[account][p.user] != "" // a client's own people read its rows, and nobody for the rank they hold here
	}
	switch says.Tier {
	case langparser.RowAuthzPublic:
		return true
	case langparser.RowAuthzClusterOwner:
		return p.role == "owner" || r.rank(p, says.RankFloor)
	case langparser.RowAuthzOwned:
		if says.ClusterOwnerBypass && p.role == "owner" || r.rank(p, says.RankFloor) || row.whose == p.user {
			return true
		}
		owner := ""
		if row.whose != "" {
			owner = fmt.Sprint(r.held[row.whose].at("role"))
		}
		if owner == "developer" && p.role == owner {
			return false // no developer is shown what is another one's
		}
		if account != "" {
			return r.rank(p, "admin") || r.place(p.user, account) > 0 // an account's rows are its people's, and the primary account's are the operators' too
		}
		if owner != "" {
			return says.RankVisible && r.rank(p, owner)
		}
		_, named := row.at(says.Owner).(string)
		return says.RankVisible && named && r.rank(p, says.Unowned)
	}
	return false
}

// toldWhoMade is what the row's kind says about who is told its maker: whoever
// reads the row, and of a kind that is open to everybody whoever reads people.
func (r *recordRules) toldWhoMade(p *rulePerson, row *madeRow) bool {
	if r.byPlace && row.kind.RowAuthz.Tier == langparser.RowAuthzPublic {
		return tellsWhoMade.names(p)
	}
	says := row.kind.RowAuthz
	return says == nil || says.Tier != langparser.RowAuthzPublic || r.holds[p.role+"/read/principal"]
}

// writes is what the kind says about who writes it with no mutation: whether
// this person does. row is nil for a new row, which is theirs where rows have
// an owner.
func (r *recordRules) writes(p *rulePerson, c *concept.Concept, row *madeRow) bool {
	if !r.holds[p.role+"/create/data"] {
		return false // the role writes nothing
	}
	says := c.RowAuthz
	switch {
	case c.ServerWritten:
		return c.ClusterOwnerWritten && p.role == "owner"
	case says == nil, says.Tier == langparser.RowAuthzPublic, says.Tier == langparser.RowAuthzGatedQueries:
		return false // it does not say who writes it
	case p.role == "owner":
		return true
	case says.Tier == langparser.RowAuthzOwned:
		return row == nil || row.whose == p.user
	}
	return false
}

// runsTheInstance are the constructs that are the owner's where roles decide, whatever right
// their definitions ask for: that one says who else may where places do.
var runsTheInstance = []string{
	"identity.recentAuthActivity", "identity.setAuthoredAutomationsEnabled", "platform.setGlobalVariable", "platform.setPartitionVariable",
}

// mayCall says whether a construct answers this person at all.
func (r *recordRules) mayCall(p *rulePerson, fn *memqlengine.Function) bool {
	if r.byPlace {
		return callsByPlace.names(p, callName(fn))
	}
	if fn.ServerOnly {
		return false
	}
	if slices.Contains(runsTheInstance, callName(fn)) {
		return r.rank(p, "owner")
	}
	if fn.RequiresRank != "" && !r.rank(p, fn.RequiresRank) {
		return false
	}
	asks := fn.RequiresCapability
	return asks.Verb == "" && asks.Resource == "" || r.holds[fmt.Sprintf("%s/%s/%s", p.role, asks.Verb, asks.Resource)]
}

// gated says whether a query says itself who may call it.
func gated(fn *memqlengine.Function) bool {
	return fn.ServerOnly || fn.RequiresRank != "" || fn.RequiresCapability.Verb != ""
}

// comparedWith is the field of a row that each argument of a query is compared
// with. A query that shows somebody the rows of others is on the list of those, and
// the list says it, whatever stands in the filter. Any other says it in its filter,
// whichever of the two stands first there.
func comparedWith(fn *memqlengine.Function) map[string]string {
	compared := map[string]string{}
	for arg, fields := range rowauthztest.Reads[callName(fn)].Whose {
		compared[arg], _, _ = strings.Cut(fields, " ")
	}
	if fn.V1Filter == nil {
		return compared // it shows every row
	}
	compare := func(one, other ast.ExpressionNode) {
		for _, sides := range [][2]ast.ExpressionNode{{one, other}, {other, one}} {
			fields := readsOf(sides[0], fn.V1Filter.Params[0])
			for _, arg := range readsOf(sides[1], "args") {
				if len(fields) > 0 && compared[arg] == "" {
					compared[arg] = fields[0]
				}
			}
		}
	}
	ast.WalkV1(fn.V1Filter.Body, func(n ast.ExpressionNode) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if n.Op != "&&" && n.Op != "||" {
				compare(n.Left, n.Right)
			}
		case *ast.CallExpr:
			for _, arg := range n.Args {
				if n.Receiver != nil {
					compare(n.Receiver, arg)
				}
			}
		}
		return true
	})
	return compared
}

// readsOf is what an expression reads of the row or of the arguments, by path.
func readsOf(n ast.ExpressionNode, root string) []string {
	var out []string
	ast.WalkV1(n, func(n ast.ExpressionNode) bool {
		var path []string
		for {
			member, ok := ast.Unparen(n).(*ast.MemberExpr)
			if !ok {
				break
			}
			path = append([]string{member.Field}, path...)
			n = member.Object
		}
		if name, ok := ast.Unparen(n).(*ast.IdentExpr); ok && name.Name == root && len(path) > 0 {
			out = append(out, strings.Join(path, "."))
			return false
		}
		return true
	})
	return out
}

// byId are the arguments by which a query finds rows by their own ids.
func byId(fn *memqlengine.Function) []string {
	compared := comparedWith(fn)
	var out []string
	for _, arg := range argsOf(fn) {
		if compared[arg.Name] == "id" {
			out = append(out, arg.Name)
		}
	}
	return out
}

// whoseRows is what the rows have in common that a query answers with: by argument,
// the fields of a row of which one holds what the call says there. The list says it
// for a query that shows somebody the rows of others, and a query that finds a row
// by its id is about that row.
func whoseRows(fn *memqlengine.Function) map[string]string {
	whose := map[string]string{}
	for _, id := range byId(fn) {
		whose[id] = "id"
	}
	maps.Copy(whose, rowauthztest.Reads[callName(fn)].Whose)
	return whose
}

// isAskedFor says whether a row is one of those that a call is about.
func isAskedFor(fn *memqlengine.Function, args map[string]any, row *madeRow) bool {
	for arg, fields := range whoseRows(fn) {
		if args[arg] == nil {
			continue // the call does not name any
		}
		asked := shortIds(args[arg])
		if row.kind.Name != fn.BoundConcept || !slices.ContainsFunc(strings.Fields(fields), func(field string) bool {
			return slices.ContainsFunc(shortIds(row.at(field)), func(held string) bool { return slices.Contains(asked, held) })
		}) {
			return false
		}
	}
	return true
}

// shortIds is a value or a list of them, each without the kind that an id may say.
func shortIds(value any) []string {
	values, several := value.([]any)
	if !several {
		values = []any{value}
	}
	out := make([]string, len(values))
	for i, one := range values {
		out[i] = memqlengine.BareShortId(fmt.Sprint(one))
	}
	return out
}

// withoutAnId are the calls of a query for this row that do not say which row it
// is: with nothing in the id's place, with an empty text and with an empty list.
func withoutAnId(fn *memqlengine.Function, row *madeRow) []string {
	var out []string
	for _, id := range byId(fn) {
		if rowauthztest.NarrowedByIds[callName(fn)] == id {
			continue
		}
		args := askingFor(fn, row)
		delete(args, id)
		out = append(out, rendered("query", callName(fn), args))
		for _, empty := range []any{"", []any{}} {
			args[id] = empty
			out = append(out, rendered("query", callName(fn), args))
		}
	}
	return out
}

// listedFields are those that the list has for the shape of a query.
func listedFields(fn *memqlengine.Function) []string {
	return strings.Fields(rowauthztest.Shapes[rowauthztest.Reads[callName(fn)].Shape])
}

// mayName says whether a query answers with something of this name. A field goes by
// the last part of its path there.
func mayName(fn *memqlengine.Function, name string) bool {
	return slices.ContainsFunc(listedFields(fn), func(field string) bool { return field[strings.LastIndex(field, ".")+1:] == name })
}

// mayShow says whether a text of a row stands in one of the fields that a query
// answers with. A field that is on the list as a whole has all its parts there.
func mayShow(fn *memqlengine.Function, row *madeRow, text string) bool {
	return slices.ContainsFunc(row.fieldsWith(text), func(path string) bool {
		return slices.ContainsFunc(listedFields(fn), func(field string) bool { return path == field || strings.HasPrefix(path, field+".") })
	})
}

// callFor is a call that asks a query for this row.
func callFor(fn *memqlengine.Function, row *madeRow) string {
	return rendered("query", callName(fn), askingFor(fn, row))
}

// askingFor is what the arguments of a query say when it is asked for this row.
func askingFor(fn *memqlengine.Function, row *madeRow) map[string]any {
	compared := comparedWith(fn)
	args := map[string]any{}
	for _, arg := range argsOf(fn) {
		value := row.at(compared[arg.Name])
		if compared[arg.Name] == "" {
			value = row.at(arg.Name)
		}
		if several, ok := value.([]any); ok && len(several) > 0 && !strings.HasPrefix(arg.Type, "array") && !strings.HasPrefix(arg.Type, "[]") {
			value = several[0]
		}
		lower := strings.ToLower(arg.Name)
		switch {
		case compared[arg.Name] == "createdAt", strings.HasPrefix(lower, "asof"), strings.HasSuffix(lower, "than"), strings.HasSuffix(lower, "before"):
			value = laterOn
		case strings.HasPrefix(arg.Type, "bool"):
			value = true
		case strings.HasPrefix(arg.Type, "array"), strings.HasPrefix(arg.Type, "[]"):
			value = []any{value}
		case value == nil && arg.Optional:
			continue
		case value == nil:
			value = row.at("id")
		}
		args[arg.Name] = value
	}
	return args
}

func argsOf(fn *memqlengine.Function) []*memqlengine.FunctionArgsField {
	if fn.ArgsSchema == nil {
		return nil
	}
	return fn.ArgsSchema.Fields
}

// rendered is a call as a client writes one.
func rendered(kind, name string, args map[string]any) string {
	parts := make([]string, 0, len(args))
	for _, name := range slices.Sorted(maps.Keys(args)) {
		raw, err := json.Marshal(args[name])
		if err != nil {
			panic(err)
		}
		parts = append(parts, name+": "+string(raw))
	}
	return fmt.Sprintf("%s %s(%s)", kind, name, strings.Join(parts, ", "))
}
