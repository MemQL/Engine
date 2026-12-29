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
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHO WRITES A RECORD, ASKED OF EVERY KIND THERE IS.
//
// The kinds, their mutations and who may call one are read from the node's own
// registry, so a kind or a mutation declared tomorrow is asked without anybody
// adding it here. A person of each role puts each write to the node, over both
// of its routes, and the store decides: a row that changed has to be one the
// declarations let that person write, and a write that is not theirs has to be
// refused for a rule.

// ruleSentences are what such a refusal says. One that says none of them is an
// accident of the statement, a field that is missing say, and shows no rule.
var ruleSentences = []string{
	"@serverWritten requires internal origin",
	"makes a new row, and",
	"row-authz: creating a ",
	"is not this caller's (",
	"is server-only and cannot be called by a client",
	"holds no create capability on the data plane",
	"a client writes no credential of type",
	"a personal access token is made and ended by its person",
	"permissions are not given this way here", // places do not decide
	"there is one organization, and what",     // and here they do
	auth.PersonSessionRequired,
}

// noSuchRow is what a tier says of a change to a row that is not there, which is
// a rule's answer where the statement names a new row and an accident elsewhere.
const noSuchRow = "cannot resolve its target cannot be authorized"

var (
	capabilityRefused = regexp.MustCompile(`requires the \S+ on \S+ capability`)
	rankRefused       = regexp.MustCompile(`requires the \\*"\w+\\*" role or above`)
)

func namesARule(refusal string) bool {
	return capabilityRefused.MatchString(refusal) || rankRefused.MatchString(refusal) ||
		slices.ContainsFunc(ruleSentences, func(sentence string) bool { return strings.Contains(refusal, sentence) })
}

// aWrite is one way of writing a kind: with no mutation, or with one.
type aWrite struct {
	what string
	kind *concept.Concept
	with *memqlengine.Function // nil for a write that names no mutation
	made bool                  // it names a new row each time
	// as gives the statement of this person, with another number n each time.
	as func(p *rulePerson, n int) string
}

func TestARecordIsWrittenByWhomItsKindNames(t *testing.T) {
	aRecordIsWrittenByWhomItsKindNames(t, newRecordRules(t))
}

func aRecordIsWrittenByWhomItsKindNames(t *testing.T, r *recordRules) {
	wrote := map[string]bool{}  // "<role> <mutation>" of everybody who wrote with one
	last := map[string]string{} // and what the node said last to somebody it is for
	next := 0
	for _, c := range r.kinds {
		if c.Name == personKind {
			r.closeAccounts(t, r.askers[1:])
		}
		t.Run(c.Name, func(t *testing.T) {
			if !c.ServerWritten && c.RowAuthz != nil && !r.apart {
				require.Empty(t, c.RowAuthz.Account, "the people of an account write this kind too: say in lets which of its rows, and that a row stays whose it is")
			}
			before, said := r.stored(t, c.Name), map[string]bool{}
			for _, w := range r.writesOf(t, c) {
				// Each of them by both routes, and all of them at once.
				asked, answers := make([][2]string, len(r.askers)), make([][2]ruleAnswer, len(r.askers))
				var everybody sync.WaitGroup
				for i, p := range r.askers {
					next += 2
					asked[i] = [2]string{w.as(p, next), w.as(p, next+1)}
					// A mutation that names no row says the same of each.
					again := p.user + asked[i][1]
					if said[again] {
						asked[i] = [2]string{}
						continue
					}
					said[again] = true
					everybody.Go(func() {
						answers[i] = [2]ruleAnswer{p.overTheStream(t, asked[i][0]), p.overHTTP(t, asked[i][1])}
					})
				}
				everybody.Wait()
				changed := r.changedBy(t)
				for i, p := range r.askers {
					if asked[i][0] == "" {
						continue
					}
					for _, version := range changed[p.user] {
						if !r.lets(p, w, version, before[version.id]) {
							t.Errorf("%s: the %s wrote %s %s, which is not theirs to write: %s", w.what, p.who(), version.kind, version.id, asked[i])
						} else if w.with != nil {
							wrote[p.who()+" "+callName(w.with)] = true
						} else {
							wrote[p.who()+" "+c.Name] = true
						}
						switch {
						case version.id == clientAccount+":"+primaryAccount:
							wrote[p.who()+itsRecord] = true
						case isTheOrganizations(version.fields) && !isTheOrganizations(before[version.id]):
							wrote[p.who()+itsRows] = true
						}
					}
					if r.mayWrite(p, w) {
						// Refused or not, for this row or that value: what changed is
						// judged above.
						if w.with != nil {
							last[p.who()+" "+callName(w.with)] = asked[i][1] + ": " + answers[i][1].text + answers[i][1].refused
						}
						continue
					}
					for by, answer := range answers[i] {
						assert.True(t, namesARule(answer.refused) || w.made && strings.Contains(answer.refused, noSuchRow), "%s, as the %s over %s: %s was not refused for a rule: %s%s",
							w.what, p.who(), answer.route, asked[i][by], answer.text, answer.refused)
					}
				}
				if len(changed) > 0 {
					before = r.stored(t, c.Name)
				}
			}
		})
	}
	if r.apart {
		for _, p := range r.askers {
			// Whoever may, did. So whoever was refused it was refused for want of a place there.
			assert.Equal(t, r.rank(p, "developer") && r.manages(p, primaryAccount), wrote[p.who()+itsRecord], "the %s%s", p.who(), itsRecord)
			files := slices.ContainsFunc(r.kinds, func(c *concept.Concept) bool {
				return !c.ServerWritten && c.AccountScoped() && r.mayFile(p, c, map[string]any{"accountId": primaryAccount}, nil)
			})
			assert.Equal(t, r.holds[p.role+"/create/data"] && files, wrote[p.who()+itsRows], "the %s%s", p.who(), itsRows)
		}
	}
	if r.byPlace {
		for _, p := range r.askers {
			for _, c := range r.kinds {
				assert.Equal(t, mayWriteByPlace(p, aWrite{kind: c}), wrote[p.who()+" "+c.Name], "the %s wrote %s with no mutation", p.who(), c.Name)
			}
		}
	}
	// The other side: whoever a mutation is for wrote with it, so none of the
	// refusals above is one of a statement that nobody could have made. The
	// cluster's one owner is told no once, about something of their own: their
	// account stays while nobody else owns the cluster. So does that of an owner
	// of the organization alone, until they have handed it on.
	for _, c := range r.kinds {
		for _, fn := range r.mutationsOf(c) {
			for _, p := range r.askers {
				if r.mayWrite(p, aWrite{kind: c, with: fn}) {
					who := p.who() + " " + callName(fn)
					stays := p == r.owner && strings.Contains(last[who], memqlengine.CodeLastOwner) ||
						r.in[primaryAccount][p.user] == auth.AccountOwner && strings.Contains(last[who], memqlengine.CodeAccountOwnerRequired)
					assert.True(t, wrote[who] || stays, "%s: it is theirs to write with, and no way it was asked went through, the last being %s", who, last[who])
				}
			}
		}
	}
}

// A client's statement writes with insert() or with a mutation. There is no
// third form, or the test above would have to ask it too. What a builtin writes is
// asked in TestWhatElseAClientCallsKeepsToTheRules.
func TestAStatementWritesWithInsertOrWithAMutation(t *testing.T) {
	n := startRuleNode(t)
	for _, p := range []*rulePerson{n.owner, n.writer} {
		person, before := n.stored(t, personKind)[p.user], n.versionsOf(t, personKind)
		row := strings.TrimPrefix(bareInsert(t, personKind, p.user, with(person, "displayName", "Changed")), "insert")
		for _, statement := range []string{
			"update" + row, "delete" + row, "upsert" + row, "create" + row, "mutation insert" + row, "mutation update" + row,
			fmt.Sprintf("delete(%q)", p.user), fmt.Sprintf("delete(id==%q)", p.user), "query currentUser(); insert" + row,
		} {
			for _, got := range p.everyRoute(t, statement) {
				assert.NotEmpty(t, got.refused, "%s, as the %s: %s", got.route, p.role, statement)
			}
		}
		assert.Equal(t, before, n.versionsOf(t, personKind))
	}
}

// closeAccounts archives the clients' accounts that these people own, whether the test
// or a call has made them. Whoever owns one that is active is told to hand it on when
// they ask for the deletion of their own account
// (TestTheOwnerOfAClientAccountIsToldToHandItOn), and each role is to be seen asking.
func (r *recordRules) closeAccounts(t *testing.T, people []*rulePerson) {
	t.Helper()
	var owners []string
	for _, p := range people {
		owners = append(owners, p.user)
	}
	_, err := r.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{status}', '"archived"')
		WHERE concept = ? AND payload->>'ownerUserId' IN (?) AND id <> ?`, clientAccount, bun.In(owners), clientAccount+":"+primaryAccount)
	require.NoError(t, err)
	for _, row := range r.rows[clientAccount] {
		if slices.Contains(owners, row.whose) {
			row.fields["status"] = "archived"
		}
	}
	r.app.engine.InvalidateCacheForConcept(clientAccount)
}

func (r *recordRules) mutationsOf(c *concept.Concept) []*memqlengine.Function {
	var out []*memqlengine.Function
	for _, fn := range r.calls {
		if fn.FunctionKind == "mutation" && fn.BoundConcept == c.Name {
			out = append(out, fn)
		}
	}
	return out
}

// mayWrite says whether the declarations let the person write the kind this way
// at all: some row, with some value. Whoever may read asks for the deletion of their
// own account and calls it off, also in a role that writes nothing else.
func (r *recordRules) mayWrite(p *rulePerson, w aWrite) bool {
	if r.byPlace {
		return mayWriteByPlace(p, w)
	}
	if w.with == nil || !w.kind.ServerWritten {
		return r.writes(p, w.kind, nil) && (w.with == nil || r.mayCall(p, w.with))
	}
	if !r.holds[p.role+"/create/data"] && !aboutOwnDeletion(w.with) || !r.mayCall(p, w.with) {
		return false
	}
	return slices.Contains(w.kind.WrittenThrough, w.with.Name) || w.kind.ClusterOwnerWritten && p.role == "owner"
}

// aboutOwnDeletion says whether a mutation is one of the two about the deletion of
// whoever calls it.
func aboutOwnDeletion(fn *memqlengine.Function) bool {
	return slices.Contains([]string{memqlengine.MutationScheduleMyAccountDeletion, memqlengine.MutationCancelMyScheduledDeletion}, callName(fn))
}

// lets says whether the declarations let the person leave this row as they did.
//
// A mutation that asks for a rank, or for a right over people, may write
// somebody else's row. One that anybody may call who writes at all writes the
// caller's own. An insert makes a new row and changes none. A person's own row
// keeps the role and the address, and nobody makes a person of their own role
// or above, nor one with an address that somebody has.
func (r *recordRules) lets(p *rulePerson, w aWrite, is version, was map[string]any) bool {
	if r.byPlace {
		return r.leavesByPlace(p, w, is, was)
	}
	if is.kind != w.kind.Name || !r.mayWrite(p, w) {
		return false
	}
	if !w.kind.ServerWritten {
		// The tier alone: any row for the cluster owner, and for anybody else a
		// row that is theirs now and was before. Where the people of an account
		// share the rows, each of the organization's is its people's as well, and
		// stays whose it is or goes to whoever writes it down anew.
		whose := personField(w.kind)
		theirs := p.role == "owner" || is.fields[whose] == p.user && (was == nil || was[whose] == p.user)
		if w.kind.RowAuthz.Account != "" && isTheOrganizations(was) && r.place(p.user, primaryAccount) > 0 {
			theirs = theirs || is.fields[whose] == p.user || is.fields[whose] == was[whose]
		}
		return theirs && r.mayFile(p, w.kind, is.fields, was)
	}
	if r.apart && is.id == clientAccount+":"+primaryAccount && (is.fields["ownerUserId"] != was["ownerUserId"] || is.fields["separateOwnership"] != was["separateOwnership"]) {
		return false // the organization is handed on at the ownership page
	}
	if w.with == nil {
		return true
	}
	if w.with.MutationTemplate.Kind != ast.MutationKindUpdate && was != nil && !(w.kind.ClusterOwnerWritten && p.role == "owner") {
		return false
	}
	if is.kind == personKind {
		if was == nil {
			role, _ := is.fields["role"].(string)
			return r.ranks[role] > 0 && r.ranks[role] < r.ranks[p.role] && !r.isSomebodys(is.fields["primaryEmail"])
		}
		if is.id == p.user {
			return is.fields["role"] == was["role"] && is.fields["primaryEmail"] == was["primaryEmail"]
		}
	}
	if r.apart && is.id == clientAccount+":"+primaryAccount {
		return r.manages(p, primaryAccount) // its name and its addresses are for whoever looks after the organization
	}
	asks := w.with.RequiresCapability
	return w.with.RequiresRank != "" || asks.Resource != "" && asks.Resource != "data" || is.fields[personField(w.kind)] == p.user
}

// What somebody did of what is written for the organization.
const (
	itsRecord = " changed the organization's own record"
	itsRows   = " put a row under the organization"
)

func isTheOrganizations(row map[string]any) bool {
	return memqlengine.BareShortId(fmt.Sprint(row["accountId"])) == primaryAccount
}

// mayFile says whether a row that is somebody's to write may stand under the account that it has
// now. Where the organization has an owner of its own, whoever it lets write puts any row there
// and changes it. A row that nobody but its person reads is theirs to change wherever it stands,
// and whoever only looks at the organization puts a new one there too, unless they help to run the
// instance. A row that its people share is changed by nobody who only looks, and by its own person
// if they have no place there and do not help to run the instance.
func (r *recordRules) mayFile(p *rulePerson, c *concept.Concept, is, was map[string]any) bool {
	place, helps := r.place(p.user, primaryAccount), r.rank(p, "admin")
	switch {
	case !r.apart, !isTheOrganizations(is), place >= auth.AccountRoleRank(auth.AccountMember):
		return true
	case c.RowAuthz.Account != "":
		return place == 0 && !helps && isTheOrganizations(was)
	}
	return isTheOrganizations(was) || place > 0 && !helps
}

// isSomebodys says whether somebody had this address before anybody wrote, in any
// letter case.
func (r *recordRules) isSomebodys(address any) bool {
	for name := range r.user {
		if strings.EqualFold(name, fmt.Sprint(address)) {
			return true
		}
	}
	return false
}

// version is what a person's write left in the store.
type version struct {
	kind, id string
	fields   map[string]any
}

// changedBy gives every version the askers wrote since it was asked last.
func (r *recordRules) changedBy(t *testing.T) map[string][]version {
	t.Helper()
	if r.known == nil {
		r.known, r.user = map[string]bool{}, map[string]string{}
		for id, row := range r.stored(t, personKind) {
			r.user[id], r.user[fmt.Sprint(row["primaryEmail"])] = id, id
		}
	}
	var nodes []concept.MemoryNode
	require.NoError(t, r.db.NewSelect().Model(&nodes).Where(`"createdAt" >= ?`, r.since).
		Where(`"createdBy" IN (?)`, bun.In(slices.Collect(maps.Keys(r.user)))).OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	out := map[string][]version{}
	for _, node := range nodes {
		key := node.ID + " " + node.CreatedAt.String()
		if r.known[key] {
			continue
		}
		r.known[key], r.since = true, node.CreatedAt
		one := version{kind: node.Concept, id: node.ID}
		require.NoError(t, json.Unmarshal(node.Payload, &one.fields))
		out[r.user[node.CreatedBy]] = append(out[r.user[node.CreatedBy]], one)
	}
	return out
}

// writesOf is every way of writing the kind: the write that names no mutation
// and each mutation there is, on a new row of the person's own and of somebody
// else's, and on stored rows of both.
func (r *recordRules) writesOf(t *testing.T, c *concept.Concept) []aWrite {
	t.Helper()
	other, model := r.others[0], r.rows[c.Name][0]
	var out []aWrite
	add := func(what string, with *memqlengine.Function, whose func(*rulePerson) string, row func(p *rulePerson, n int) (string, *madeRow)) {
		out = append(out, aWrite{what: what, kind: c, with: with, made: strings.Contains(what, "a new row"), as: func(p *rulePerson, n int) string {
			id, like := row(p, n)
			if with == nil {
				fields := maps.Clone(like.fields)
				if field := personField(c); field != "" && field != "id" && whose(p) != "" {
					fields[field] = whose(p)
				}
				return bareInsert(t, c.Name, id, fields)
			}
			return rendered("mutation", callName(with), r.argsFor(t, with, id, whose(p), like))
		}})
	}
	fresh := func(_ *rulePerson, n int) (string, *madeRow) { return fmt.Sprintf("made%dx", n), model }
	freshOwn := fresh
	if c.Name == personKind {
		// A new person has an address of their own. The model's is somebody else's.
		freshOwn = func(p *rulePerson, n int) (string, *madeRow) {
			id, like := fresh(p, n)
			return id, &madeRow{kind: c, id: id, fields: with(like.fields, "primaryEmail", id+"@example.test")}
		}
	}
	own := func(p *rulePerson) string { return p.user }
	somebodys := func(*rulePerson) string { return other.user }
	var organization *madeRow // the record of the organization itself, where not everybody who writes an account writes it
	if (r.apart || r.byPlace) && c.Name == clientAccount {
		id := clientAccount + ":" + primaryAccount
		organization = &madeRow{kind: c, id: id, fields: with(r.stored(t, clientAccount)[id], "name", "Renamed")}
	}
	ways := func(what string, with *memqlengine.Function) {
		// A mutation for the server alone is refused by its name, whatever row
		// it names, so it is asked about two. One that somebody may call is
		// asked about rows of each sort.
		all := with != nil && !with.ServerOnly
		if with == nil || all {
			add(what+" on a new row of their own", with, own, freshOwn)
			add(what+" on a new row of somebody else's", with, somebodys, fresh)
		}
		for i, row := range r.rows[c.Name] {
			if i > 0 && !(all && i < 12) {
				break
			}
			add(what+" on a stored row", with, func(*rulePerson) string { return row.whose }, func(*rulePerson, int) (string, *madeRow) { return row.id, row })
		}
		mine := r.ofEach(c)
		for i := range mine {
			if i > 0 && !all {
				break
			}
			add(what+" on a stored row of their own", with, own, func(p *rulePerson, _ int) (string, *madeRow) { return mine[i][p].id, mine[i][p] })
		}
		if organization != nil && (with == nil || all) {
			asItIs := func(*rulePerson) string { return fmt.Sprint(organization.at("ownerUserId")) }
			for _, whose := range []func(*rulePerson) string{asItIs, own} {
				add(what+" on the organization's own record", with, whose, func(*rulePerson, int) (string, *madeRow) { return organization.id, organization })
			}
		}
		if r.apart && with == nil && c.AccountScoped() && len(mine) > 0 {
			shared := mine[len(mine)-1] // the last of theirs is the organization's
			add(what+" on a stored row of their own that is the organization's", with, own, func(p *rulePerson, _ int) (string, *madeRow) { return shared[p].id, shared[p] })
			add(what+" that makes a stored row of their own the organization's", with, own, func(p *rulePerson, _ int) (string, *madeRow) { return mine[0][p].id, shared[p] })
		}
	}
	ways("a write with no mutation", nil)
	for _, fn := range r.mutationsOf(c) {
		ways(callName(fn), fn)
	}
	if organization != nil && r.byPlace {
		fn, found := r.app.engine.Functions().Lookup("updateClientAccount")
		require.True(t, found)
		for _, id := range []string{r.rows[c.Name][0].id, organization.id} {
			out = append(out, aWrite{what: "a new name alone", kind: c, with: fn, as: func(_ *rulePerson, n int) string {
				return rendered("mutation", callName(fn), map[string]any{"accountId": id, "name": fmt.Sprintf("Name %d", n)})
			}})
		}
	}
	return out
}

// ofEach is the stored rows that are the askers' own, one of each at a time.
func (r *recordRules) ofEach(c *concept.Concept) []map[*rulePerson]*madeRow {
	if c.Name == personKind {
		out := map[*rulePerson]*madeRow{}
		for _, p := range r.askers {
			out[p] = &madeRow{kind: c, id: p.user, word: "madex", fields: map[string]any{
				"displayName": "Made", "primaryEmail": "made@example.test", "role": "admin", "active": true}}
		}
		return []map[*rulePerson]*madeRow{out}
	}
	var out []map[*rulePerson]*madeRow
	for _, p := range r.askers {
		i := 0
		for _, row := range r.rows[c.Name] {
			if row.whose != p.user {
				continue
			}
			if i == len(out) {
				out = append(out, map[*rulePerson]*madeRow{})
			}
			out[i][p] = row
			i++
		}
	}
	return out
}

// argsFor fills a mutation's arguments: the row it names, whose it is, and for
// the rest what a row like this one holds.
func (r *recordRules) argsFor(t *testing.T, fn *memqlengine.Function, id, whose string, like *madeRow) map[string]any {
	t.Helper()
	naming := ""
	if expression, ok := fn.MutationTemplate.IDTemplate.(ast.ExpressionNode); ok {
		naming = strings.TrimPrefix(ast.FormatExpr(expression), "args.")
	}
	args := map[string]any{}
	for _, arg := range argsOf(fn) {
		switch value, held := like.fields[arg.Name]; {
		case arg.Name == naming:
			args[arg.Name] = id
		case arg.Name == "roleIds" && r.byPlace: // nobody is added without a role
			args[arg.Name] = []any{r.rows[teamRoleKind][0].id}
		case arg.Name == personField(like.kind), arg.Name == "subject":
			if whose != "" {
				args[arg.Name] = whose
			} else {
				args[arg.Name] = r.others[0].user
			}
		case held && arg.Pattern == "" && !strings.Contains(strings.ToLower(arg.Name), "role"):
			args[arg.Name] = value
		default:
			args[arg.Name] = anArgument(t, arg, id)
		}
	}
	return args
}

// anArgument is a value the argument admits.
func anArgument(t *testing.T, arg *memqlengine.FunctionArgsField, id string) any {
	t.Helper()
	if len(arg.Enum) > 0 {
		return arg.Enum[0]
	}
	switch strings.TrimSuffix(arg.Type, "!") {
	case "bool", "boolean":
		return true
	case "int", "integer", "number":
		return 7
	case "object", "map":
		return map[string]any{}
	case "array":
		return []any{"example.test"}
	}
	name := strings.ToLower(arg.Name)
	for _, text := range []struct{ in, is string }{
		{"role", "reader"}, {"email", strings.ReplaceAll(id, ":", "-") + "@example.test"}, {"domain", "example.test"},
		{"hash", strings.Repeat("0123456789abcdef", 4)}, {"effect", "allow"},
	} {
		if strings.Contains(name, text.in) {
			return text.is
		}
	}
	if arg.Pattern != "" {
		for _, text := range []string{"en", "UTC", "made", "data:image/png;base64,iVBORw0KGgo=", ""} {
			if regexp.MustCompile(arg.Pattern).MatchString(text) {
				return text
			}
		}
		require.Fail(t, "no text fits", "%s takes only %s", arg.Name, arg.Pattern)
	}
	if strings.HasSuffix(arg.Name, "At") {
		return aTime
	}
	return "made"
}
