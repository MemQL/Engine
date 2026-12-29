package memql

// rowauthz_across_accounts_shown_gate_test.go -- whoever is told that a rule shows rows across
// accounts is shown what to write in its place, and for whom (rowauthz_across_accounts.go).
// These tests ask the gates of a read and of a write about both: the rule that is shown opens a
// row to those whom the message names, as it says, and to nobody else. They need no database:
// where a person stands is put on their request.

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// somebody asks in a session of their own.
type somebody struct {
	id   string
	role auth.Role
	in   []string // the accounts that they were added to
}

// everybody is people in no account, in a client's and in another's, with each role.
var everybody = []somebody{
	{"ana", auth.RoleWriter, nil}, {"ben", auth.RoleWriter, []string{"client"}}, {"cleo", auth.RoleReader, []string{"client"}},
	{"dan", auth.RoleWriter, []string{"other"}}, {"eva", auth.RoleReader, []string{"other"}}, {"finn", auth.RoleWriter, []string{"self"}},
	{"gina", auth.RoleAdmin, nil}, {"hugo", auth.RoleAdmin, []string{"client"}},
	{"iris", auth.RoleDeveloper, nil}, {"jan", auth.RoleDeveloper, []string{"client"}},
	{"kim", auth.RoleOwner, nil}, {"leo", auth.RoleOwner, []string{"client"}}, {"mia", auth.RoleOwner, nil},
}

// isIn reports whether an account has somebody among its people. The instance's own has its
// administrators and those above them.
func (p somebody) isIn(account string) bool {
	return slices.Contains(p.in, account) || account == "self" && auth.IsClusterOperator(p.role)
}

// asks is a request of theirs, over rows that belong to a writer (ana) and to an owner of the
// instance (mia).
func (p somebody) asks(t *testing.T) context.Context {
	t.Helper()
	places := map[string]auth.AccountRole{}
	for _, account := range p.in {
		places[account] = auth.AccountMember
	}
	ctx := boundaryTestSession(t, p.id, p.role, map[string]map[string]auth.AccountRole{p.id: places})
	withStoredRole(t, ctx, p.id, p.role)
	if !auth.IsClusterOperator(p.role) {
		memo := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
		memo.once.Do(func() { memo.scope = accountScopeWith(p.in...) })
	}
	read, write := []string{p.id}, []string{p.id}
	for owner, role := range map[string]auth.Role{"ana": auth.RoleWriter, "mia": auth.RoleOwner} {
		if auth.RoleRank(role) <= auth.RoleRank(p.role) {
			read = append(read, owner)
		}
		if auth.RoleRank(role) < auth.RoleRank(p.role) {
			write = append(write, owner)
		}
	}
	ranks := &rankScopeMemo{engine: &MemQLEngine{}}
	ranks.once.Do(func() { ranks.scope = scopeWith(auth.RoleRank(p.role), read, write) })
	return context.WithValue(ctx, rankScopeMemoKey{}, ranks)
}

// heldRow is a row that belongs to somebody in an account, or to nobody, or is in none.
type heldRow struct{ whose, account string }

// isClosedTo reports whether a row is in a client's account that is closed to somebody: to those
// who run the instance, until it adds them (client_boundary.go).
func (r heldRow) isClosedTo(who somebody) bool {
	return r.account == "client" && auth.IsClusterOperator(who.role) && !who.isIn("client")
}

// reaches reports whether somebody is the owner of a row or one of the people of its account,
// and the account is not closed to them. Then a row of their own is kept back as well, where
// the people of the account share the concept's rows (ownRowField).
func (who somebody) reaches(r heldRow) bool {
	return (r.whose == who.id || r.account != "" && who.isIn(r.account)) && !r.isClosedTo(who)
}

var heldRows = []heldRow{{"ana", "client"}, {"mia", "client"}, {"", "client"}, {"ana", "self"}, {"mia", "self"}, {"", "self"}, {"ana", ""}, {"mia", ""}, {"", ""}}

// deeds is what somebody may do about a row: read it, change it, and store one like it. Whether
// their role writes data at all is asked elsewhere.
type deeds struct{ reads, changes, stores bool }

// theGatesLet is what the gates let everybody do with the rows of a folder's concepts, by the
// concept, the row and the person. Where a concept names mutations for it, a client writes
// with those. which says for the output of a test how the concepts are written.
func theGatesLet(t *testing.T, which, domain, concepts string, names []string) func(name string, row heldRow, who somebody) deeds {
	t.Helper()
	let := map[string]deeds{}
	key := func(name string, row heldRow, who somebody) string { return fmt.Sprint(name, row, who.id) }
	t.Run(which, func(t *testing.T) {
		before := concept.All()
		t.Cleanup(func() { concept.ReplaceAll(before) })
		mountBundle(t, domain, map[string]string{"concepts.memql": concepts})
		concept.ReplaceAll(nil)
		_, skips, err := LoadUnifiedConceptsWithSkips(nil)
		require.NoError(t, err)
		require.Empty(t, skips)
		for _, who := range everybody {
			ctx := who.asks(t)
			for _, name := range names {
				c, err := concept.Get("v1:" + domain + ":" + name)
				require.NoError(t, err)
				for _, row := range heldRows {
					id := c.Name + ":" + row.whose
					fields := map[string]any{"ownerUserId": row.whose, "keeperId": row.whose, "accountId": row.account, "letterId": row.account, "text": "Water the plants."}
					may := deeds{reads: rowAuthzAdmits(ctx, c.Name, id, rowPayload(t, fields)) == rowAuthzAdmit}
					for _, mutation := range append([]string{""}, c.WrittenThrough...) {
						if refuseServerWrittenKind(ctx, c, MutationNode{Construct: writerKey(c, mutation)}) != nil {
							continue
						}
						may.changes = may.changes || guardRowAuthzWrite(ctx, c.Name, id, fields, true, true) == nil
						may.stores = may.stores || guardRowAuthzWrite(ctx, c.Name, c.Name+":new", nil, false, false) == nil && refuseClusterOwnerTierCreate(ctx, c.Name) == nil
					}
					let[key(name, row, who)] = may
				}
			}
		}
	})
	return func(name string, row heldRow, who somebody) deeds { return let[key(name, row, who)] }
}

// aRule is a rule about who reads as a message quotes it, and shownForPeople is what a message
// says that they do with a row who are shown it.
const (
	aRule          = `(@rowAuthz\([^)]*\))`
	shownForPeople = `to (read|read and change) it`
)

var (
	inPlaceOfARank = regexp.MustCompile(`Write (@rowAuthz\([^)]*\)(?: with @serverWritten\(clusterOwner\))?) in its place for a row's owner and the people of its account ` + shownForPeople +
		`, or ` + aRule + ` for (?:the administrators|the role "(\w+)") and those above (?:them|it) to read every row`)
	aboveAKind    = regexp.MustCompile(`For a row's owner and the people of its account ` + shownForPeople + `, write ` + aRule + ` above "v1:desk:(\w+)"`)
	forItsOwnRows = regexp.MustCompile(`write ` + aRule + ` above "v1:desk:(\w+)" for a row's owner ` + shownForPeople + `, and keep the query to its caller's own rows`)
)

// A message about a concept names whom a rule is for, and what they do with a row. Its owner and
// the people of its account read it, and they change it where the message says so. The
// administrators, or the role that it names and those above it, read every row that is not
// closed to them. An owner of the instance writes where the concept or the message says it.
// Nobody else reads, changes or stores more than under the rule that was declared.
func TestWhatIsShownInPlaceOfARankOpensRowsToThoseWhomItNames(t *testing.T) {
	authtest.RolesDecide(t)
	type shown struct{ rule, name, told, theyDo, from string }
	var cases []shown
	was, forPeople, forARole := "", "", ""
	for i, tc := range rankRules {
		_, readers, _ := strings.Cut(tc.rule, "@rowAuthz")
		for j, writers := range []string{"", "@serverWritten", "@serverWritten(clusterOwner)", `@serverWritten(through="writeMemo")`} {
			rule, name := writers+" @rowAuthz"+readers, fmt.Sprintf("memo%02d%d", i, j)
			if tc.does == "" || writers == "" && strings.Contains(readers, `owner="id"`) {
				continue // nothing is shown, or the rule is not whole without who writes
			}
			told := checkedMemo(t, rule, "@belongsTo(account)")[0].Err.Error()
			says := inPlaceOfARank.FindStringSubmatch(told)
			require.NotNil(t, says, told)
			cases = append(cases, shown{rule, name, told, says[2], says[4]})
			was += ruledMemo(name, rule, "@belongsTo(account)")
			forPeople += ruledMemo(name, inPlaceOf(rule, says[1]), "@belongsTo(account)")
			forARole += ruledMemo(name, inPlaceOf(rule, says[3]), "@belongsTo(account)")
		}
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	let := theGatesLet(t, "as it is declared", statedDomain, was, names)
	letPeople := theGatesLet(t, "for the people of an account", statedDomain, forPeople, names)
	letARole := theGatesLet(t, "for a role", statedDomain, forARole, names)

	for _, tc := range cases {
		// The concept lets an owner of the instance write its rows, or the message says that
		// neither rule keeps one from changing them.
		ownersWrite := strings.Contains(tc.rule, "@serverWritten(clusterOwner)")
		ownersChange := strings.Contains(tc.told, ". Neither keeps an owner of the instance from changing a row, ")
		from := auth.RoleRank(auth.RoleAdmin)
		if tc.from != "" {
			from = auth.RoleRank(auth.Role(tc.from))
		}
		for _, row := range heldRows {
			for _, who := range everybody {
				declared, people, role := let(tc.name, row, who), letPeople(tc.name, row, who), letARole(tc.name, row, who)
				about := fmt.Sprintf("%s (%s) and a row of %q in the account %q: %s", who.id, who.role, row.whose, row.account, tc.told)
				changes, own := ownersChange && who.role == auth.RoleOwner, row.whose == who.id
				writes := tc.theyDo == "read and change" || ownersWrite && who.role == auth.RoleOwner

				reached := who.reaches(row)
				require.True(t, people.reads || !reached, "reads not: %s", about)
				require.True(t, declared.reads || reached || own || !people.reads, "reads: %s", about)
				require.True(t, people.changes || !reached || !writes, "changes not: %s", about)
				require.True(t, declared.changes || (reached || own) && writes || changes || !people.changes, "changes: %s", about)
				require.True(t, declared.stores || !people.stores, "stores: %s", about)

				reached = auth.RoleRank(who.role) >= from && !row.isClosedTo(who)
				require.True(t, role.reads || !reached, "reads not by their role: %s", about)
				require.True(t, declared.reads || reached || own || !role.reads, "reads by their role: %s", about)
				require.True(t, declared.changes || own || changes || !role.changes, "changes by their role: %s", about)
				require.True(t, declared.stores || !role.stores, "stores by their role: %s", about)
			}
		}
	}
}

// So does a message about a query: the rule that it says to write above a concept shows a row
// to its owner, and to the people of its account where it is for them too. They change it where
// the message says so.
func TestWhatIsShownForAQueryOpensRowsToThoseWhomItNames(t *testing.T) {
	authtest.RolesDecide(t)
	registerPack(t, accountDeskDomain, everyDeskQuery())
	type shown struct{ rule, theyDo string }
	forPeople, forItsOwner := map[string]shown{}, map[string]shown{}
	for _, says := range refusedStart(t) {
		if told := aboveAKind.FindStringSubmatch(says); told != nil {
			forPeople[told[3]] = shown{told[2], told[1]}
		}
		if told := forItsOwnRows.FindStringSubmatch(says); told != nil {
			forItsOwner[told[2]] = shown{told[1], told[3]}
		}
	}

	const folder = "drawer"
	for _, tc := range []struct {
		name    string
		told    map[string]shown
		is      func(kind string) string
		reaches func(who somebody, row heldRow) bool
	}{
		{"for a row's owner and the people of its account", forPeople, func(kind string) string { return deskKinds[kind].people }, somebody.reaches},
		// A row of their own is theirs in an account that is closed to them, too (ownRowField).
		{"for a row's owner", forItsOwner, func(kind string) string { return deskKinds[kind].own },
			func(who somebody, row heldRow) bool { return row.whose == who.id }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var names []string
			written := accountDesk()
			for kind := range deskKinds {
				if tc.is(kind) == "" {
					continue
				}
				require.NotEmpty(t, tc.told[kind], kind)
				names = append(names, kind)
				ruledDesk(t, written, kind, tc.told[kind].rule)
			}
			require.Len(t, tc.told, len(names))

			let := theGatesLet(t, "as it is declared", folder, accountDeskConcepts, names)
			letThen := theGatesLet(t, "as it is shown", folder, written["concepts.memql"], names)
			for _, kind := range names {
				for _, row := range heldRows {
					for _, who := range everybody {
						declared, then := let(kind, row, who), letThen(kind, row, who)
						about := fmt.Sprintf("%s (%s) and a %s of %q in the account %q: %v", who.id, who.role, kind, row.whose, row.account, tc.told[kind])
						reached, writes := tc.reaches(who, row), tc.told[kind].theyDo == "read and change"
						require.True(t, then.reads || !reached, "reads not: %s", about)
						require.True(t, declared.reads || reached || !then.reads, "reads: %s", about)
						require.True(t, then.changes || !reached || !writes, "changes not: %s", about)
						require.True(t, declared.changes || reached && writes || !then.changes, "changes: %s", about)
						require.True(t, declared.stores || !then.stores, "stores: %s", about)
					}
				}
			}
		})
	}
}
