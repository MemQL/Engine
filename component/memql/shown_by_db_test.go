package memql

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// The app "shelves" has a kind of each sort: a book is shown by one permission, a crate by any
// of two, a card says nothing and has the read right of the app, a till states no account and
// has a rule for the owner of the instance alone, and a diary and a visit are personal.
const (
	shelfBook  = "v1:shelves:book"
	shelfCrate = "v1:shelves:crate"
	shelfCard  = "v1:shelves:card"
	shelfTill  = "v1:shelves:till"
	shelfDiary = "v1:shelves:diary"
	shelfVisit = "v1:shelves:visit"
	shelfMark  = "v1:shelves:mark"
)

var shelfKinds = []string{shelfBook, shelfCrate, shelfCard, shelfTill, shelfDiary, shelfVisit}

func shelfName(kind string) string { return strings.TrimPrefix(kind, "v1:shelves:") }

func shelfFiles() map[string]string {
	var concepts, queries, mutations, relations strings.Builder
	for _, kind := range shelfKinds {
		name := shelfName(kind)
		rule := "@rowAuthz(owner=\"ownerUserId\", clusterOwner, account=\"accountId\")\n@belongsTo(account, stated)"
		switch kind {
		case shelfTill:
			rule = "@rowAuthz(clusterOwner)\n@belongsTo(account)"
		case shelfDiary:
			rule = "@rowAuthz(owner=\"ownerUserId\", clusterOwner)\n@belongsTo(account, stated)"
		case shelfVisit:
			rule = "@rowAuthz(owner=\"ownerUserId\", gatedQueries)\n@belongsTo(account, stated)"
		}
		fmt.Fprintf(&concepts, "/// One %s.\n%s\nconcept %s {\n  ownerUserId string\n  accountId string\n  text string\n  tags []string\n  due datetime\n  aboutId string\n  underId string\n  dropped bool\n  @relationship(type=\"parent\", field=\"underId\", target=mark, direction=\"outgoing\")\n  @relationship(type=\"references\", as=\"about\", field=\"aboutId\", target=%s, direction=\"outgoing\")\n}\n\n", name, rule, name, name)
		fmt.Fprintf(&mutations, "/// Changes one.\nmutation %s %sChange {\n  args {\n    id string!\n    text string!\n  }\n  update {\n    id: args.id\n    text: args.text\n  }\n}\n\n", name, name)
		fmt.Fprintf(&mutations, "/// Deletes one.\nmutation %s %sDrop {\n  args {\n    id string!\n  }\n  update {\n    id: args.id\n    dropped: true\n  }\n}\n\n", name, name)
		fmt.Fprintf(&mutations, "/// Makes one of the caller's own.\n@actor\nmutation %s %sPut {\n  args {\n    id string!\n    text string!\n  }\n  insert {\n    id: args.id\n    ownerUserId: actor.userId\n    accountId: \"self\"\n    text: args.text\n  }\n}\n\n", name, name)
		fmt.Fprintf(&mutations, "/// Hands one to somebody.\n@requiresRank(\"admin\")\nmutation %s %sGive {\n  args {\n    id string!\n    to string!\n  }\n  update {\n    id: args.id\n    ownerUserId: args.to\n  }\n}\n\n", name, name)
		fmt.Fprintf(&mutations, "/// Adds tags, and says of what they are.\n@appendFields(\"tags\")\n@actor\nmutation %s %sTag {\n  args {\n    id string!\n    tags []string!\n    about string\n  }\n  update {\n    id: args.id\n    tags: args.tags\n    aboutId: args.about\n    text: \"tagged by \" + actor.userId\n  }\n}\n\n", name, name)
		fmt.Fprintf(&queries, "/// All of them.\n@unbounded(\"the rows of a test\")\nquery %s %sAll { }\n\n", name, name)
		fmt.Fprintf(&queries, "/// How many there are.\nquery %s %sCount {\n  filter row => row.id != \"\"\n  count\n}\n\n", name, name)
		fmt.Fprintf(&queries, "/// All of them, for whoever may look after people.\n@unbounded(\"the rows of a test\")\n@requiresRank(\"admin\")\nquery %s %sGated { }\n\n", name, name)
		fmt.Fprintf(&relations, "  %sId string\n  @relationship(type=\"references\", as=%q, field=\"%sId\", target=%s, direction=\"outgoing\")\n", name, name, name, name)
	}
	fmt.Fprintf(&concepts, "/// A mark, which leads to one of them.\n@serverWritten\n@rowAuthz(public, requiresIdentity, reason=\"It says where a row lies.\")\n@belongsTo(cluster)\nconcept mark {\n%s}\n", relations.String())
	return map[string]string{"concepts.memql": concepts.String(), "queries.memql": queries.String(), "mutations.memql": mutations.String()}
}

type shelves struct {
	*lettersApp
	shows *stampsApp
	cast  map[string]context.Context // their sign-ins
}

const badgeOf = "the badge of "

// newShelves is an instance with the app and its cast. Of each kind there is a row of the
// primary account, one of another and one of none, all of them the keeper's.
func newShelves(t *testing.T) *shelves {
	t.Helper()
	sharedReadMergeEngine(t) // starts without the kinds, which other tests do not know
	registerPack(t, "shelves", shelfFiles())
	opens := func(id, resource string, money auth.MoneyAnswer) auth.Permission {
		return auth.Permission{ID: id, Says: "See " + id, For: auth.ForTeam, Money: money, Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: resource}}}
	}
	t.Cleanup(func() { auth.UnregisterPermissions("shelves") })
	auth.RegisterPermissions("shelves", auth.Own, opens("see", "app:shelves", auth.NotMoney),
		opens("people", "app:shelves/people", auth.NotMoney), opens("money", "app:shelves/money", auth.IsMoney))
	for _, kind := range []string{shelfBook, shelfCard} { // a crate is of no app
		RegisterOrganizationOwned(kind, "app:shelves")
		t.Cleanup(func() { UnregisterOrganizationOwned(kind) })
	}
	a, shows := newPlacesApp(t)
	sayWhoReadsTheShelves(t)
	require.NoError(t, CheckOrganizationOwned(memorynodes.DefaultRegistry()))
	require.NoError(t, CheckShownBy(memorynodes.DefaultRegistry()))

	s := &shelves{lettersApp: a, shows: shows, cast: map[string]context.Context{}}
	for person, ticks := range map[string][]string{"nothing": nil, "see": {"see"}, "people": {"people"}, "money": {"money"},
		"everything": {"see", "people", "money"}, "keeper": {"people"}, "suspended": {"see", "people", "money"}} {
		seedPrincipal(t, a.MemQLEngine, person, auth.Role("viewer"))
		for _, tick := range ticks {
			setTick(t, a.MemQLEngine, person, "shelves/"+tick, true)
		}
		s.cast[person] = signedInOn(t, a.MemQLEngine, person)
	}
	s.cast["primary-owner"], s.cast["manager"] = signedInOn(t, a.MemQLEngine, "primary-owner"), signedInOn(t, a.MemQLEngine, "manager")
	for _, person := range []string{"primary-owner", "manager", "everything", "money", "keeper"} {
		badge, err := signInOn(t, a.MemQLEngine, person, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "owner"})
		require.NoError(t, err)
		s.cast[badgeOf+person] = badge
	}
	changePerson(t, a.MemQLEngine, "suspended", `{active: false, suspendedAt: "2026-01-01T00:00:00Z"}`)
	for _, kind := range shelfKinds {
		for id, account := range map[string]string{"here": "self", "away": "client", "loose": ""} {
			s.puts(t, kind, id, "keeper", account)
		}
	}
	return s
}

func sayWhoReadsTheShelves(t *testing.T) {
	t.Helper()
	RegisterShownBy(shelfBook, "shelves/people")
	RegisterShownBy(shelfCrate, "shelves/see", "shelves/money")
	RegisterShownBy(shelfTill, "shelves/money")
	RegisterPersonal(shelfDiary)
	RegisterPersonal(shelfVisit)
	t.Cleanup(forgetWhoReadsTheShelves)
}

func forgetWhoReadsTheShelves() {
	for _, kind := range shelfKinds {
		UnregisterShown(kind)
	}
}

// puts stores a row, and a mark that leads to it.
func (s *shelves) puts(t *testing.T, kind, id, owner, account string) {
	t.Helper()
	field := "ownerUserId"
	if kind == shelfTill {
		field = ""
	}
	seedRowIn(t, s.MemQLEngine, kind, id, field, userRef(owner), account, map[string]any{"text": "x"})
	name := shelfName(kind)
	seedAuthorityFixture(t, s.MemQLEngine, shelfMark, name+"-"+id, map[string]any{name + "Id": kind + ":" + id})
}

// sees is what somebody sees of some rows of a kind, on each way that leads to one.
func (s *shelves) sees(t *testing.T, who, kind string, ids ...string) map[string][]string {
	t.Helper()
	signIn, name := s.cast[who], shelfName(kind)
	require.NotNil(t, signIn, who)
	seen := waysToRead(t, s.lettersApp, s.shows, signIn, kind, ids...)
	see := func(way string, there map[string]bool) {
		seen[way] = slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !there[id] })
	}
	see("a query", idsVisibleTo(t, s.MemQLEngine, request(s.MemQLEngine, signIn), "query "+name+"All()"))
	// What the database is asked for finds the same rows as the check of each.
	var found []string
	condition := s.readableKind(request(s.MemQLEngine, signIn), kind)
	require.NoError(t, s.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).Column("id").
		Where("concept = ?", kind).Where(condition.filter.sql, condition.filter.args...).Scan(context.Background(), &found))
	there := map[string]bool{}
	for _, id := range found {
		there[BareShortId(id)] = true
	}
	see("the condition alone", there)
	led, asked := map[string]bool{}, map[string]bool{}
	for _, id := range ids {
		mark := shelfMark + ":" + name + "-" + id
		answer, err := s.Execute(request(s.MemQLEngine, signIn), fmt.Sprintf(`withDepth(concept==%q && id==%q, 1)`, shelfMark, mark))
		require.NoError(t, err)
		for _, node := range answer.Bundle.GetNodes() {
			led[id] = led[id] || node.GetConcept() == kind && BareShortId(node.GetId()) == id
		}
		answer, err = s.Execute(request(s.MemQLEngine, signIn), fmt.Sprintf(`references(concept==%q && id==%q)`, shelfMark, mark))
		require.NoError(t, err)
		for _, node := range answer.Bundle.GetNodes() {
			asked[id] = asked[id] || node.GetConcept() == kind && BareShortId(node.GetId()) == id
		}
	}
	see("along a relationship", led)
	see("what a relationship asks for", asked)
	return seen
}

func (s *shelves) counts(t *testing.T, who, kind string) int {
	t.Helper()
	answer, err := s.Execute(request(s.MemQLEngine, s.cast[who]), "query "+shelfName(kind)+"Count()")
	require.NoError(t, err)
	output, ok := answer.OutputPayload().(map[string]any)
	require.True(t, ok)
	return int(output["count"].(int64))
}

// shelfTable says by hand who sees which of the rows "here", "away" and "loose".
var shelfTable = map[string]map[string]string{
	shelfBook: { // by "people"; the rule leaves a row of no account to its owner and the Owner
		"primary-owner": "here loose", "manager": "here", "nothing": "", "see": "", "people": "here", "money": "", "everything": "here",
		"keeper": "here loose", "suspended": "",
		badgeOf + "primary-owner": "", badgeOf + "manager": "", badgeOf + "everything": "here", badgeOf + "money": "", badgeOf + "keeper": "here loose",
	},
	shelfCrate: { // by "see" or "money"
		"primary-owner": "here loose", "manager": "here", "nothing": "", "see": "here", "people": "", "money": "here", "everything": "here",
		"keeper": "", "suspended": "",
		badgeOf + "primary-owner": "", badgeOf + "manager": "", badgeOf + "everything": "here", badgeOf + "money": "", badgeOf + "keeper": "",
	},
	shelfCard: { // says nothing: by the read right of the app
		"primary-owner": "here away loose", "manager": "here", "nothing": "", "see": "here", "people": "", "money": "", "everything": "here",
		"keeper": "", "suspended": "",
		badgeOf + "primary-owner": "", badgeOf + "manager": "", badgeOf + "everything": "here", badgeOf + "money": "", badgeOf + "keeper": "",
	},
	shelfTill: { // by "money", in place of a rule for the owner of the instance
		"primary-owner": "here loose", "manager": "", "nothing": "", "see": "", "people": "", "money": "here loose", "everything": "here loose",
		"keeper": "", "suspended": "",
		badgeOf + "primary-owner": "", badgeOf + "manager": "", badgeOf + "everything": "", badgeOf + "money": "", badgeOf + "keeper": "",
	},
}

func TestAKindIsShownByItsPermission(t *testing.T) {
	s := newShelves(t)
	asTheTableSays := func(t *testing.T, kinds ...string) {
		for _, kind := range kinds {
			require.Len(t, shelfTable[kind], len(s.cast), kind)
			for who, rows := range shelfTable[kind] {
				want := strings.Fields(rows)
				assertSees(t, who+", "+kind, s.sees(t, who, kind, "here", "away", "loose"), want...)
				assert.Equal(t, len(want), s.counts(t, who, kind), "%s, %s: the count", who, kind)
			}
		}
	}
	asTheTableSays(t, shelfBook, shelfCrate, shelfCard, shelfTill)

	// A query that says who may call it shows them no more than the permission does.
	for _, kind := range []string{shelfBook, shelfCrate, shelfTill} {
		for _, who := range []string{"primary-owner", "manager"} {
			ids := idsVisibleTo(t, s.MemQLEngine, request(s.MemQLEngine, s.cast[who]), "query "+shelfName(kind)+"Gated()")
			assert.ElementsMatch(t, strings.Fields(shelfTable[kind][who]), sortedIDs(ids), "%s, %s", who, kind)
		}
	}

	// So it is once every row of the kind has been asked which account it is of.
	before := s.unplacedRows.Load()
	t.Cleanup(func() { s.unplacedRows.Store(before) })
	s.unplacedRows.Store(&unplacedRowState{primaryOwner: "primary-owner", verifiedThrough: map[string]time.Time{shelfTill: time.Now().Add(time.Hour)}})
	asTheTableSays(t, shelfTill)
}

// Work in a person's name reads as that person does, and work in nobody's as it did.
func TestTheServersWorkReadsAsWhomItIsFor(t *testing.T) {
	s := newShelves(t)
	reads := func(ctx context.Context, kind string) []string {
		return sortedIDs(idsVisibleTo(t, s.MemQLEngine, ctx, rawRead(kind)))
	}
	for who, want := range map[string]map[string][]string{
		"money":  {shelfBook: {}, shelfTill: {"here", "loose"}, shelfDiary: {}},
		"people": {shelfBook: {"here"}, shelfTill: {}, shelfDiary: {}},
		"keeper": {shelfBook: {"here", "loose"}, shelfTill: {}, shelfDiary: {"here", "loose"}},
		// The rule of a book lets the Owner's own session alone at a row of no account.
		"primary-owner": {shelfBook: {"here"}, shelfTill: {"here", "loose"}, shelfDiary: {}},
	} {
		for kind, rows := range want {
			for _, internal := range []bool{false, true} {
				ctx := auth.ContextWithUserActor(context.Background(), who)
				if internal {
					ctx = auth.ContextWithInternalOrigin(ctx)
				}
				assert.Equal(t, rows, reads(request(s.MemQLEngine, ctx), kind), "for %s, %s", who, kind)
			}
		}
	}
	marked := auth.ContextWithUnattendedAccount(auth.ContextWithUserActor(context.Background(), "money"), "client")
	assert.Equal(t, []string{"away", "here", "loose"}, reads(request(s.MemQLEngine, marked), shelfTill), "the account the work is marked for")

	nobodys := func() context.Context {
		return request(s.MemQLEngine, auth.ContextWithInternalOrigin(auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:shelves", Role: auth.RoleOwner, Synthetic: true})))
	}
	with := map[string][]string{}
	for _, kind := range shelfKinds {
		with[kind] = reads(nobodys(), kind)
	}
	require.Equal(t, []string{"away", "here", "loose"}, with[shelfTill])
	forgetWhoReadsTheShelves()
	for _, kind := range shelfKinds {
		assert.Equal(t, with[kind], reads(nobodys(), kind), kind)
	}
}

func TestWhatIsPersonalIsItsOwners(t *testing.T) {
	s := newShelves(t)
	for _, kind := range []string{shelfDiary, shelfVisit} {
		s.puts(t, kind, "the-owners", "primary-owner", "self")
		s.puts(t, kind, "the-managers", "manager", "self")
		s.puts(t, kind, "the-suspendeds", "suspended", "self")
		for who := range s.cast {
			var want []string
			switch strings.TrimPrefix(who, badgeOf) {
			case "keeper":
				want = []string{"here", "loose"}
			case "primary-owner":
				want = []string{"the-owners"}
			case "manager":
				want = []string{"the-managers"}
			}
			assertSees(t, who+", "+kind, s.sees(t, who, kind, "here", "away", "loose", "the-owners", "the-managers", "the-suspendeds"), want...)
			assert.Equal(t, len(want), s.counts(t, who, kind), "%s, %s: the count", who, kind)
			if who == "primary-owner" || who == "manager" {
				// A query that says who may call it shows them no more.
				ids := idsVisibleTo(t, s.MemQLEngine, request(s.MemQLEngine, s.cast[who]), "query "+shelfName(kind)+"Gated()")
				assert.Equal(t, want, sortedIDs(ids), "%s, %s", who, kind)
			}
		}
	}
}

// Whoever is asked about for a row goes by what the kind says, whichever account it names.
func TestAPersonAskedAboutGoesByWhatShowsTheKind(t *testing.T) {
	s := newShelves(t)
	may := func(who, kind, account string) bool {
		row := map[string]any{"ownerUserId": userRef("keeper")}
		if account != "" {
			row["accountId"] = account
		}
		is, err := s.PersonMayReadRow(request(s.MemQLEngine, s.cast["manager"]), who, kind, "there", row)
		require.NoError(t, err)
		return is
	}
	for kind, people := range map[string]map[string]bool{
		shelfBook:  {"primary-owner": true, "people": true, "money": false, "suspended": false},
		shelfTill:  {"primary-owner": true, "people": false, "money": true, "manager": false},
		shelfDiary: {"primary-owner": false, "keeper": true, "everything": false},
	} {
		for who, want := range people {
			assert.Equal(t, want, may(who, kind, "self"), "%s, %s: the organization's", who, kind)
			// The rule of a book leaves one of no account to its owner and the Owner.
			assert.Equal(t, want && !(kind == shelfBook && who == "people"), may(who, kind, ""), "%s, %s: of no account", who, kind)
			assert.False(t, may(who, kind, "client"), "%s, %s: another account's", who, kind)
		}
	}
	assert.True(t, may("keeper", shelfBook, ""), "their own, of no account")
	// The rule sends no statement of its own: there is one for the role and one for the place
	// and the ticks.
	sent := &statements{}
	s.database().AddQueryHook(sent)
	for _, who := range []string{"primary-owner", "manager", "people", "keeper", "nothing"} {
		for _, kind := range []string{shelfBook, shelfTill, shelfDiary, shelfVisit} {
			for _, account := range []string{"self", ""} {
				before := sent.n.Load()
				may(who, kind, account)
				assert.EqualValues(t, 2, sent.n.Load()-before, "%s, %s, %q: the statements", who, kind, account)
			}
		}
	}
	assert.True(t, may("primary-owner", shelfCard, "client"), "a kind that says nothing")
	assert.True(t, may("nothing", shelfCard, "self"), "a kind that says nothing")
	// Whoever has no place is shown nothing, also of a kind that says nothing.
	assert.False(t, may("suspended", shelfCard, "self"), "suspended")
	assert.False(t, may("nobody-here", shelfCard, "self"), "somebody unknown")
	seedPlaceIn(t, s.MemQLEngine, "people", "acct-self", "self", "removed")
	for _, kind := range []string{shelfCard, shelfBook, shelfVisit} {
		assert.False(t, may("people", kind, "self"), "%s: taken out of the organization", kind)
	}

	blind := &blindTo{names: []string{conceptRbacTick}}
	s.database().AddQueryHook(blind)
	blind.while.Store(true)
	is, err := s.PersonMayReadRow(request(s.MemQLEngine, s.cast["manager"]), "people", shelfCard, "there", map[string]any{"accountId": "self"})
	blind.while.Store(false)
	assert.Error(t, err)
	assert.False(t, is)
}

// Whoever has no id owns nothing, a row that names no owner included.
func TestNobodyWithoutAnIdOwnsAPersonalRow(t *testing.T) {
	s := newShelves(t)
	nameless := auth.ContextWithAccess(context.Background(), &auth.AccessContext{Role: auth.Role("viewer")})
	require.True(t, goesByPlace(nameless))
	for _, owner := range []any{"", nil, conceptIdentityUser + ":", userRef("keeper")} {
		assert.True(t, someoneElsesPersonal(nameless, shelfDiary, map[string]any{"ownerUserId": owner}), "%v", owner)
	}
	assert.False(t, someoneElsesPersonal(request(s.MemQLEngine, s.cast["keeper"]), shelfDiary, map[string]any{"ownerUserId": userRef("keeper")}))
}

// previewInsert says of a kind that says who reads it that a row is there only to whoever is
// shown the row, and says nothing where it is not or they are not.
func TestWhatIsThereIsToldToWhoeverIsShownIt(t *testing.T) {
	s := newShelves(t)
	preview := func(who, kind, text string) map[string]any {
		t.Helper()
		answer, err := s.Execute(request(s.MemQLEngine, s.cast[who]), fmt.Sprintf(`builtin previewInsert(concept: %q, payload: {ownerUserId: %q, accountId: "self", text: %q})`, kind, userRef("keeper"), text))
		require.NoError(t, err)
		row := MaterializeRows(answer)[0]
		if payload, ok := row["payload"].(map[string]any); ok {
			row = payload
		}
		require.Equal(t, true, row["valid"], "%v", row)
		return row
	}
	for kind, shown := range map[string][]string{
		shelfBook: {"primary-owner", "manager", "people", "keeper"}, shelfTill: {"primary-owner", "money"}, shelfDiary: {"keeper"}, shelfVisit: {"keeper"},
	} {
		id, _ := preview("keeper", kind, "there")["id"].(string)
		require.NotEmpty(t, id)
		s.puts(t, kind, BareShortId(id), "keeper", "self")
		for _, who := range []string{"primary-owner", "manager", "nothing", "see", "people", "money", "keeper"} {
			there, told := preview(who, kind, "there")["exists"]
			assert.Equal(t, slices.Contains(shown, who), told, "%s, %s", who, kind)
			assert.Equal(t, told, there == true, "%s, %s", who, kind)
			assert.NotContains(t, preview(who, kind, "not there"), "exists", "%s, %s", who, kind)
		}
	}
	// Of a kind that says nothing everybody is told as before.
	for _, who := range []string{"primary-owner", "nothing"} {
		assert.Contains(t, preview(who, shelfCard, "there"), "exists", who)
	}
	// And so of every kind without places.
	defer auth.SetPlacesDecide(false)()
	assert.Contains(t, preview("nothing", shelfDiary, "not there"), "exists")
}

// An answer that is kept is given to nobody whom a permission shows other rows.
func TestAKeptAnswerGoesByWhatShowsTheKind(t *testing.T) {
	s := newShelves(t)
	reads := func(who string, want ...string) {
		t.Helper()
		assert.ElementsMatch(t, want, sortedIDs(idsVisibleTo(t, s.MemQLEngine, request(s.MemQLEngine, s.cast[who]), "query tillAll()")), who)
		s.cache.cache.Wait()
	}
	for range 2 {
		reads("money", "here", "loose")
		reads("people")
	}
	hits := s.cache.Stats().Hits
	reads("money", "here", "loose")
	reads("people")
	assert.Equal(t, 2, int(s.cache.Stats().Hits-hits), "both were kept")
	setTick(t, s.MemQLEngine, "money", "shelves/money", false)
	reads("money")
	setTick(t, s.MemQLEngine, "people", "shelves/money", true)
	reads("people", "here", "loose")
}

// The money that the Owner turns on for a Manager shows its kinds from their next request, and
// one that is turned off shows nothing any more: not on a stream that is open, and not from an
// answer that was kept.
func TestTheMoneyOfAManagerCountsAtTheNextRequest(t *testing.T) {
	s := newShelves(t)
	e, signIn := s.MemQLEngine, s.cast["manager"]
	row := streamedRow(t, e, shelfTill, "here")
	reader, _ := auth.AccessFromContext(signIn)
	stream := e.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
	turns := func(ticks ...string) {
		t.Helper()
		_, err := e.ChangeTicks(s.cast["primary-owner"], "primary-owner", "manager", "", func(_, _ TickedPerson, _ bool) ([]string, error) { return ticks, nil })
		require.NoError(t, err)
	}
	reads := func(want ...string) {
		t.Helper()
		assert.ElementsMatch(t, want, sortedIDs(idsVisibleTo(t, e, request(e, signIn), "query tillAll()")))
		e.cache.cache.Wait()
	}
	counts := func(on bool) {
		t.Helper()
		var rows []string
		if on {
			rows = []string{"here", "loose"}
		}
		reads(rows...)
		hits := e.cache.Stats().Hits
		reads(rows...)
		assert.Greater(t, e.cache.Stats().Hits, hits, "the second answer is one that was kept")
		ctx := request(e, signIn)
		subject, _ := auth.SubjectFromContext(ctx)
		assert.Equal(t, on, auth.CapableFor(ctx, subject, auth.VerbRead, "app:shelves/money"))
		_, _, permissions, err := told(t, e, signIn)
		require.NoError(t, err)
		assert.Equal(t, on, slices.Contains(permissions, "shelves/money"))
		assert.Contains(t, permissions, "shelves/people")
		assert.Equal(t, on, AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload) == SubscriptionAdmit, "on the open stream")
		for way, ids := range s.sees(t, badgeOf+"manager", shelfTill, "here", "loose") {
			assert.Empty(t, ids, "with a badge: %s", way)
		}
	}
	counts(false)
	for range 2 {
		turns("shelves/money")
		counts(true)
		turns()
		counts(false)
	}
}

// What a row holds that somebody is not shown picks no row of another kind for them.
func TestAConditionGoesByNoRowThatIsNotShown(t *testing.T) {
	s := newShelves(t)
	for kind, shownTo := range map[string]string{shelfBook: "people", shelfTill: "money", shelfDiary: "keeper"} {
		seedRowIn(t, s.MemQLEngine, kind, "told", "ownerUserId", userRef("keeper"), "self", map[string]any{"text": "a secret", "underId": shelfMark + ":" + shelfName(kind) + "-told"})
		mark := shelfName(kind) + "-told"
		seedAuthorityFixture(t, s.MemQLEngine, shelfMark, mark, map[string]any{})
		for _, who := range []string{shownTo, "see", "manager", "primary-owner"} {
			shown := who == shownTo || kind != shelfDiary && who == "primary-owner" || kind == shelfBook && who == "manager"
			for _, condition := range []string{
				fmt.Sprintf(`parentOf(concept==%q && text=="a secret")`, kind),
				fmt.Sprintf(`concept==%q && parentOf(concept==%q && text=="a secret")`, shelfMark, kind),
			} {
				answer, err := s.Execute(request(s.MemQLEngine, s.cast[who]), condition)
				require.NoError(t, err, condition)
				found := slices.ContainsFunc(answer.Bundle.GetNodes(), func(node *memqlv1.MemoryNode) bool { return BareShortId(node.GetId()) == mark })
				assert.Equal(t, shown, found, "%s: %s", who, condition)
			}
		}
	}
}

// tells is the one row that the answer to a write holds.
func (a *lettersApp) tells(t *testing.T, ctx context.Context, statement string) *memqlv1.MemoryNode {
	t.Helper()
	answer, err := a.Execute(ctx, statement)
	require.NoError(t, err, statement)
	require.Len(t, answer.Bundle.GetNodes(), 1)
	node := answer.Bundle.GetNodes()[0]
	require.Equal(t, []string{node.GetId()}, answer.Bundle.GetRootIds())
	return node
}

// assertTellsOnly is for the answer to somebody who is not shown the row they wrote.
func assertTellsOnly(t *testing.T, node *memqlv1.MemoryNode, concept, id string, fields map[string]any) {
	t.Helper()
	assert.Equal(t, concept+":"+id, node.GetId())
	assert.Equal(t, concept, node.GetConcept())
	assert.Equal(t, fields, node.GetPayload().AsMap())
	assert.Empty(t, node.GetCreatedBy())
	assert.Nil(t, node.GetCreatedAt())
	assert.Nil(t, node.GetProvenance())
	assert.Nil(t, node.GetSchema())
}

// A write tells whoever is not shown the row its id and what they wrote themselves.
func TestAWriteTellsNoMoreThanItsWriterIsShown(t *testing.T) {
	s := newShelves(t)
	owner := func() context.Context { return request(s.MemQLEngine, s.cast["primary-owner"]) }
	// The Owner changes a row of another account, and is not shown it.
	seed := func(id, account string, extra map[string]any) {
		extra["text"] = "a secret"
		seedRowIn(t, s.MemQLEngine, shelfCrate, id, "ownerUserId", userRef("keeper"), account, extra)
	}
	seed("shown", "self", map[string]any{"tags": []any{"private"}})
	seed("kept", "client", map[string]any{"tags": []any{"private"}})
	assertTellsOnly(t, s.tells(t, owner(), `mutation crateTag(id: "kept", tags: ["new"], about: "one")`), shelfCrate, "kept",
		map[string]any{"tags": []any{"new"}, "aboutId": "one"})
	assert.Equal(t, []any{"private", "new"}, s.stored(t, shelfCrate, "kept")["tags"], "it is written all the same")
	assertTellsOnly(t, s.tells(t, owner(), `mutation crateChange(id: "kept", text: "mine")`), shelfCrate, "kept", map[string]any{"text": "mine"})
	assertTellsOnly(t, s.tells(t, owner(), fmt.Sprintf(`insert(%q, id="kept", payload={"text":"raw"})`, shelfCrate)), shelfCrate, "kept", map[string]any{"text": "raw"})

	// Of a row that they are shown they are told all, and so is the server's own work.
	whole := s.tells(t, owner(), `mutation crateChange(id: "shown", text: "theirs")`)
	assert.Equal(t, []any{"private"}, whole.GetPayload().AsMap()["tags"])
	assert.NotNil(t, whole.GetCreatedAt())
	nobodys := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "shelves"))
	whole = s.tells(t, request(s.MemQLEngine, nobodys), `mutation crateChange(id: "kept", text: "the server's")`)
	assert.Equal(t, []any{"private", "new"}, whole.GetPayload().AsMap()["tags"])
	inTheirName := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(context.Background(), "primary-owner"))
	assertTellsOnly(t, s.tells(t, request(s.MemQLEngine, inTheirName), `mutation crateChange(id: "kept", text: "for them")`), shelfCrate, "kept", map[string]any{"text": "for them"})

	// The event of the change does not reach them either.
	row := streamedRow(t, s.MemQLEngine, shelfCrate, "kept")
	stream := s.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), s.cast["primary-owner"]))
	reader, _ := auth.AccessFromContext(s.cast["primary-owner"])
	assert.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload))

	// Nor does a refusal say what is stored.
	for prefix, account := range map[string]string{"": "client", "shown-": "self"} {
		seed(prefix+"old", account, map[string]any{"due": "the stored words"})
		seed(prefix+"astray", account, map[string]any{"aboutId": "v1:identity:group:the-stored-words"})
	}
	for _, id := range []string{"old", "astray"} {
		_, err := s.Execute(owner(), fmt.Sprintf(`mutation crateChange(id: %q, text: "mine")`, id))
		require.Error(t, err)
		assert.NotContains(t, strings.ReplaceAll(err.Error(), "-", " "), "the stored words", id)
		_, err = s.Execute(owner(), fmt.Sprintf(`mutation crateChange(id: "shown-%s", text: "mine")`, id))
		require.Error(t, err)
		assert.Contains(t, strings.ReplaceAll(err.Error(), "-", " "), "the stored words", "a row they are shown")
	}
	_, err := s.Execute(owner(), fmt.Sprintf(`insert(%q, id="kept", payload={"aboutId":"v1:identity:group:my-words"})`, shelfCrate))
	assert.ErrorContains(t, err, "my-words", "what they wrote themselves")

	// Without places, and of a kind that says nothing, the answer is as it was.
	forgetWhoReadsTheShelves()
	whole = s.tells(t, owner(), `mutation crateChange(id: "kept", text: "mine")`)
	assert.Equal(t, []any{"private", "new"}, whole.GetPayload().AsMap()["tags"])
	RegisterShownBy(shelfCrate, "shelves/see")
	t.Cleanup(auth.SetPlacesDecide(false))
	whole = s.tells(t, owner(), `mutation crateChange(id: "kept", text: "mine")`)
	assert.Equal(t, []any{"private", "new"}, whole.GetPayload().AsMap()["tags"])
}

// A personal row is written by its owner alone, whatever a write names. Everybody else is
// answered as if there were no such row.
func TestAPersonalRowIsWrittenByItsOwnerAlone(t *testing.T) {
	s := newShelves(t)
	writers := map[string]context.Context{"for the Owner": auth.ContextWithInternalOrigin(auth.ContextWithUserActor(context.Background(), "primary-owner"))}
	for _, who := range []string{"primary-owner", "manager", "nothing", badgeOf + "primary-owner"} {
		writers[who] = s.cast[who]
	}
	versions := func(id string) int64 {
		n, err := s.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("id = ?", id).Count(context.Background())
		require.NoError(t, err)
		return n
	}
	for _, kind := range []string{shelfDiary, shelfVisit} {
		name := shelfName(kind)
		seedRowIn(t, s.MemQLEngine, kind, "kept", "ownerUserId", userRef("keeper"), "self", map[string]any{"text": "a secret"})
		seedRowIn(t, s.MemQLEngine, kind, "nobodys", "", "", "self", map[string]any{"text": "a secret"})
		for who, signIn := range writers {
			refusal := func(statement, id string) string {
				_, err := s.Execute(request(s.MemQLEngine, signIn), fmt.Sprintf(statement, id))
				if !assert.Error(t, err, "%s: %s", who, fmt.Sprintf(statement, id)) {
					return ""
				}
				return strings.ReplaceAll(err.Error(), id, "ID")
			}
			mine := BareShortId(rowAuthzActorUserId(signIn))
			change := `mutation ` + name + `Change(id: %q, text: "mine")`
			for _, prefix := range []string{"", kind + ":"} {
				absent := refusal(change, prefix+"gone")
				require.Contains(t, absent, "row")
				for _, row := range []string{"kept", "nobodys"} {
					before := versions(kind + ":" + row)
					for _, statement := range []string{
						change,
						`mutation ` + name + `Drop(id: %q)`,
						`mutation ` + name + `Put(id: %q, text: "mine")`,
						fmt.Sprintf(`insert(%q, id=%%q, payload={"ownerUserId":%q})`, kind, mine),
						fmt.Sprintf(`insert(%q, id=%%q, payload={"ownerUserId":%q})`, kind, userRef(mine)),
						fmt.Sprintf(`insert(%q, id=%%q, payload={"text":"mine"})`, kind),
						fmt.Sprintf(`insert(%q, id=%%q, payload={"accountId":"self","due":"no time"})`, kind),
					} {
						assert.Equal(t, absent, refusal(statement, prefix+row), "%s: %s", who, statement)
					}
					assert.Equal(t, before, versions(kind+":"+row), "%s: nothing is stored", who)
				}
			}
		}

		// Its owner writes it, under either name of theirs, and hands it to nobody.
		for _, who := range []string{"primary-owner", "manager", "keeper"} {
			own := func() context.Context { return request(s.MemQLEngine, s.cast[who]) }
			require.NoError(t, s.runs(own(), `mutation %sPut(id: "of-%s", text: "x")`, name, who))
			require.NoError(t, s.runs(own(), `mutation %sChange(id: "%s:of-%s", text: "y")`, name, kind, who))
			for _, spelled := range []string{who, userRef(who)} {
				require.NoError(t, s.runs(own(), `insert(%q, id="of-%s", payload={"ownerUserId":%q,"text":"z"})`, kind, who, spelled))
			}
			_ = s.runs(own(), `insert(%q, id="of-%s", payload={"ownerUserId":"everything"})`, kind, who)
			_ = s.runs(own(), `insert(%q, id="of-%s", payload={"ownerUserId":""})`, kind, who)
			assert.Error(t, s.runs(own(), `mutation %sGive(id: "of-%s", to: "everything")`, name, who))
			inTheirName := request(s.MemQLEngine, auth.ContextWithInternalOrigin(auth.ContextWithUserActor(context.Background(), who)))
			assert.Error(t, s.runs(inTheirName, `insert(%q, id="of-%s", payload={"ownerUserId":"everything"})`, kind, who))
			assert.Equal(t, who, BareShortId(stringFromAny(s.stored(t, kind, "of-"+who)["ownerUserId"])), "%s: %s", who, kind)
			require.NoError(t, s.runs(own(), `mutation %sDrop(id: "of-%s")`, name, who))
		}

		// The server's own work, and a kind that is not personal, are as they were.
		nobodys := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "shelves"))
		require.NoError(t, s.runs(request(s.MemQLEngine, nobodys), `mutation %sChange(id: "kept", text: "the server's")`, name))
		UnregisterShown(kind)
		require.NoError(t, s.runs(request(s.MemQLEngine, s.cast["primary-owner"]), `mutation %sChange(id: "kept", text: "the Owner's")`, name))
		RegisterPersonal(kind)
	}
	// So is everything where places do not decide.
	t.Cleanup(auth.SetPlacesDecide(false))
	for _, kind := range []string{shelfDiary, shelfVisit} {
		require.NoError(t, s.runs(request(s.MemQLEngine, s.cast["primary-owner"]), `insert(%q, id="kept", payload={"ownerUserId":"primary-owner"})`, kind))
	}
}

// A tick that is taken, or that somebody no longer counts for, ends the events of a stream that
// is open, from the next one on.
func TestATickTakenEndsTheEvents(t *testing.T) {
	s := newShelves(t)
	for kind, tick := range map[string]string{shelfBook: "people", shelfCrate: "see", shelfTill: "money"} {
		row := streamedRow(t, s.MemQLEngine, kind, "here")
		signIn := s.cast["everything"]
		reader, _ := auth.AccessFromContext(signIn)
		stream := s.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
		hears := func() bool {
			return AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload) == SubscriptionAdmit
		}
		require.True(t, hears(), kind)
		setTick(t, s.MemQLEngine, "everything", "shelves/"+tick, false)
		if kind == shelfCrate {
			assert.True(t, hears(), "the other permission shows it")
			setTick(t, s.MemQLEngine, "everything", "shelves/money", false)
		}
		assert.False(t, hears(), kind)
		for _, again := range []string{"see", "people", "money"} {
			setTick(t, s.MemQLEngine, "everything", "shelves/"+again, true)
		}
		assert.True(t, hears(), kind)
	}
}

func TestAnUnreadTickShowsNothing(t *testing.T) {
	s := newShelves(t)
	blind := &blindTo{names: []string{conceptRbacTick}}
	s.database().AddQueryHook(blind)
	for who, kinds := range map[string][]string{
		"primary-owner": {shelfBook, shelfCrate, shelfTill}, "everything": {shelfBook, shelfCrate, shelfTill}, "keeper": {shelfBook, shelfDiary},
	} {
		for _, kind := range kinds {
			name := shelfName(kind)
			row := streamedRow(t, s.MemQLEngine, kind, "here")
			reader, _ := auth.AccessFromContext(s.cast[who])
			s.shows.rows = func() []memorynodes.MemoryNode { return []memorynodes.MemoryNode{row} }
			statements := []string{rawRead(kind), fmt.Sprintf(`id==%q`, kind+":here"), "query " + name + "All()", "query " + name + "Count()",
				fmt.Sprintf(`withDepth(concept==%q, 1)`, shelfMark), `builtin stampsShow()`}
			ways := func() (event SubscriptionAdmission, one rowAuthzAdmission, none bool) {
				stream := s.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), s.cast[who]))
				ctx := request(s.MemQLEngine, s.cast[who])
				return AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload), rowAuthzAdmits(ctx, kind, row.ID, row.Payload), s.readableKind(ctx, kind).always(false)
			}
			for _, statement := range statements {
				_, err := s.Execute(request(s.MemQLEngine, s.cast[who]), statement)
				require.NoError(t, err, "%s: %s", who, statement)
				blind.while.Store(true)
				_, err = s.Execute(request(s.MemQLEngine, s.cast[who]), statement)
				blind.while.Store(false)
				var refusal *BuiltinRefusal
				if assert.ErrorAs(t, err, &refusal, "%s: %s", who, statement) {
					assert.Equal(t, CodeAccessUnavailable, refusal.Code)
					assert.Contains(t, refusal.Sentence, "try again")
				}
			}
			event, one, none := ways()
			require.True(t, event == SubscriptionAdmit && one == rowAuthzAdmit && !none, "%s: %s is shown while the ticks can be read", who, kind)
			blind.while.Store(true)
			event, one, none = ways()
			blind.while.Store(false)
			assert.Equal(t, SubscriptionDeny, event, "%s: %s", who, kind)
			assert.Equal(t, rowAuthzDeny, one, "%s: %s", who, kind)
			assert.True(t, none, "%s: %s", who, kind)
		}
	}
	// A builtin that shows no such row answers as before.
	s.shows.rows = func() []memorynodes.MemoryNode { return nil }
	blind.while.Store(true)
	_, err := s.Execute(request(s.MemQLEngine, s.cast["everything"]), `builtin stampsShow()`)
	blind.while.Store(false)
	require.NoError(t, err)
	// What leads to no such kind is read as before.
	blind.while.Store(true)
	_, err = s.Execute(request(s.MemQLEngine, s.cast["everything"]), `query activeRoles()`)
	blind.while.Store(false)
	require.NoError(t, err)
}

// Who reads a kind says nothing of who writes it.
func TestWhatShowsAKindChangesNoWrite(t *testing.T) {
	a := newLettersApp(t)
	RegisterShownBy(actionLetter, "letters/send")
	RegisterShownBy(actionBoard, "letters/send")
	t.Cleanup(func() { UnregisterShown(actionLetter); UnregisterShown(actionBoard) })
	seedPrincipal(t, a.MemQLEngine, "sends", auth.Role("viewer"))
	setTick(t, a.MemQLEngine, "sends", "letters/see", true)
	setTick(t, a.MemQLEngine, "sends", "letters/send", true)
	seedRowIn(t, a.MemQLEngine, actionLetter, "theirs", "ownerUserId", userRef("manager"), "self", map[string]any{"text": "x"})
	seedRowIn(t, a.MemQLEngine, actionBoard, "theirs", "ownerUserId", userRef("manager"), "self", map[string]any{"text": "x"})

	require.NoError(t, a.action(a.as(t, "member"), "write", func(ctx context.Context) error {
		assertTellsOnly(t, a.tells(t, ctx, `mutation jotLetter(id: "made", text: "y")`), actionLetter, "made", map[string]any{"text": "y"})
		assertTellsOnly(t, a.tells(t, ctx, `mutation changeletter(id: "theirs", text: "y")`), actionLetter, "theirs", map[string]any{"text": "y"})
		return nil
	}), "without the permission that shows it")
	assert.Equal(t, "y", a.stored(t, actionLetter, "theirs")["text"])
	assert.Empty(t, idsVisibleTo(t, a.MemQLEngine, a.as(t, "member"), rawRead(actionLetter)))

	assert.True(t, idsVisibleTo(t, a.MemQLEngine, a.as(t, "sends"), rawRead(actionLetter))["theirs"])
	require.NoError(t, a.action(a.as(t, "sends"), "send", func(ctx context.Context) error {
		whole := a.tells(t, ctx, `mutation changeletter(id: "theirs", text: "z")`).GetPayload().AsMap()
		assert.Equal(t, "manager", BareShortId(stringFromAny(whole["ownerUserId"])), "whoever is shown it is told the whole row")
		return nil
	}))
	assert.True(t, idsVisibleTo(t, a.MemQLEngine, a.as(t, "sends"), rawRead(actionBoard))["theirs"])
	assert.Error(t, a.makes(a.as(t, "sends"), "changeletter", "theirs"), "outside of an action")
	assert.Error(t, a.action(a.as(t, "sends"), "send", func(ctx context.Context) error { return a.makes(ctx, "changepinboard", "theirs") }), "a kind of no app")
}

// Where places do not decide, what a kind says of who reads it changes no answer, and no
// statement more is asked for one.
func TestWithoutPlacesWhatShowsAKindIsNotAsked(t *testing.T) {
	s := newShelves(t)
	t.Cleanup(auth.SetPlacesDecide(false))
	reads := &streamReads{}
	s.database().AddQueryHook(reads)
	for who, signIn := range s.cast {
		s.cast[who] = ContextWithFreshRead(context.WithValue(signIn, streamReadsKey{}, reads))
	}
	type answer struct {
		seen   map[string][]string
		counts int
		asked  int64
	}
	all := func() map[string]answer {
		answers := map[string]answer{}
		for _, kind := range shelfKinds {
			for who := range maps.Keys(s.cast) {
				before := reads.n.Load()
				one := answer{seen: s.sees(t, who, kind, "here", "away", "loose"), counts: s.counts(t, who, kind)}
				one.asked = reads.n.Load() - before
				answers[who+", "+kind] = one
			}
		}
		return answers
	}
	with := all()
	forgetWhoReadsTheShelves()
	without := all()
	assert.Equal(t, without, with)
	for cell, want := range map[string]string{
		"primary-owner, " + shelfTill:  "here away loose",
		"primary-owner, " + shelfDiary: "here loose",
		"primary-owner, " + shelfVisit: "",
		"keeper, " + shelfDiary:        "here away loose",
		"everything, " + shelfTill:     "",
		"everything, " + shelfDiary:    "",
	} {
		assertSees(t, cell, with[cell].seen, strings.Fields(want)...)
		assert.NotZero(t, with[cell].asked, cell)
	}
}
