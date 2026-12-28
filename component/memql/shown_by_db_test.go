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
	var concepts, queries, relations strings.Builder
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
		fmt.Fprintf(&concepts, "/// One %s.\n%s\nconcept %s {\n  ownerUserId string\n  accountId string\n  text string\n}\n\n", name, rule, name)
		fmt.Fprintf(&queries, "/// All of them.\n@unbounded(\"the rows of a test\")\nquery %s %sAll { }\n\n", name, name)
		fmt.Fprintf(&queries, "/// How many there are.\nquery %s %sCount {\n  filter row => row.id != \"\"\n  count\n}\n\n", name, name)
		fmt.Fprintf(&queries, "/// All of them, for whoever may look after people.\n@unbounded(\"the rows of a test\")\n@requiresRank(\"admin\")\nquery %s %sGated { }\n\n", name, name)
		fmt.Fprintf(&relations, "  %sId string\n  @relationship(type=\"references\", as=%q, field=\"%sId\", target=%s, direction=\"outgoing\")\n", name, name, name, name)
	}
	fmt.Fprintf(&concepts, "/// A mark, which leads to one of them.\n@serverWritten\n@rowAuthz(public, requiresIdentity, reason=\"It says where a row lies.\")\n@belongsTo(cluster)\nconcept mark {\n%s}\n", relations.String())
	return map[string]string{"concepts.memql": concepts.String(), "queries.memql": queries.String()}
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

// Whoever is asked about for a row of another account goes by what the kind says too.
func TestAPersonAskedAboutGoesByWhatShowsTheKind(t *testing.T) {
	s := newShelves(t)
	for kind, want := range map[string]bool{shelfCard: true, shelfBook: false, shelfDiary: false} {
		may, err := s.PersonMayReadRow(request(s.MemQLEngine, s.cast["manager"]), "primary-owner", kind, "away",
			map[string]any{"accountId": "client", "ownerUserId": userRef("keeper")})
		require.NoError(t, err)
		assert.Equal(t, want, may, kind)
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
	for _, who := range []string{"primary-owner", "everything", "keeper"} {
		for _, kind := range []string{shelfBook, shelfCrate, shelfTill, shelfDiary} {
			name := shelfName(kind)
			row := streamedRow(t, s.MemQLEngine, kind, "here")
			reader, _ := auth.AccessFromContext(s.cast[who])
			for _, statement := range []string{rawRead(kind), fmt.Sprintf(`id==%q`, kind+":here"), "query " + name + "All()", "query " + name + "Count()",
				fmt.Sprintf(`withDepth(concept==%q, 1)`, shelfMark)} {
				blind.while.Store(true)
				_, err := s.Execute(request(s.MemQLEngine, s.cast[who]), statement)
				blind.while.Store(false)
				var refusal *BuiltinRefusal
				if assert.ErrorAs(t, err, &refusal, "%s: %s", who, statement) {
					assert.Equal(t, CodeAccessUnavailable, refusal.Code)
					assert.Contains(t, refusal.Sentence, "try again")
				}
			}
			blind.while.Store(true)
			stream := s.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), s.cast[who]))
			assert.Equal(t, SubscriptionDeny, AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload), "%s: %s", who, kind)
			ctx := request(s.MemQLEngine, s.cast[who])
			assert.Equal(t, rowAuthzDeny, rowAuthzAdmits(ctx, kind, row.ID, row.Payload), "%s: %s", who, kind)
			assert.True(t, s.readableKind(ctx, kind).always(false), "%s: %s", who, kind)
			blind.while.Store(false)
		}
	}
	// What leads to no such kind is read as before.
	blind.while.Store(true)
	_, err := s.Execute(request(s.MemQLEngine, s.cast["everything"]), `query activeRoles()`)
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
		if err := a.makes(ctx, "jotLetter", "made"); err != nil {
			return err
		}
		return a.makes(ctx, "changeletter", "theirs")
	}), "without the permission that shows it")
	assert.Empty(t, idsVisibleTo(t, a.MemQLEngine, a.as(t, "member"), rawRead(actionLetter)))

	assert.True(t, idsVisibleTo(t, a.MemQLEngine, a.as(t, "sends"), rawRead(actionLetter))["theirs"])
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
