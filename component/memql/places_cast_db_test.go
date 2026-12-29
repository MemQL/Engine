package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// THE CAST. Everybody that there is where places decide, and every right: what
// auth.DecideFor answers, what the gate of each sort of construct does and what somebody is
// told of themselves (myPermissions) are the same, and what the table here says.
//
// The table is worked out here and not by the code that decides. The Engine's own
// permissions are written down below, and the registry has to have exactly those: whoever
// adds or changes one says so here as well. Those of the test's apps are as the tests
// declare them.

// aPermission is one permission of the table.
type aPermission struct {
	who    auth.PermissionFor
	money  auth.MoneyAnswer
	needs  string // by its whole name, "" for none
	rights []auth.VerbResource
}

var ownPermissions = map[string]aPermission{
	"settings/language":    {auth.ForOwnerAndManager, auth.NotMoney, "", []auth.VerbResource{{Verb: "read", Resource: "app:settings/language"}}},
	"settings/automations": {auth.ForTeam, auth.NotMoney, "", []auth.VerbResource{{Verb: "read", Resource: "app:cluster/automations"}}},
	"accounts/keep": {auth.ForOwner, auth.NotMoney, "", []auth.VerbResource{
		{Verb: "execute", Resource: "app:accounts/inventory"},
		{Verb: "execute", Resource: "app:accounts/move"},
		{Verb: "execute", Resource: "app:accounts/placement"},
		{Verb: "read", Resource: "app:accounts/placement"},
	}},
}

type permissionTable map[string]aPermission

// registered is the registry as a table.
func registered() permissionTable {
	table := permissionTable{}
	for _, app := range auth.Permissions() {
		for _, p := range app.Permissions {
			one := aPermission{p.For, p.Money, "", p.Opens}
			if p.Needs != "" {
				one.needs = app.App + "/" + p.Needs
			}
			table[app.App+"/"+p.ID] = one
		}
	}
	return table
}

// opens is the permission that opens a right, "" where none does.
func (table permissionTable) opens(right auth.VerbResource) string {
	for name, p := range table {
		if slices.Contains(p.rights, right) {
			return name
		}
	}
	return ""
}

// castMember is one of the cast.
type castMember struct {
	name  string
	place auth.Place // "" for none
	badge bool
	ticks []string
	ctx   context.Context // their sign-in
}

// shouldHave is the table for a permission: whether somebody has it.
func (s castMember) shouldHave(table permissionTable, name string) bool {
	p, declared := table[name]
	manages := s.place == auth.PlaceManager && !s.badge
	switch {
	case s.place == "" || !declared:
		return false
	case s.place == auth.PlaceOwner && !s.badge, p.who == auth.ForEverybody:
		return true
	case p.who == auth.ForOwnerAndManager:
		return manages
	case p.who == auth.ForOwner:
		return false
	case manages && p.money == auth.NotMoney:
		return true
	}
	// The team's: ticked, with what it needs, and no money with a badge. For a Manager that is
	// the money alone. An Owner's or a Manager's badge has nothing of it.
	return (manages || s.place == auth.PlaceMember) && slices.Contains(s.ticks, name) && !(s.badge && p.money == auth.IsMoney) &&
		(p.needs == "" || s.shouldHave(table, p.needs))
}

// shouldHold is the table for a right.
func (s castMember) shouldHold(table permissionTable, right auth.VerbResource) bool {
	if name := table.opens(right); name != "" {
		return s.shouldHave(table, name)
	}
	switch {
	case s.place == "":
		return false
	case s.place == auth.PlaceOwner && !s.badge:
		return true
	case right.Resource == auth.ResourceData:
		return right.Verb == auth.VerbRead
	case right.Resource == auth.ResourcePrincipal, right.Resource == auth.ResourceConstruct, right.Resource == auth.ResourceDeployment,
		right == auth.VerbResource{Verb: auth.VerbCreate, Resource: auth.ResourceAdmission}:
		return s.place == auth.PlaceManager && !s.badge
	}
	return false
}

var writesOfData = []string{auth.VerbCreate, auth.VerbUpdate, auth.VerbDelete}

// castApp has a permission of each sort, and for each right that there is one builtin,
// one query, one mutation and one logic that ask for it.
type castApp struct {
	table  permissionTable
	rights []auth.VerbResource
	inside func(ctx context.Context) // what the builtin does
}

func (c *castApp) IntegrationName() string { return "cast" }

func (c *castApp) Capabilities() []IntegrationCapability {
	return []IntegrationCapability{{Name: "act", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
		c.inside(ctx)
		return nil, nil
	}}}
}

const castConcepts = `/// Somebody's own memo.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept memo {
  ownerUserId string
  text        string!
}
`

// newCast is an instance with the app and all of the cast.
func newCast(t *testing.T) (*lettersApp, *castApp, []castMember) {
	t.Helper()
	require.Equal(t, permissionTable(ownPermissions), registered(), "the Engine's own permissions are others than ownPermissions says: decide who has them, and write it there")
	t.Cleanup(func() { auth.UnregisterPermissions("cast") })
	declare := func(id, needs string, who auth.PermissionFor, money auth.MoneyAnswer, rights ...auth.VerbResource) auth.Permission {
		return auth.Permission{ID: id, Says: "Do " + id, For: who, Money: money, Needs: needs, Opens: rights}
	}
	does := func(verb, part string) auth.VerbResource {
		return auth.VerbResource{Verb: verb, Resource: "app:cast" + part}
	}
	auth.RegisterPermissions("cast", auth.Own,
		declare("help", "", auth.ForEverybody, auth.NotMoney, does(auth.VerbRead, "/help")),
		declare("see", "", auth.ForTeam, auth.NotMoney, does(auth.VerbRead, "")),
		declare("play", "see", auth.ForTeam, auth.NotMoney, does(auth.VerbExecute, "/play"), does(auth.VerbUpdate, "/play")),
		declare("encore", "play", auth.ForTeam, auth.NotMoney, does(auth.VerbExecute, "/encore")),
		declare("pay", "see", auth.ForTeam, auth.IsMoney, does(auth.VerbExecute, "/pay")),
		declare("tip", "pay", auth.ForTeam, auth.NotMoney, does(auth.VerbExecute, "/tip")),
		declare("direct", "", auth.ForOwnerAndManager, auth.NotMoney, does(auth.VerbExecute, "/direct")),
		declare("fees", "", auth.ForOwner, auth.IsMoney, does(auth.VerbExecute, "/fees")),
		declare("close", "", auth.ForOwner, auth.NotMoney, does(auth.VerbExecute, "/close")))

	c := &castApp{}
	for _, app := range auth.Permissions() {
		for _, p := range app.Permissions {
			c.rights = append(c.rights, p.Opens...)
		}
	}
	for _, resource := range []string{auth.ResourceData, auth.ResourcePrincipal, auth.ResourceAdmission, auth.ResourceConstruct,
		auth.ResourceDeployment, auth.ResourceGroup, auth.ResourceRole} {
		for _, verb := range knownVerbs() {
			c.rights = append(c.rights, auth.VerbResource{Verb: verb, Resource: resource})
		}
	}
	var builtins, queries, mutations, logics, seeds strings.Builder
	seeds.WriteString(deskSeeds)
	for i, right := range c.rights {
		fmt.Fprintf(&builtins, "/// Asks for a right.\n@executor(\"integration.cast.act\")\n@requiresCapability(%q, %q)\nbuiltin castAct%d { }\n\n", right.Verb, right.Resource, i)
		gate := fmt.Sprintf("@requiresCapability(%q, %q)\n", right.Verb, right.Resource)
		fmt.Fprintf(&queries, "/// Asks for a right.\n%squery memo castQuery%d {\n  filter row => row.id != \"\"\n}\n\n", gate, i)
		fmt.Fprintf(&mutations, "/// Asks for a right.\n%s@actor\nmutation memo castMutation%d {\n  args {\n    id string!\n  }\n  insert {\n    id: args.id\n    ownerUserId: actor.userId\n    text: \"x\"\n  }\n}\n\n", gate, i)
		fmt.Fprintf(&logics, "/// Asks for a right.\n%slogic castLogic%d {\n  args {\n    of any\n  }\n  return args.of\n}\n\n", gate, i)
		if strings.HasPrefix(right.Resource, "app:cast") {
			fmt.Fprintf(&seeds, "@description(\"owner: the cast.\")\nseed capability cast-%d { roleSlug: \"owner\"  verb: %q  resourceType: %q  predefined: true }\n", i, right.Verb, right.Resource)
		}
	}
	registerPack(t, "cast", map[string]string{"concepts.memql": castConcepts, "builtins.memql": builtins.String(), "queries.memql": queries.String(),
		"mutations.memql": mutations.String(), "logic.memql": logics.String(), "seeds.memql": seeds.String()})
	a := newLettersApp(t)
	c.table = registered()
	require.NoError(t, a.RegisterIntegration(c))

	// Each permission of the team's with all that it needs, by name.
	needs := map[string][]string{}
	for name, p := range c.table {
		for next := name; p.who == auth.ForTeam && next != ""; next = c.table[next].needs {
			needs[name] = append(needs[name], next)
		}
	}
	require.GreaterOrEqual(t, len(needs), 12)
	member := func(name string, ticks ...string) castMember {
		seedPrincipal(t, a.MemQLEngine, name, "viewer")
		for _, tick := range ticks {
			setTick(t, a.MemQLEngine, name, tick, true)
		}
		return castMember{name: name, place: auth.PlaceMember, ticks: ticks}
	}
	var everything []string
	cast := []castMember{{name: "primary-owner", place: auth.PlaceOwner}, {name: "manager", place: auth.PlaceManager}, member("nothing-ticked")}
	for name, ticks := range needs {
		cast = append(cast, member("has-"+strings.ReplaceAll(name, "/", "-"), ticks...))
		everything = append(everything, ticks...)
	}
	slices.Sort(everything)
	everything = slices.Compact(everything)
	// What roles give counts like ticks, and gives no money. A Manager gets nothing by one.
	setRole(t, a.MemQLEngine, "player", "Player", true, "cast/play", "cast/see")
	setRole(t, a.MemQLEngine, "watcher", "Watcher", true, "cast/pay", "cast/see", "cast/tip", "gone/pay")
	by := member("has-two-roles")
	by.ticks = []string{"cast/play", "cast/see", "cast/tip"}
	cast = append(cast, by, member("tips-by-a-role", "cast/pay"))
	cast[len(cast)-1].ticks = []string{"cast/pay", "cast/see", "cast/tip"}
	for _, has := range [][2]string{{by.name, "player"}, {by.name, "watcher"}, {"tips-by-a-role", "watcher"}, {"manager", "watcher"}, {"primary-owner", "watcher"}} {
		giveRole(t, a.MemQLEngine, has[0], has[1], true)
	}
	cast = append(cast,
		member("needs-nothing-ticked", "cast/play", "cast/encore", "cast/tip", "letters/write"),
		member("needs-the-middle", "cast/see", "cast/encore", "cast/tip"),
		member("not-the-teams", "cast/close", "cast/direct", "cast/fees", "accounts/keep", "settings/language", "cast/nothing", "gone/pay"),
		member("everything-ticked", everything...))
	for i := range cast {
		cast[i].ctx = signedInOn(t, a.MemQLEngine, cast[i].name)
	}
	// The Owner turned the money on for a Manager, who has what it needs by their place.
	rich := member("manager-with-the-money", "cast/pay")
	rich.place = auth.PlaceManager
	changePerson(t, a.MemQLEngine, rich.name, `{place: "manager"}`)
	rich.ctx = signedInOn(t, a.MemQLEngine, rich.name)
	cast = append(cast, rich)
	// A manager's and the Owner's ticks, should there be any, are nothing to a badge.
	setTick(t, a.MemQLEngine, "manager", "cast/see", true)
	for _, of := range []castMember{cast[0], cast[1], cast[2], cast[len(cast)-2], rich} {
		badge, err := signInOn(t, a.MemQLEngine, of.name, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "owner"})
		require.NoError(t, err)
		of.name, of.badge, of.ctx = of.name+"'s badge", true, badge
		cast = append(cast, of)
	}
	// Whoever is suspended was signed in before.
	suspended := member("suspended", everything...)
	suspended.place, suspended.ctx = "", signedInOn(t, a.MemQLEngine, "suspended")
	changePerson(t, a.MemQLEngine, "suspended", `{suspendedAt: "2026-01-01T00:00:00Z"}`)
	return a, c, append(cast, suspended, castMember{name: "a visitor", ctx: auth.ContextWithAnonymousActor(context.Background())})
}

// told is what somebody is told of themselves.
func told(t *testing.T, e *MemQLEngine, signIn context.Context) (place string, rights []auth.VerbResource, permissions []string, err error) {
	t.Helper()
	res, err := e.Execute(request(e, signIn), `builtin myPermissions()`)
	if err != nil {
		return "", nil, nil, err
	}
	row := MaterializeRows(res)[0]
	if payload, ok := row["payload"].(map[string]any); ok {
		row = payload
	}
	encoded, err := json.Marshal(row)
	require.NoError(t, err)
	var answer struct {
		Place       string
		Rights      []auth.VerbResource
		Permissions []struct{ Permission, Says string }
	}
	require.NoError(t, json.Unmarshal(encoded, &answer))
	for _, p := range answer.Permissions {
		require.NotEmpty(t, p.Says)
		permissions = append(permissions, p.Permission)
	}
	return answer.Place, answer.Rights, permissions, nil
}

func TestTheWholeCast(t *testing.T) {
	a, c, cast := newCast(t)
	e := a.MemQLEngine
	require.Greater(t, len(cast), 20)
	cells := 0
	for _, who := range cast {
		place, rights, permissions, err := told(t, e, who.ctx)
		switch {
		case who.place == "":
			require.ErrorContains(t, err, "no_place", who.name)
		case who.badge:
			require.NoError(t, err, who.name)
			assert.Equal(t, "member", place, who.name)
		default:
			require.NoError(t, err, who.name)
			assert.Equal(t, string(who.place), place, who.name)
		}
		for i, right := range c.rights {
			cells++
			cell := fmt.Sprintf("%s, %s %s", who.name, right.Verb, right.Resource)
			want := who.shouldHold(c.table, right)

			ctx := request(e, who.ctx)
			subject, ok := auth.SubjectFromContext(ctx)
			require.True(t, ok, cell)
			assert.Equal(t, want, auth.DecideFor(ctx, subject, right.Verb, right.Resource).Held, "%s: the decision", cell)

			ran, writes := false, map[string]bool{}
			c.inside = func(ctx context.Context) {
				ran = true
				for _, verb := range writesOfData {
					writes[verb] = auth.DecideFor(ctx, subject, verb, auth.ResourceData).Held
				}
			}
			_, err := e.Execute(request(e, who.ctx), fmt.Sprintf(`builtin castAct%d()`, i))
			opens := want
			if right.Verb == auth.VerbCreate && right.Resource == auth.ResourceData {
				// Whoever has a place is let in to what asks for this, and is lent nothing by it.
				opens = who.place != ""
			}
			assert.Equal(t, opens, ran, "%s: the gate, which said %v", cell, err)
			if !opens {
				assert.ErrorIs(t, err, ErrCapabilityNotHeld, cell)
			}

			assert.Equal(t, want, slices.Contains(rights, right), "%s: what they are told", cell)
			permission := c.table.opens(right)
			if permission != "" {
				assert.Equal(t, want, slices.Contains(permissions, permission), "%s: the permission they are told of", cell)
			}
			ctx = request(e, who.ctx) // one for the three
			for _, call := range []string{
				fmt.Sprintf(`query castQuery%d()`, i),
				fmt.Sprintf(`mutation castMutation%d(id: "memo-%d")`, i, cells),
				fmt.Sprintf(`logic castLogic%d(of: "x")`, i),
			} {
				_, err := e.Execute(ctx, call)
				if opens {
					assert.NoError(t, err, "%s: %s", cell, call)
				} else {
					assert.ErrorIs(t, err, ErrCapabilityNotHeld, "%s: %s", cell, call)
				}
			}

			// Data is written inside an action, and otherwise by the Owner in their own session.
			if ran {
				lends := permission != "" && right.Verb != auth.VerbRead || who.place == auth.PlaceOwner && !who.badge
				for _, verb := range writesOfData {
					assert.Equal(t, lends, writes[verb], "%s: %s data inside", cell, verb)
				}
			}
		}
		// A right that nobody has declared is the Owner's alone. No list can have it.
		ctx := request(e, who.ctx)
		subject, _ := auth.SubjectFromContext(ctx)
		unknown := auth.VerbResource{Verb: auth.VerbRead, Resource: "app:nowhere"}
		want := who.shouldHold(c.table, unknown)
		assert.Equal(t, want, auth.DecideFor(ctx, subject, unknown.Verb, unknown.Resource).Held, who.name)
		refused := e.refuseBelowRequiredCapability(ctx, &Function{RequiresCapability: CapabilityRequirement(unknown)}, "unknown")
		assert.Equal(t, want, refused == nil, who.name)
	}
	t.Logf("%d of the cast, %d cells", len(cast), cells)
}

// What is changed for somebody counts at their next request on every node, and on a stream
// that they have open once its window has passed.
func TestAChangedTickReachesWhatIsOpen(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	signIn := signedInOn(t, e, "bare")
	require.NoError(t, a.makes(a.as(t, "primary-owner"), "jotLetter", "posted"))
	row, found, err := authorityRow(context.Background(), e.database(), actionLetter, "posted")
	require.NoError(t, err)
	require.True(t, found)
	stream := e.SubscriptionRankContext(auth.CarryOwnSession(context.Background(), signIn))
	reader, _ := auth.AccessFromContext(signIn)
	hears := func() bool {
		return AdmitSubscriptionRow(stream, reader, row.Concept, row.ID, row.Payload) == SubscriptionAdmit
	}
	asks := func(on *MemQLEngine) bool {
		auth.SetStandingSource(on)
		_, _, permissions, err := told(t, on, signIn)
		require.NoError(t, err)
		return slices.Contains(permissions, "letters/see")
	}
	save := func(ticks ...string) {
		t.Helper()
		_, err := e.ChangeTicks(signedInOn(t, e, "primary-owner"), "primary-owner", "bare", "", func(_, _ TickedPerson, _ bool) ([]string, error) { return ticks, nil })
		require.NoError(t, err)
	}
	assert.False(t, hears())
	for _, given := range []bool{true, false, true} {
		if given {
			save("letters/see", "letters/write")
		} else {
			save("letters/write")
		}
		assert.Equal(t, given, asks(a.other), "on the other node")
		assert.Equal(t, given, asks(e), "on this node")
		windowBegan(t, stream, longAgo())
		assert.Equal(t, given, hears(), "on the open stream")
		windowBegan(t, stream, time.Now())
	}
}
