package auth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

// standings is a StandingSource that answers from a map and counts what it is asked.
type standings struct {
	of    map[string]Standing
	fails error
	asked int
}

func (s *standings) StandingOf(_ context.Context, userID string) (Standing, error) {
	s.asked++
	return s.of[bareUserId(userID)], s.fails
}

// withPlaces turns the switch for the length of the test and installs a source.
func withPlaces(t *testing.T, on bool, src StandingSource) {
	t.Helper()
	t.Cleanup(SetPlacesDecide(on))
	before := InstalledStandingSource()
	SetStandingSource(src)
	t.Cleanup(func() { SetStandingSource(before) })
}

// letters registers an app with a permission of each sort.
func letters(t *testing.T) {
	t.Helper()
	one := func(id string, who PermissionFor, money MoneyAnswer, needs, verb, resource string) Permission {
		return Permission{ID: id, Says: id, For: who, Money: money, Needs: needs, Opens: []VerbResource{{Verb: verb, Resource: resource}}}
	}
	register(t, "letters", Own,
		one("see", ForTeam, NotMoney, "", VerbRead, "app:letters"),
		one("write", ForTeam, NotMoney, "see", VerbExecute, "app:letters/write"),
		one("send", ForTeam, NotMoney, "see", VerbExecute, "app:letters/send"),
		one("sales", ForTeam, IsMoney, "", VerbExecute, "app:letters/sales"),
		one("keys", ForOwnerAndManager, NotMoney, "", VerbExecute, "app:letters/keys"),
		one("vault", ForOwner, NotMoney, "", VerbExecute, "app:letters/vault"),
		one("use", ForEverybody, NotMoney, "", VerbExecute, "app:letters/use"),
	)
}

func TestWhoHoldsWhat(t *testing.T) {
	letters(t)
	team := []string{"letters/see", "letters/write", "letters/send", "letters/sales"}
	who := []struct {
		name string
		Standing
	}{
		{"owner", Standing{Place: PlaceOwner}},
		{"manager", Standing{Place: PlaceManager}},
		{"member with nothing", Standing{Place: PlaceMember}},
		{"member with ticks", Standing{Place: PlaceMember, Ticks: team}},
		{"member without the needed tick", Standing{Place: PlaceMember, Ticks: []string{"letters/send"}}},
		{"member with unknown and forbidden ticks", Standing{Place: PlaceMember, Ticks: []string{"letters/gone", "gone/see", "letters/keys", "letters/vault"}}},
		{"owner's badge", Standing{Place: PlaceOwner, Ticks: team, Badge: true}},
		{"manager's badge", Standing{Place: PlaceManager, Ticks: team, Badge: true}},
		{"member's badge", Standing{Place: PlaceMember, Ticks: team, Badge: true}},
		{"nobody", Standing{Ticks: team}},
		{"a place that is none", Standing{Place: "boss", Ticks: team}},
	}
	// One letter for each of who, in their order: y holds it, - does not.
	const (
		everybody = "yyyyyyyyy--"
		managers  = "yy---------"
		owner     = "y----------"
	)
	for _, c := range []struct{ verb, resource, held string }{
		{VerbExecute, "app:letters/use", everybody},
		{VerbRead, "app:letters", "yy-y----y--"},
		{VerbExecute, "app:letters/send", "yy-y----y--"},
		{VerbExecute, "app:letters/sales", "y--y-------"},
		{VerbExecute, "app:letters/keys", managers},
		{VerbExecute, "app:letters/vault", owner},
		{VerbRead, ResourceData, everybody},
		{VerbCreate, ResourceData, owner},
		{VerbUpdate, ResourceData, owner},
		{VerbDelete, ResourceData, owner},
		{VerbRead, ResourcePrincipal, managers},
		{VerbCreate, ResourcePrincipal, managers},
		{VerbUpdate, ResourcePrincipal, managers},
		{VerbDelete, ResourcePrincipal, managers},
		{VerbCreate, ResourceAdmission, managers},
		{VerbUpdate, ResourceAdmission, owner},
		{VerbRead, ResourceConstruct, managers},
		{VerbCreate, ResourceConstruct, managers},
		{VerbUpdate, ResourceConstruct, managers},
		{VerbDelete, ResourceConstruct, managers},
		{VerbExecute, ResourceConstruct, managers},
		{VerbExecute, ResourceDeployment, managers},
		{VerbUpdate, ResourceGroup, owner},
		{VerbRead, ResourceRole, owner},
		{VerbRead, "app:nobody-declared-this", owner},
		{"write", "app:letters", owner},
	} {
		for i, w := range who {
			want := c.held[i] == 'y'
			if got := w.Holds(c.verb, c.resource); got != want {
				t.Errorf("%s, %s %s: Holds = %v, want %v", w.name, c.verb, c.resource, got, want)
			}
			withPlaces(t, true, &standings{of: map[string]Standing{"u1": w.Standing}})
			// The role that the caller came with says nothing.
			d := DecideFor(context.Background(), Subject{Role: RoleOwner, UserId: "v1:identity:user:u1"}, c.verb, c.resource)
			source, id := SourcePlace, string(w.Place)
			if app, p, ok := PermissionThatOpens(c.verb, c.resource); ok {
				source, id = SourcePermission, app+"/"+p.ID
			}
			if want := (Decision{Verb: c.verb, Resource: c.resource, Held: want, Source: source, SourceId: id}); d != want {
				t.Errorf("%s: DecideFor = %+v, want %+v", w.name, d, want)
			}
		}
	}
	if s := who[3].Standing; !s.HoldsPermission("letters", "send") || s.HoldsPermission("letters", "gone") || s.HoldsPermission("gone", "send") {
		t.Error("a permission is held by its app and its name")
	}
}

// A Manager has the money by a tick alone, and everything else of the team's by their place.
func TestTheMoneyOfAManagerIsTicked(t *testing.T) {
	letters(t)
	one := func(id, needs string, who PermissionFor, money MoneyAnswer) Permission {
		return Permission{ID: id, Says: id, For: who, Money: money, Needs: needs, Opens: []VerbResource{{Verb: VerbExecute, Resource: "app:books/" + id}}}
	}
	register(t, "books", Own,
		one("see", "", ForTeam, NotMoney),
		one("totals", "see", ForTeam, IsMoney),
		one("export", "totals", ForTeam, IsMoney),
		one("print", "totals", ForTeam, NotMoney),
		one("seal", "", ForOwner, NotMoney),
		one("sealed", "seal", ForTeam, IsMoney))
	manager := func(badge bool, ticks ...string) Standing {
		return Standing{Place: PlaceManager, Ticks: ticks, Badge: badge}
	}
	for _, c := range []struct {
		name  string
		who   Standing
		money []string // of the money, what they have
	}{
		{"nothing ticked", manager(false), nil},
		{"one ticked", manager(false, "letters/sales"), []string{"letters/sales"}},
		{"what it needs is theirs by their place", manager(false, "books/totals"), []string{"books/totals"}},
		{"it needs other money, which is ticked", manager(false, "books/totals", "books/export"), []string{"books/totals", "books/export"}},
		{"it needs other money, which is not", manager(false, "books/export"), nil},
		{"it needs what is the Owner's", manager(false, "books/sealed", "books/seal"), nil},
		{"ticks that are not money", manager(false, "letters/see", "letters/vault", "gone/pay"), nil},
		{"a badge", manager(true, "letters/sales", "books/totals", "books/export"), nil},
	} {
		withPlaces(t, true, &standings{of: map[string]Standing{"u1": c.who}})
		for _, app := range Permissions() {
			if app.App != "letters" && app.App != "books" {
				continue
			}
			for _, p := range app.Permissions {
				name := app.App + "/" + p.ID
				want := slices.Contains(c.money, name)
				if p.Money == NotMoney {
					want = p.For == ForEverybody || !c.who.Badge && p.For != ForOwner
				}
				if got := c.who.HoldsPermission(app.App, p.ID); got != want {
					t.Errorf("%s: %s = %v, want %v", c.name, name, got, want)
				}
				right := p.Opens[0]
				if d := DecideFor(context.Background(), Subject{Role: RoleManager, UserId: "u1"}, right.Verb, right.Resource); d.Held != want || d.SourceId != name {
					t.Errorf("%s: %s: %+v, want %v", c.name, name, d, want)
				}
			}
		}
	}
}

func TestThePlaceOfAStoredPerson(t *testing.T) {
	for _, c := range []struct {
		name string
		row  map[string]any
		want Place
	}{
		{"owner by the role", map[string]any{"active": true, "role": "owner"}, PlaceOwner},
		{"the role in another spelling", map[string]any{"active": true, "role": " Owner "}, PlaceOwner},
		{"developer", map[string]any{"active": true, "role": "developer"}, PlaceMember},
		{"admin", map[string]any{"active": true, "role": "admin"}, PlaceMember},
		{"user", map[string]any{"active": true, "role": "user"}, PlaceMember},
		{"viewer", map[string]any{"active": true, "role": "viewer"}, PlaceMember},
		{"the role manager is no place", map[string]any{"active": true, "role": "manager"}, PlaceMember},
		{"a role of the instance's own", map[string]any{"active": true, "role": "support-lead"}, PlaceMember},
		{"no role", map[string]any{"active": true}, PlaceMember},
		{"the field, over a lower role", map[string]any{"active": true, "role": "viewer", "place": "manager"}, PlaceManager},
		{"the field, over a higher role", map[string]any{"active": true, "role": "developer", "place": "member"}, PlaceMember},
		{"the owner's role, over the field", map[string]any{"active": true, "role": "owner", "place": "member"}, PlaceOwner},
		{"the owner's role, over another word", map[string]any{"active": true, "role": "owner", "place": "boss"}, PlaceOwner},
		{"the field alone", map[string]any{"active": true, "place": "manager"}, PlaceManager},
		{"a field with nothing stored", map[string]any{"active": true, "role": "owner", "place": nil}, PlaceOwner},
		{"never suspended", map[string]any{"active": true, "role": "owner", "suspendedAt": ""}, PlaceOwner},
		{"not deleted", map[string]any{"active": true, "role": "owner", "deleted": false}, PlaceOwner},

		{"the field names no owner", map[string]any{"active": true, "role": "viewer", "place": "owner"}, PlaceNone},
		{"a word that is no place", map[string]any{"active": true, "role": "admin", "place": "boss"}, PlaceNone},
		{"a blank word", map[string]any{"active": true, "role": "admin", "place": ""}, PlaceNone},
		{"no word at all", map[string]any{"active": true, "role": "admin", "place": 1}, PlaceNone},
		{"shut", map[string]any{"active": false, "role": "owner", "place": "manager"}, PlaceNone},
		{"not said to be active", map[string]any{"role": "owner"}, PlaceNone},
		{"suspended", map[string]any{"active": true, "role": "owner", "suspendedAt": "2026-01-02T03:04:05Z"}, PlaceNone},
		{"deleted", map[string]any{"active": true, "role": "owner", "deleted": true}, PlaceNone},
		{"nobody stored", nil, PlaceNone},
	} {
		if got := PlaceOf(c.row); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for place, want := range map[Place]Role{PlaceOwner: RoleOwner, PlaceManager: RoleManager, PlaceMember: RoleMember, PlaceNone: "", "boss": ""} {
		if got := place.Role(); got != want {
			t.Errorf("the role of %q: %q, want %q", place, got, want)
		}
	}
}

func TestAStandingThatCannotBeReadHoldsNothing(t *testing.T) {
	letters(t)
	broken := errors.New("the database is away")
	for _, c := range []struct {
		name   string
		src    StandingSource
		person string
		heard  bool
	}{
		{"the read fails", &standings{of: map[string]Standing{"u1": {Place: PlaceOwner}}, fails: broken}, "u1", true},
		{"nothing to ask", nil, "u1", true},
		{"a caller who came without an id", &standings{of: map[string]Standing{"": {Place: PlaceOwner}}}, " ", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			withPlaces(t, true, c.src)
			for _, unranked := range []bool{false, true} {
				if c.person == " " && unranked {
					continue // the server's own work
				}
				ctx, failures := ContextWithReadFailures(context.Background())
				ctx = ContextWithAdmittedAction(ctx, c.person, VerbExecute, "app:letters/send")
				subject := Subject{Role: RoleOwner, UserId: c.person, Unranked: unranked}
				for _, right := range []VerbResource{{VerbRead, ResourceData}, {VerbUpdate, ResourceData}, {VerbExecute, "app:letters/use"}} {
					if d := DecideFor(ctx, subject, right.Verb, right.Resource); d.Held {
						t.Errorf("held: %+v", d)
					}
				}
				for _, d := range EffectiveCapabilities(ctx, subject) {
					if d.Held {
						t.Errorf("held in the whole set: %+v", d)
					}
				}
				if err := failures.Err(); (err != nil) != c.heard {
					t.Errorf("heard of %v", err)
				}
			}
		})
	}
	withPlaces(t, true, &standings{fails: broken})
	ctx, failures := ContextWithReadFailures(context.Background())
	CapableFor(ctx, Subject{UserId: "u1"}, VerbRead, ResourceData)
	if !errors.Is(failures.Err(), broken) {
		t.Errorf("heard of %v, want %v", failures.Err(), broken)
	}
}

func TestServerWorkKeepsWhatItHas(t *testing.T) {
	letters(t)
	src := &standings{of: map[string]Standing{"u1": {Place: PlaceMember}}}
	withPlaces(t, false, src)
	actors := map[string]*AccessContext{
		"system":      SystemActor("sweep"),
		"maintenance": MaintenanceActor(AutomationOriginEngine, "auditEventRetentionSweep"),
		"automation":  AutomationActor(AutomationOriginEngine, "nightly"),
		"a writer":    {UserId: "system:writer", Role: RoleWriter, Unranked: true},
		"connector":   ConnectorActor("mirror"),
		"visitor":     AnonymousActor(),
	}
	see := VerbResource{Verb: VerbRead, Resource: "app:letters"}
	rights := []VerbResource{see, {VerbExecute, "app:letters/vault"}}
	for _, set := range capabilitySets {
		for right := range set {
			rights = append(rights, VerbResource{Verb: right.verb, Resource: right.resource})
		}
	}
	same := func(t *testing.T) {
		for name, actor := range actors {
			ctx := ContextWithAccess(context.Background(), actor)
			subject, ok := SubjectFromContext(ctx)
			if !ok {
				t.Fatalf("%s: no actor", name)
			}
			answers := func(on bool) (each, all []Decision) {
				defer SetPlacesDecide(on)()
				for _, right := range rights {
					each = append(each, DecideFor(ctx, subject, right.Verb, right.Resource))
				}
				return each, EffectiveCapabilities(ctx, subject)
			}
			offEach, offAll := answers(false)
			onEach, onAll := answers(true)
			if !slices.Equal(onEach, offEach) || !slices.Equal(onAll, offAll) {
				t.Errorf("%s: %+v, was %+v", name, onEach, offEach)
			}
		}
	}
	t.Run("by the compiled sets", same)

	// The catalog gives each of these roles what the compiled sets do not have.
	gives := map[VerbResource]bool{see: true, {VerbRead, ResourceData}: true}
	given := &fakeCatalog{
		ranks:  map[string]int{"owner": 400, "developer": 300, "admin": 200, "support-lead": 150, "writer": 100, "reader": 50},
		grants: map[string]map[VerbResource]bool{"owner": gives, "developer": gives, "admin": gives, "support-lead": gives, "writer": gives, "reader": gives},
	}
	installFake(t, given)
	t.Run("by the catalog", same)
	installFake(t, &fakeCatalog{
		ranks:  map[string]int{"reader": 50},
		scopes: map[string]string{"reader": "one-account"},
		grants: map[string]map[VerbResource]bool{"reader": {see: true, {VerbRead, ResourcePrincipal}: true}},
	})
	t.Run("by a role of one account", same)
	installFake(t, given)
	if src.asked != 0 {
		t.Errorf("the standing of the server was asked %d times", src.asked)
	}

	withPlaces(t, true, src)
	for _, name := range []string{"system", "automation", "a writer"} {
		subject, _ := SubjectFromContext(ContextWithAccess(context.Background(), actors[name]))
		if !CapableFor(context.Background(), subject, see.Verb, see.Resource) {
			t.Errorf("%s does not hold what the catalog gives its role", name)
		}
	}
	for _, role := range []Role{RoleOwner, RoleDeveloper, RoleAdmin, "support-lead", RoleWriter, RoleReader, RoleMember} {
		for _, unranked := range []bool{false, true} {
			if CapableFor(context.Background(), Subject{Role: role, UserId: "u1", Unranked: unranked}, see.Verb, see.Resource) {
				t.Errorf("a member holds what the catalog gives the role %q", role)
			}
		}
	}
}

func TestWorkInAPersonsNameGoesByThatPerson(t *testing.T) {
	letters(t)
	src := &standings{of: map[string]Standing{"u1": {Place: PlaceMember, Ticks: []string{"letters/see"}}}}
	withPlaces(t, true, src)
	held := func(person, verb, resource string) bool {
		ctx := ContextWithUserActor(context.Background(), person)
		subject, _ := SubjectFromContext(ctx)
		return CapableFor(ctx, subject, verb, resource)
	}
	for _, c := range []struct {
		verb, resource string
		want           bool
	}{
		{VerbRead, "app:letters", true},
		{VerbExecute, "app:letters/send", false},
		{VerbExecute, "app:letters/sales", false},
		{VerbRead, ResourceData, true},
		{VerbCreate, ResourceData, true},
		{VerbUpdate, ResourceData, true},
		{VerbDelete, ResourceData, true},
		{VerbUpdate, ResourcePrincipal, false},
		{VerbCreate, ResourceConstruct, false},
	} {
		if got := held("v1:identity:user:u1", c.verb, c.resource); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.verb, c.resource, got, c.want)
		}
	}
	if held("v1:identity:user:gone", VerbUpdate, ResourceData) {
		t.Error("work in the name of somebody without a place writes nothing")
	}
}

func TestDataIsWrittenInsideAnAdmittedAction(t *testing.T) {
	letters(t)
	withPlaces(t, true, &standings{of: map[string]Standing{"u1": {Place: PlaceMember}, "boss": {Place: PlaceManager}}})
	plain := context.Background()
	marked := ContextWithAdmittedAction(plain, "v1:identity:user:u1", VerbExecute, "app:letters/send")
	for _, c := range []struct {
		name   string
		ctx    context.Context
		person string
		want   bool
	}{
		{"no action", plain, "u1", false},
		{"a manager, no action", plain, "boss", false},
		{"their action", marked, "u1", true},
		{"their action, by their whole id", marked, "v1:identity:user:u1", true},
		{"a manager's action", ContextWithAdmittedAction(plain, "boss", VerbExecute, "app:letters/send"), "boss", true},
		{"somebody else's action", marked, "boss", false},
		{"somebody without a place", ContextWithAdmittedAction(plain, "gone", VerbExecute, "app:letters/send"), "gone", false},
		{"a read", ContextWithAdmittedAction(plain, "u1", VerbRead, "app:letters"), "u1", false},
		{"a right that no permission opens", ContextWithAdmittedAction(plain, "u1", VerbExecute, ResourceDeployment), "u1", false},
		{"nobody's action", ContextWithAdmittedAction(plain, "", VerbExecute, "app:letters/send"), "u1", false},
		{"a read inside their action", ContextWithAdmittedAction(marked, "u1", VerbRead, "app:letters"), "u1", false},
		{"somebody else's inside theirs", ContextWithAdmittedAction(marked, "boss", VerbExecute, "app:letters/send"), "u1", false},
	} {
		for _, verb := range []string{VerbCreate, VerbUpdate, VerbDelete} {
			if got := CapableFor(c.ctx, Subject{UserId: c.person}, verb, ResourceData); got != c.want {
				t.Errorf("%s, %s: %v, want %v", c.name, verb, got, c.want)
			}
		}
		if CapableFor(c.ctx, Subject{UserId: c.person}, VerbCreate, ResourceRole) {
			t.Errorf("%s: an action lends no more than data", c.name)
		}
		app, ok := AdmittedAction(c.ctx, c.person)
		if marks := c.want || c.person == "gone"; ok != marks || marks && app != "letters" {
			t.Errorf("%s: the app of the action is %q %v", c.name, app, ok)
		}
	}
	if app, ok := AdmittedAction(marked, ""); ok {
		t.Errorf("nobody is in an action, got %q", app)
	}
}

func TestEffectiveCapabilitiesAreTheRegistrys(t *testing.T) {
	letters(t)
	installFake(t, &fakeCatalog{grants: map[string]map[VerbResource]bool{"manager": {{Verb: VerbRead, Resource: "app:old"}: true}}})
	manager := Standing{Place: PlaceManager}
	src := &standings{of: map[string]Standing{"u1": manager}}
	withPlaces(t, true, src)

	want := map[VerbResource]bool{}
	for _, app := range Permissions() {
		for _, p := range app.Permissions {
			for _, right := range p.Opens {
				want[right] = manager.Holds(right.Verb, right.Resource)
			}
		}
	}
	for _, set := range capabilitySets {
		for right := range set {
			want[VerbResource{Verb: right.verb, Resource: right.resource}] = manager.Holds(right.verb, right.resource)
		}
	}
	subject := Subject{Role: RoleReader, UserId: "u1"}
	all := EffectiveCapabilities(context.Background(), subject)
	if src.asked != 1 {
		t.Errorf("one read for the whole set, not %d", src.asked)
	}
	got := map[VerbResource]bool{}
	for _, d := range all {
		got[VerbResource{Verb: d.Verb, Resource: d.Resource}] = d.Held
		if one := DecideFor(context.Background(), subject, d.Verb, d.Resource); one != d {
			t.Errorf("the set says %+v, the question %+v", d, one)
		}
	}
	if !reflect.DeepEqual(got, want) || len(all) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if !got[VerbResource{VerbExecute, "app:letters/keys"}] || got[VerbResource{VerbExecute, "app:letters/sales"}] {
		t.Error("a manager holds the keys and not the sales")
	}
	if !slices.IsSortedFunc(all, func(a, b Decision) int {
		return slices.Compare([]string{a.Resource, a.Verb}, []string{b.Resource, b.Verb})
	}) {
		t.Error("the set is in no order")
	}
}

func TestTheRolesOfThePlaces(t *testing.T) {
	letters(t)
	// Whatever the catalog says of these names, the places are what counts.
	installFake(t, &fakeCatalog{
		ranks:  map[string]int{"manager": 10, "developer": 300, "support-lead": 150},
		scopes: map[string]string{"manager": "one-account"},
		grants: map[string]map[VerbResource]bool{"developer": {{Verb: VerbCreate, Resource: ResourceConstruct}: true}},
	})
	withPlaces(t, true, nil)
	for role, rank := range map[Role]int{RoleOwner: 400, RoleManager: 200, " Manager ": 200, RoleMember: 50, RoleWriter: 100, RoleReader: 50,
		RoleDeveloper: 0, RoleAdmin: 0, "support-lead": 0, "": 0} {
		if got := RoleRank(role); got != rank {
			t.Errorf("%q ranks %d, want %d", role, got, rank)
		}
		if got := IsValidRole(role); got != (rank > 0) {
			t.Errorf("%q is a role: %v", role, got)
		}
		if got := IsClusterOperator(role); got != (rank >= 200) {
			t.Errorf("%q looks after the instance: %v", role, got)
		}
		if RoleAccountScope(role) != "" {
			t.Errorf("%q has a scope", role)
		}
	}
	who := func(role Role) UserContext { return UserContext{ID: "a", Role: role} }
	if !CanAuthor(who(RoleOwner)) || !CanAuthor(who(RoleManager)) || CanAuthor(who(RoleMember)) || CanAuthor(who(RoleDeveloper)) {
		t.Error("the owner and a manager write constructs, and nobody else")
	}
	if !CanAdmitPeople(who(RoleManager)) || CanAdmitPeople(who(RoleMember)) {
		t.Error("a manager lets people in, and a member does not")
	}
	if !GrantsPrincipalAuthorityBeyond(RoleMember, RoleManager) || GrantsPrincipalAuthorityBeyond(RoleManager, RoleOwner) {
		t.Error("a manager manages people as an owner does, and a member does not")
	}
	// A place is not given as a role is.
	for _, actor := range []Role{RoleOwner, RoleManager} {
		for _, kind := range []AssignKind{AssignOnInvitation, AssignOnReRole, AssignOnCreation} {
			for _, word := range []string{"manager", " Manager ", "member"} {
				if got := MayAssignRole(who(actor), kind, "b", "reader", word, nil); got != AssignUnknownRole {
					t.Errorf("%s gives the role %q: %q", actor, word, got)
				}
			}
		}
	}
}

func TestABadgeIsNeverMoreThanAMember(t *testing.T) {
	withPlaces(t, true, nil)
	for _, ceiling := range []string{"manager", "member", "owner", "writer", "reader", ""} {
		for _, role := range []string{"owner", "manager", "member", "reader"} {
			claims := badgeClaims(ceiling)
			row := map[string]any{"active": true, "role": role}
			if NamesAPlace(Role(role)) {
				row = map[string]any{"active": true, "role": "viewer", "place": role}
			}
			loaded, err := storedPerson(row).LoadFromClaims(context.Background(), claims)
			if err != nil {
				t.Fatal(err)
			}
			want := RoleMember
			if ceiling == "owner" || ceiling == "reader" || ceiling == "" {
				want = RoleReader
			}
			// A member is no higher than a reader, so a reader's terminal takes nothing off.
			if role == "member" || role == "reader" {
				want = RoleMember
			}
			if loaded.Role != want || IsClusterOperator(loaded.Role) {
				t.Errorf("%s at a terminal of %q: %q, want %q", role, ceiling, loaded.Role, want)
			}
			if lent, _ := BadgeTerminalRole(ContextWithAccess(context.Background(), loaded)); RoleRank(lent) > RoleRank(RoleMember) {
				t.Errorf("a terminal of %q lends %q", ceiling, lent)
			}
			claims["role"] = role
			if fallen := FallbackFromClaims(claims); fallen.Role != RoleReader {
				t.Errorf("a badge's token that says %s, at a terminal of %q: %q", role, ceiling, fallen.Role)
			}
		}
	}

	now := time.Now()
	for role, taken := range map[Role]bool{RoleMember: true, RoleReader: true, RoleManager: false, RoleWriter: false, RoleOwner: false} {
		authority, err := ForwardedAuthorityForUser(&AccessContext{UserId: "v1:identity:user:u1", Role: role}, ForwardedClassBadge, RoleManager, now.Add(time.Hour), now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyForwardedAuthority(authority, now); (err == nil) != taken {
			t.Errorf("another node sends a badge as %s: %v", role, err)
		}
	}
}

func TestATokenMakesNobodyAManager(t *testing.T) {
	withPlaces(t, true, nil)
	for _, word := range []string{"manager", " Manager ", "member"} {
		claims := map[string]any{"sub": "v1:identity:user:u1", "role": word}
		if got := FallbackFromClaims(claims).Role; got != RoleReader {
			t.Errorf("a token that says %q: %q", word, got)
		}
		if user, _ := UserFromContext(ContextWithClaims(context.Background(), claims)); user.Role == RoleManager || user.Role == RoleMember {
			t.Errorf("a token that says %q: %q", word, user.Role)
		}
	}
}

func TestWithTheSwitchOffNothingIsAsked(t *testing.T) {
	letters(t)
	src := &standings{of: map[string]Standing{"u1": {Place: PlaceOwner}}}
	withPlaces(t, false, src)
	for _, role := range []Role{RoleManager, RoleMember} {
		if IsValidRole(role) || RoleRank(role) != 0 {
			t.Errorf("%q is a role", role)
		}
	}
	installFake(t, &fakeCatalog{
		ranks:  map[string]int{"user": 100},
		grants: map[string]map[VerbResource]bool{"user": {{Verb: VerbRead, Resource: "app:letters"}: true}},
	})
	ctx := ContextWithAdmittedAction(context.Background(), "u1", VerbExecute, "app:letters/send")
	subject := Subject{Role: "user", UserId: "u1"}
	want := Decision{Verb: VerbRead, Resource: "app:letters", Held: true, Source: SourceRole, SourceId: "user"}
	if got := DecideFor(ctx, subject, VerbRead, "app:letters"); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if CapableFor(ctx, subject, VerbUpdate, ResourceData) {
		t.Error("the catalog does not hold that")
	}
	if all := EffectiveCapabilities(ctx, subject); !slices.Equal(all, []Decision{want}) {
		t.Errorf("the whole set: %+v", all)
	}
	if src.asked != 0 {
		t.Errorf("the source was asked %d times", src.asked)
	}
}

func TestAWordForAFloorIsAPlace(t *testing.T) {
	words := []string{"admin", "developer", "owner", "user", "viewer", "writer", "reader", "manager", "member", "clerk", ""}
	withPlaces(t, true, &standings{})
	want := map[string]int{"admin": 200, "developer": 200, "owner": 400, "user": 50, "viewer": 50}
	for _, word := range words {
		if got := FloorRank(word); got != want[word] {
			t.Errorf("%q asks for %d, want %d", word, got, want[word])
		}
	}
	defer SetPlacesDecide(false)()
	for _, word := range words {
		if got, want := FloorRank(word), RoleRank(Role(word)); got != want {
			t.Errorf("%q without places asks for %d, want %d", word, got, want)
		}
	}
}

func TestAnActionIsOverForWhateverStillHasItsContext(t *testing.T) {
	letters(t)
	outer := ContextWithAdmittedAction(context.Background(), "u1", VerbExecute, "app:letters/send")
	inner := ContextWithAdmittedAction(outer, "u1", VerbExecute, "app:letters/send")
	left := context.WithoutCancel(inner)
	marked := func(ctx context.Context) bool { _, ok := AdmittedAction(ctx, "u1"); return ok }
	if !marked(outer) || !marked(left) {
		t.Fatal("the action has no mark")
	}
	EndAdmittedAction(inner)
	if marked(inner) || marked(left) || !marked(outer) {
		t.Error("the end of the inner action is the end of it alone")
	}
	EndAdmittedAction(context.Background()) // there is none to end
}

func TestWorkThatABadgeBeganIsTheBadges(t *testing.T) {
	letters(t)
	withPlaces(t, true, &standings{of: map[string]Standing{
		"u1": {Place: PlaceMember, Ticks: []string{"letters/see"}}, "boss": {Place: PlaceOwner}}})
	writes := func(ctx context.Context) bool {
		subject, _ := SubjectFromContext(ctx)
		return CapableFor(ctx, subject, VerbUpdate, ResourceData)
	}
	for _, person := range []string{"u1", "boss"} {
		badge := ContextWithAccess(context.Background(), &AccessContext{UserId: "v1:identity:user:" + person, Role: RoleMember, badgeCredential: true})
		for _, other := range []string{"u1", "boss"} {
			instance := ContextWithAccess(badge, &AccessContext{UserId: "system:instance", Role: RoleOwner, Synthetic: true, Unranked: true})
			for way, ctx := range map[string]context.Context{
				"in their name": badge, "in their name twice": ContextWithUserActor(badge, other),
				"through the system": ContextWithSystemActor(badge, "desk"), "through the instance": instance,
				"through both": ContextWithSystemActor(ContextWithUserActor(badge, other), "desk"),
			} {
				if writes(ContextWithUserActor(ctx, other)) {
					t.Errorf("a badge of %s writes as %s, %s", person, other, way)
				}
				taken, err := ContextWithPersistedOwner(ctx, "v1:identity:user:"+other, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if writes(taken) || writes(ContextWithUserActor(taken, other)) {
					t.Errorf("work of %s that a badge of %s left writes, %s", other, person, way)
				}
			}
		}
	}
	system := ContextWithSystemActor(context.Background(), "desk")
	taken, err := ContextWithPersistedOwner(system, "v1:identity:user:u1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{context.Background(), system, taken} {
		if !writes(ContextWithUserActor(ctx, "u1")) {
			t.Error("work that no badge began does not write")
		}
	}
	if !writes(taken) {
		t.Error("restored work that no badge began does not write")
	}
}

// Places decide unless a node says otherwise. A space or a newline around the word is
// nothing, and any other word stops the node.
// nobodyStored answers as the engine does over a database without people.
type nobodyStored struct{}

func (nobodyStored) StandingOf(ctx context.Context, userID string) (Standing, error) {
	return KeepStanding(ctx, userID, func(string) (Standing, error) { return Standing{}, nil })
}

// Where nobody signs in for troubleshooting, whoever comes is the Owner. The word alone makes
// nobody one, and neither does the claim about somebody else.
func TestWhoeverComesWhereNobodySignsInIsTheOwner(t *testing.T) {
	withPlaces(t, true, nobodyStored{})
	local := map[string]any{"sub": LocalDevSubject, "role": "owner", LocalDevClaimKey: "1"}
	for _, c := range []struct {
		what   string
		claims map[string]any
		person string
		holds  bool
	}{
		{"the shim", local, LocalDevSubject, true},
		{"a token for its name", map[string]any{"sub": LocalDevSubject, "role": "owner"}, LocalDevSubject, false},
		{"the shim, asked about somebody", local, "somebody", false},
	} {
		ctx := ContextWithClaims(context.Background(), c.claims)
		ctx = ContextWithAccess(ctx, FallbackFromClaims(c.claims))
		if got := CapableFor(ctx, Subject{UserId: c.person, Role: RoleOwner}, VerbUpdate, ResourceConstruct); got != c.holds {
			t.Errorf("%s: holds %t, want %t", c.what, got, c.holds)
		}
	}
}

func TestPlacesDecideUnlessANodeSaysOff(t *testing.T) {
	defer func(before *bool) { placesSet.Store(before) }(placesSet.Swap(nil))
	for value, decide := range map[string]bool{"": true, "on": true, "off": false, " on": true, "off\n": false, "\toff ": false, " \n": true} {
		t.Setenv(PlacesEnv, value)
		if err := CheckPlacesSetting(); err != nil {
			t.Errorf("%q: %v", value, err)
		}
		if got := placesBySetting(); got != decide {
			t.Errorf("%q: places decide is %t, want %t", value, got, decide)
		}
	}
	for _, value := range []string{"On", "OFF", "true", "1", "yes", "o ff"} {
		t.Setenv(PlacesEnv, value)
		if err := CheckPlacesSetting(); err == nil || err.Error() != fmt.Sprintf(`MEMQL_PLACES is %q: it has to be empty, "off" or "on"`, value) {
			t.Errorf("%q: %v", value, err)
		}
	}
}

func TestEverybodyNewArrivesAsAMember(t *testing.T) {
	withPlaces(t, false, nil)
	for _, word := range []string{"", "owner", "developer", "viewer"} {
		if got := ArrivalRole(word); got != word {
			t.Errorf("without places %q is stored as %q", word, got)
		}
	}
	withPlaces(t, true, nil)
	for word, same := range map[string]bool{
		"": true, "member": true, " Viewer ": true, "user": true, "reader": true, "writer": true,
		"owner": false, "manager": false, "admin": false, "developer": false, "support-lead": false,
	} {
		if ArrivalRole(word) != "viewer" || ArrivesAsAMember(word) != same {
			t.Errorf("%q: stored as %q, a member's word %t", word, ArrivalRole(word), ArrivesAsAMember(word))
		}
	}
}

func TestThePlaceOfACall(t *testing.T) {
	src := &standings{of: map[string]Standing{"o": {Place: PlaceOwner}, "m": {Place: PlaceManager}}}
	withPlaces(t, true, src)
	for want, ac := range map[Place]*AccessContext{
		PlaceOwner:   {UserId: "v1:identity:user:o", Role: RoleMember},
		PlaceManager: {UserId: "m", Role: RoleOwner},
		PlaceNone:    {UserId: "gone", Role: RoleOwner},
	} {
		if got, err := PlaceOnCall(ContextWithAccess(context.Background(), ac)); err != nil || got != want {
			t.Errorf("%s: %q, %v", ac.UserId, got, err)
		}
	}
	src.fails = context.DeadlineExceeded
	if got, err := PlaceOnCall(ContextWithAccess(context.Background(), &AccessContext{UserId: "o"})); err == nil || got != PlaceNone {
		t.Errorf("unread: %q, %v", got, err)
	}
	if got, err := PlaceOnCall(context.Background()); err != nil || got != PlaceNone {
		t.Errorf("nobody: %q, %v", got, err)
	}
}
