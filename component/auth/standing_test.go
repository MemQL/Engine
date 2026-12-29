package auth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// storedPerson resolves whoever is asked for from one row.
func storedPerson(row map[string]any) *IdentityResolver {
	return NewIdentityResolver(QueryRunnerFunc(func(context.Context, string) (any, error) { return row, nil }), nil)
}

func TestASignInGoesByTheStoredPlace(t *testing.T) {
	claims := map[string]any{"sub": "v1:identity:user:u1", "role": "owner"}
	load := func(row map[string]any) (Role, error) {
		ac, err := storedPerson(row).LoadFromClaims(context.Background(), claims)
		if err != nil {
			return "", err
		}
		return ac.Role, nil
	}
	rows := []struct {
		name    string
		row     map[string]any
		on, off Role
	}{
		{"the role owner", map[string]any{"active": true, "role": "owner"}, RoleOwner, RoleOwner},
		{"an older role", map[string]any{"active": true, "role": "admin"}, RoleMember, RoleAdmin},
		{"a manager", map[string]any{"active": true, "role": "viewer", "place": "manager"}, RoleManager, "viewer"},
		{"the place before an older role", map[string]any{"active": true, "role": "admin", "place": "manager"}, RoleManager, RoleAdmin},
		{"the owner's role before the place", map[string]any{"active": true, "role": "owner", "place": "member"}, RoleOwner, RoleOwner},
		{"a suspended person", map[string]any{"active": true, "role": "owner", "suspendedAt": "2026-01-01T00:00:00Z"}, "", RoleOwner},
		{"a row that does not say active", map[string]any{"role": "owner"}, "", RoleOwner},
		{"a place that is none", map[string]any{"active": true, "role": "admin", "place": "owner"}, RoleReader, RoleAdmin},
	}
	for _, c := range rows {
		withPlaces(t, true, nil)
		got, err := load(c.row)
		if got != c.on || c.on == "" && !errors.Is(err, ErrUserNotProvisioned) {
			t.Errorf("%s, places decide: %q, %v; want %q", c.name, got, err, c.on)
		}
		withPlaces(t, false, nil)
		if got, err := load(c.row); err != nil || got != c.off {
			t.Errorf("%s, places do not decide: %q, %v; want %q", c.name, got, err, c.off)
		}
	}
}

// Without the row, a token's own word for a role counts for nobody who is a person.
func TestATokenAloneGivesAPersonNoPlace(t *testing.T) {
	operator := map[string]any{"sub": OperatorSubject, "role": "owner"}
	localDev := map[string]any{"sub": LocalDevSubject, "role": "owner"}
	withPlaces(t, true, nil)
	for _, sub := range []string{"v1:identity:user:u1", "u1", ""} {
		if got := FallbackFromClaims(map[string]any{"sub": sub, "role": "owner"}).Role; got != RoleReader {
			t.Errorf("a token of %q: %q", sub, got)
		}
	}
	for _, claims := range []map[string]any{operator, localDev} {
		if got := FallbackFromClaims(claims).Role; got != RoleOwner {
			t.Errorf("%s: %q", claims["sub"], got)
		}
	}
	withPlaces(t, false, nil)
	if got := FallbackFromClaims(map[string]any{"sub": "v1:identity:user:u1", "role": "owner"}).Role; got != RoleOwner {
		t.Errorf("places do not decide: %q", got)
	}
}

func TestTheRoleOfAStoredRow(t *testing.T) {
	suspended := map[string]any{"active": true, "role": "admin", "place": "manager", "suspendedAt": "2026-01-01T00:00:00Z"}
	for _, c := range []struct {
		on              bool
		row             map[string]any
		active, inState Role
	}{
		{false, suspended, RoleAdmin, RoleAdmin},
		{true, suspended, "", RoleManager},
		{true, map[string]any{"role": " Owner "}, "", RoleOwner},
		{true, map[string]any{"role": "developer"}, "", RoleMember},
		{true, map[string]any{"active": true, "role": "admin", "place": 3}, "", ""},
		{true, nil, "", ""},
	} {
		withPlaces(t, c.on, nil)
		if got := StoredRole(c.row); got != c.active {
			t.Errorf("on %t, %v: %q, want %q", c.on, c.row, got, c.active)
		}
		if got := StoredRoleInAnyState(c.row); got != c.inState {
			t.Errorf("on %t, %v in any state: %q, want %q", c.on, c.row, got, c.inState)
		}
	}
}

func TestAStandingIsKeptForOneRequest(t *testing.T) {
	reads := 0
	read := func(person string) (Standing, error) {
		if reads++; person != "u1" && person != "u2" {
			t.Errorf("the person is asked for as %q", person)
		}
		return Standing{Place: PlaceOwner, Ticks: []string{"letters/see"}}, nil
	}
	ctx := ContextWithGrantMemo(context.Background())
	for _, id := range []string{"u1", "v1:identity:user:u1", " u1 "} {
		if got, err := KeepStanding(ctx, id, read); err != nil || got.Place != PlaceOwner || got.Badge {
			t.Fatalf("%q: %+v, %v", id, got, err)
		}
	}
	if reads != 1 {
		t.Errorf("read %d times for one person in one request", reads)
	}
	badge := ContextWithAccess(ctx, &AccessContext{UserId: "v1:identity:user:u1", badgeCredential: true})
	if got, _ := KeepStanding(badge, "u1", read); !got.Badge || reads != 1 {
		t.Errorf("the wearer of the badge: %+v after %d reads", got, reads)
	}
	if got, _ := KeepStanding(badge, "u2", read); got.Badge {
		t.Error("somebody else is asked about with a badge on the call, and counts as its wearer")
	}
	if got, _ := KeepStanding(ctx, "u1", read); got.Badge {
		t.Error("the badge stayed on what the request keeps")
	}

	other := ""
	_, _ = KeepStanding(ctx, "v1:accounts:account:u1", func(person string) (Standing, error) { other = person; return Standing{}, nil })
	if other != "v1:accounts:account:u1" {
		t.Errorf("the id of another kind is asked for as %q", other)
	}

	unread, asked := errors.New("unread"), 0
	fails := func(string) (Standing, error) { asked++; return Standing{Place: PlaceOwner}, unread }
	for range 2 {
		if got, err := KeepStanding(ctx, "u3", fails); !errors.Is(err, unread) || !reflect.DeepEqual(got, Standing{}) {
			t.Errorf("a read that failed: %+v, %v", got, err)
		}
	}
	if asked != 1 {
		t.Errorf("a read that failed was made %d times", asked)
	}
	again, _ := ContextWithReadFailures(ctx)
	if _, _ = KeepStanding(again, "u3", fails); asked != 2 {
		t.Error("a new holder of failures is told what an earlier read said")
	}
}

func TestTheRowOfATick(t *testing.T) {
	id := TickRowID("u1", "letters/send")
	if len(id) != 64 || id != TickRowID("v1:identity:user:u1", " letters/send ") {
		t.Errorf("two spellings of one tick have two rows: %q", id)
	}
	for _, other := range []string{TickRowID("u2", "letters/send"), TickRowID("u1", "letters/see"), TickRowID("u1letters", "/send")} {
		if other == id {
			t.Error("two ticks share a row")
		}
	}
}

func TestStoredWorkGoesByItsPersonsPlaceOfNow(t *testing.T) {
	letters(t)
	const u1 = "v1:identity:user:u1"
	src := &standings{of: map[string]Standing{"u1": {Place: PlaceManager}}}
	withPlaces(t, true, src)
	soon := time.Now().Add(time.Hour).Format(time.RFC3339Nano)
	manager := map[string]any{"active": true, "role": "viewer", "place": "manager"}
	restore := func(row map[string]any, class, ceiling string) (context.Context, error) {
		return ContextWithPersistedOwner(context.Background(), u1, map[string]any{"roleCeiling": ceiling, "credentialClass": class, "expiresAt": soon}, storedPerson(row))
	}

	for _, ceiling := range []string{"owner", "admin", "developer", "user", "writer", "viewer", "reader", "manager", "member"} {
		ctx, err := restore(manager, ForwardedClassUser, ceiling)
		if err != nil {
			t.Errorf("a ceiling of %q: %v", ceiling, err)
			continue
		}
		if ac, _ := AccessFromContext(ctx); ac.Role != RoleManager {
			t.Errorf("a ceiling of %q: %q", ceiling, ac.Role)
		}
		subject, _ := SubjectFromContext(ctx)
		if !CapableFor(ctx, subject, VerbExecute, "app:letters/send") || !CapableFor(ctx, subject, VerbCreate, ResourceData) {
			t.Errorf("a ceiling of %q: work in a manager's name does not send, or does not write", ceiling)
		}
		if CapableFor(ctx, subject, VerbExecute, "app:letters/sales") {
			t.Error("a manager's work has the money")
		}
		if CapableFor(ctx, Subject{UserId: "u2", Role: RoleManager}, VerbCreate, ResourceData) {
			t.Error("work in one person's name writes as another")
		}
	}
	if _, err := restore(manager, ForwardedClassUser, " "); err == nil {
		t.Error("work without a ceiling was carried on")
	}
	if _, err := restore(map[string]any{"active": false, "role": "owner"}, ForwardedClassUser, "owner"); !errors.Is(err, ErrUserNotProvisioned) {
		t.Errorf("work of somebody who has left: %v", err)
	}

	for _, ceiling := range []string{"admin", "writer", "member", "reader"} {
		ctx, err := restore(manager, ForwardedClassBadge, ceiling)
		if err != nil {
			t.Errorf("a badge's ceiling of %q: %v", ceiling, err)
			continue
		}
		if ac, _ := AccessFromContext(ctx); ac.Role != RoleMember || !BadgeCredential(ctx) {
			t.Errorf("a badge's ceiling of %q: %q", ceiling, ac.Role)
		}
		subject, _ := SubjectFromContext(ctx)
		if !CapableFor(ctx, subject, VerbRead, ResourceData) || CapableFor(ctx, subject, VerbCreate, ResourceData) {
			t.Errorf("a badge's ceiling of %q: what a badge began reads, and writes inside an action alone", ceiling)
		}
		inside := ContextWithAdmittedAction(ctx, u1, VerbExecute, "app:letters/send")
		if !CapableFor(inside, subject, VerbCreate, ResourceData) {
			t.Errorf("a badge's ceiling of %q: it does not write inside an action", ceiling)
		}
	}
	for _, ceiling := range []string{"owner", " Owner ", ""} {
		if _, err := restore(manager, ForwardedClassBadge, ceiling); err == nil {
			t.Errorf("a badge's ceiling of %q was taken", ceiling)
		}
	}

	// Without a recorded grant the work has the server's role for it, and the person's rights.
	ctx, err := ContextWithPersistedOwner(context.Background(), u1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := SubjectFromContext(ctx)
	if !CapableFor(ctx, subject, VerbUpdate, ResourceData) {
		t.Error("work in a manager's name does not write")
	}
	src.of["u1"] = Standing{}
	if CapableFor(ctx, subject, VerbUpdate, ResourceData) || CapableFor(ctx, subject, VerbExecute, "app:letters/use") {
		t.Error("work of somebody who has left still holds something")
	}
}

func TestWhoAPlaceDecidesAbout(t *testing.T) {
	person := Subject{UserId: "v1:identity:user:u1", Role: RoleReader}
	withPlaces(t, true, nil)
	for _, s := range []Subject{person, {UserId: "u1", Unranked: true}} {
		if !s.GoesByPlace() {
			t.Errorf("%+v", s)
		}
	}
	for _, s := range []Subject{{UserId: OperatorSubject}, {UserId: "system:maintenance", Unranked: true}, {UserId: AnonymousUserId}} {
		if s.GoesByPlace() {
			t.Errorf("%+v", s)
		}
	}
	withPlaces(t, false, nil)
	if person.GoesByPlace() {
		t.Error("places do not decide")
	}
}

// Whoever asked first and had no time left does not answer for the others in the request.
func TestAReadThatWasCutShortIsNotKept(t *testing.T) {
	ctx := ContextWithGrantMemo(context.Background())
	short, cancel := context.WithCancel(ctx)
	asked := 0
	read := func(under context.Context) func(string) (Standing, error) {
		return func(string) (Standing, error) {
			if asked++; under.Err() != nil {
				return Standing{}, errors.New("the connection was closed")
			}
			return Standing{Place: PlaceManager}, nil
		}
	}
	cancel()
	if got, err := KeepStanding(short, "u1", read(short)); err == nil || got.Place != PlaceNone {
		t.Fatalf("cut short: %+v, %v", got, err)
	}
	for range 2 {
		if got, err := KeepStanding(ctx, "u1", read(ctx)); err != nil || got.Place != PlaceManager {
			t.Fatalf("with time left: %+v, %v", got, err)
		}
	}
	if asked != 2 {
		t.Errorf("read %d times", asked)
	}
	for i, over := range []error{context.Canceled, fmt.Errorf("the place: %w", context.DeadlineExceeded)} {
		person, asked := fmt.Sprint("over", i), 0
		for range 2 {
			if _, err := KeepStanding(ctx, person, func(string) (Standing, error) { asked++; return Standing{}, over }); !errors.Is(err, over) {
				t.Errorf("%v: %v", over, err)
			}
		}
		if asked != 2 {
			t.Errorf("%v is kept", over)
		}
	}
}
