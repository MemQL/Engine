package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// THE RESOLUTION RULE (app access grants record, section 1; epic memql#5295).
//
// Every case below is a statement about ONE function over VALUES: a subject, a
// catalog answer, and the subject's active grants. No engine, no database. The
// database-gated enforcement tests in component/memql prove the rows reach this
// function; these prove the function answers what the record says.

// countingGrantSource is a GrantSource that answers from two maps and counts
// every read, so the per-request memo can be measured rather than assumed.
type countingGrantSource struct {
	user  map[string][]Grant
	group map[string][]Grant
	reads int
}

func (s *countingGrantSource) ActiveGrantsForUser(_ context.Context, userId string) ([]Grant, error) {
	s.reads++
	return s.user[userId], nil
}

func (s *countingGrantSource) ActiveGrantsForGroups(_ context.Context, groupIds []string) ([]Grant, error) {
	s.reads++
	var out []Grant
	for _, g := range groupIds {
		out = append(out, s.group[g]...)
	}
	return out, nil
}

// installGrantFake installs a source for one test and clears it afterwards,
// for installFake's reason: the holder is package state.
func installGrantFake(t *testing.T, s GrantSource) {
	t.Helper()
	SetGrantSource(s)
	t.Cleanup(func() { SetGrantSource(nil) })
}

// grantTestCatalog is the role level of every case: `user` holds read on
// app:first and nothing else; `viewer` holds nothing; `ghost` is unknown.
func grantTestCatalog(t *testing.T) {
	t.Helper()
	installFake(t, &fakeCatalog{
		ranks: map[string]int{"user": 100, "viewer": 50},
		names: map[string]string{"user": "Member", "viewer": "Viewer"},
		grants: map[string]map[VerbResource]bool{
			"user":   {{Verb: VerbRead, Resource: "app:first"}: true},
			"viewer": {},
		},
	})
}

func allow(verb, resource string) Grant {
	return Grant{Verb: verb, Resource: resource, Effect: GrantAllow}
}
func deny(verb, resource string) Grant {
	return Grant{Verb: verb, Resource: resource, Effect: GrantDeny}
}

func TestCapableForResolvesMostSpecificWinsAndDenyWinsWithinALevel(t *testing.T) {
	grantTestCatalog(t)

	const app = "app:first"
	const part = "app:first/publish"

	for _, tc := range []struct {
		name    string
		subject Subject
		user    []Grant
		group   map[string][]Grant
		verb    string
		res     string
		want    bool
	}{
		{
			name:    "role allow + group deny = deny",
			subject: Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}},
			group:   map[string][]Grant{"g1": {deny(VerbRead, app)}},
			verb:    VerbRead, res: app, want: false,
		},
		{
			name:    "role deny + user allow = allow",
			subject: Subject{Role: "user", UserId: "u1"},
			user:    []Grant{allow(VerbExecute, part)},
			verb:    VerbExecute, res: part, want: true,
		},
		{
			name:    "two groups disagree = deny",
			subject: Subject{Role: "viewer", UserId: "u1", GroupIds: []string{"g1", "g2"}},
			group:   map[string][]Grant{"g1": {allow(VerbRead, app)}, "g2": {deny(VerbRead, app)}},
			verb:    VerbRead, res: app, want: false,
		},
		{
			name:    "user beats group: group deny, user allow = allow",
			subject: Subject{Role: "viewer", UserId: "u1", GroupIds: []string{"g1"}},
			group:   map[string][]Grant{"g1": {deny(VerbRead, app)}},
			user:    []Grant{allow(VerbRead, app)},
			verb:    VerbRead, res: app, want: true,
		},
		{
			name:    "user beats group: group allow, user deny = deny",
			subject: Subject{Role: "viewer", UserId: "u1", GroupIds: []string{"g1"}},
			group:   map[string][]Grant{"g1": {allow(VerbRead, app)}},
			user:    []Grant{deny(VerbRead, app)},
			verb:    VerbRead, res: app, want: false,
		},
		{
			name:    "no grants = the catalog's answer (held)",
			subject: Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}},
			verb:    VerbRead, res: app, want: true,
		},
		{
			name:    "no grants = the catalog's answer (not held)",
			subject: Subject{Role: "user", UserId: "u1"},
			verb:    VerbExecute, res: part, want: false,
		},
		{
			name:    "unknown role with no grants holds nothing",
			subject: Subject{Role: "ghost", UserId: "u1", GroupIds: []string{"g1"}},
			verb:    VerbRead, res: app, want: false,
		},
		{
			name:    "a grant on a different pair decides nothing",
			subject: Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}},
			group:   map[string][]Grant{"g1": {deny(VerbExecute, part)}},
			user:    []Grant{deny(VerbRead, "app:other")},
			verb:    VerbRead, res: app, want: true,
		},
		{
			name:    "a group allow widens an unknown role",
			subject: Subject{Role: "ghost", UserId: "u1", GroupIds: []string{"g1"}},
			group:   map[string][]Grant{"g1": {allow(VerbRead, app)}},
			verb:    VerbRead, res: app, want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &countingGrantSource{user: map[string][]Grant{"u1": tc.user}, group: tc.group}
			installGrantFake(t, src)
			if got := CapableFor(context.Background(), tc.subject, tc.verb, tc.res); got != tc.want {
				t.Fatalf("CapableFor(%+v, %s, %s) = %v, want %v", tc.subject, tc.verb, tc.res, got, tc.want)
			}
		})
	}
}

// TestCapableForIgnoresInactiveRows: a source REPORTS a row's lifecycle flag
// and the resolver is the one place that decides what it means -- an
// inactive grant decides nothing, whichever way it points. Fail-closed for an
// allow and fail-open for a deny are both exactly what "revoked" means.
func TestCapableForIgnoresInactiveRows(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"

	inactiveAllow := Grant{Verb: VerbRead, Resource: app, Effect: GrantAllow, Inactive: true}
	inactiveDeny := Grant{Verb: VerbRead, Resource: app, Effect: GrantDeny, Inactive: true}

	installGrantFake(t, &countingGrantSource{
		user:  map[string][]Grant{"u1": {inactiveAllow}},
		group: map[string][]Grant{"g1": {inactiveDeny}},
	})
	// viewer holds nothing; an inactive allow must not widen it.
	if CapableFor(context.Background(), Subject{Role: "viewer", UserId: "u1"}, VerbRead, app) {
		t.Fatal("an inactive user allow widened a viewer")
	}
	// user holds read; an inactive group deny must not narrow it.
	if !CapableFor(context.Background(), Subject{Role: "user", UserId: "u2", GroupIds: []string{"g1"}}, VerbRead, app) {
		t.Fatal("an inactive group deny narrowed a member")
	}
}

// TestCapableForDoesNotConsultGrantsForANonPrincipal: MaintenanceActor, the
// seed materializer, an automation's system actor and borrowed authority carry
// AccessContext.Unranked, and the rank rules do not govern them (memql#4832,
// D4). Neither do grants: a deny naming the person server code borrows must
// not stop that code's own write, and a grant is a statement about a PRINCIPAL.
func TestCapableForDoesNotConsultGrantsForANonPrincipal(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	src := &countingGrantSource{
		user:  map[string][]Grant{"u1": {deny(VerbRead, app)}},
		group: map[string][]Grant{"g1": {deny(VerbRead, app)}},
	}
	installGrantFake(t, src)

	subject := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}, Unranked: true}
	if !CapableFor(context.Background(), subject, VerbRead, app) {
		t.Fatal("an Unranked actor was narrowed by a grant; a non-principal resolves as the catalog alone")
	}
	if src.reads != 0 {
		t.Fatalf("an Unranked actor cost %d grant reads; a non-principal is not consulted", src.reads)
	}

	// And the canonical constructor agrees: borrowed authority resolves as
	// today, which for RoleWriter under this catalog is "nothing".
	ctx := ContextWithUserActor(context.Background(), "u1")
	borrowed, ok := SubjectFromContext(ctx)
	if !ok || !borrowed.Unranked {
		t.Fatalf("SubjectFromContext(borrowed) = %+v, %v; want an Unranked subject", borrowed, ok)
	}
}

// TestCapableForWithNoSourceIsTheCatalogAnswer: before the engine installs a
// source -- a test engine, a process that starts none -- the resolver is
// exactly the role-shaped one it replaced.
func TestCapableForWithNoSourceIsTheCatalogAnswer(t *testing.T) {
	grantTestCatalog(t)
	SetGrantSource(nil)
	const app = "app:first"
	if !CapableFor(context.Background(), Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}, VerbRead, app) {
		t.Fatal("with no source installed a member lost read on the app its role holds")
	}
	if CapableFor(context.Background(), Subject{Role: "viewer", UserId: "u1"}, VerbRead, app) {
		t.Fatal("with no source installed a viewer gained read")
	}
}

// TestCapableForMemoisesGrantReadsPerRequest (D9): two questions in one request
// cost one read of each level, and a request with no memo installed still
// answers -- it just pays per call.
func TestCapableForMemoisesGrantReadsPerRequest(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	src := &countingGrantSource{
		user:  map[string][]Grant{"u1": {allow(VerbExecute, "app:first/publish")}},
		group: map[string][]Grant{"g1": {deny(VerbRead, app)}},
	}
	installGrantFake(t, src)
	subject := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}

	ctx := ContextWithGrantMemo(context.Background())
	CapableFor(ctx, subject, VerbRead, app)
	after1 := src.reads
	CapableFor(ctx, subject, VerbExecute, "app:first/publish")
	CapableFor(ctx, subject, VerbRead, app)
	if src.reads != after1 {
		t.Fatalf("three questions in one request cost %d reads; the first cost %d and the rest must be free", src.reads, after1)
	}
	if after1 != 2 {
		t.Fatalf("the first question cost %d reads; want exactly one user read and one group read", after1)
	}

	// A different subject on the same request is its own entry -- a nested
	// call under borrowed or system authority must not read the outer
	// caller's grants.
	other := Subject{Role: "user", UserId: "u2", GroupIds: []string{"g1"}}
	CapableFor(ctx, other, VerbRead, app)
	if src.reads != after1+2 {
		t.Fatalf("a second subject on the same request cost %d reads, want 2 more than %d", src.reads-after1, after1)
	}

	// No memo: correct, and paid per call.
	bare := context.Background()
	before := src.reads
	CapableFor(bare, subject, VerbRead, app)
	CapableFor(bare, subject, VerbRead, app)
	if src.reads != before+4 {
		t.Fatalf("without a memo two questions cost %d reads, want 4", src.reads-before)
	}

	// Installing twice keeps the one memo.
	if ContextWithGrantMemo(ctx) != ctx {
		t.Fatal("ContextWithGrantMemo on a context that already carries one must return it unchanged")
	}
}

// TestCapableForSkipsTheGroupReadForAMemberOfNothing: a subject with no group
// ids costs no group read at all.
func TestCapableForSkipsTheGroupReadForAMemberOfNothing(t *testing.T) {
	grantTestCatalog(t)
	src := &countingGrantSource{user: map[string][]Grant{}, group: map[string][]Grant{}}
	installGrantFake(t, src)
	CapableFor(context.Background(), Subject{Role: "user", UserId: "u1"}, VerbRead, "app:first")
	if src.reads != 1 {
		t.Fatalf("a member of no group cost %d reads, want 1 (the user read alone)", src.reads)
	}
}

// TestSubjectFromContextBuildsFromTheVerifiedCaller: role and user id off the
// AccessContext, group ids from the installed membership source, nothing from
// anywhere a request could forge.
func TestSubjectFromContextBuildsFromTheVerifiedCaller(t *testing.T) {
	if _, ok := SubjectFromContext(context.Background()); ok {
		t.Fatal("a context with no AccessContext produced a subject")
	}

	memberships := membershipFake{"u1": {"g2", "g1"}}
	SetMembershipSource(memberships)
	t.Cleanup(func() { SetMembershipSource(nil) })

	ctx := ContextWithAccess(context.Background(), &AccessContext{UserId: "u1", Role: Role(" Admin ")})
	s, ok := SubjectFromContext(ctx)
	if !ok {
		t.Fatal("a signed-in caller produced no subject")
	}
	if s.Role != RoleAdmin {
		t.Fatalf("Role = %q, want it folded to %q", s.Role, RoleAdmin)
	}
	if s.UserId != "u1" || s.Unranked {
		t.Fatalf("subject = %+v", s)
	}
	got := append([]string(nil), s.GroupIds...)
	sort.Strings(got)
	if strings.Join(got, ",") != "g1,g2" {
		t.Fatalf("GroupIds = %v, want g1,g2 from the membership source", s.GroupIds)
	}

	// Anonymous and connector actors are not people and hold no groups.
	for name, ac := range map[string]*AccessContext{
		"anonymous": AnonymousActor(),
		"connector": ConnectorActor("upstream"),
	} {
		s, _ := SubjectFromContext(ContextWithAccess(context.Background(), ac))
		if len(s.GroupIds) != 0 {
			t.Fatalf("%s actor resolved groups %v", name, s.GroupIds)
		}
	}
}

type membershipFake map[string][]string

func (m membershipFake) ActiveGroupIdsForUser(_ context.Context, userId string) []string {
	return m[userId]
}

// TestGrantRowIDIsDerivedAndInjective: the same four parts always name the
// same row (re-granting is a new VERSION, never a second row), and no two
// distinct tuples collide -- resourceType carries ':' and '/', so the parts are
// digested individually rather than joined by a separator (memql#3009).
func TestGrantRowIDIsDerivedAndInjective(t *testing.T) {
	a := GrantRowID(SubjectKindUser, "u1", VerbRead, "app:first")
	if a != GrantRowID(SubjectKindUser, " u1 ", VerbRead, "app:first") {
		t.Fatal("padding on a part changed the id; the derivation must trim")
	}
	if a == GrantRowID(SubjectKindGroup, "u1", VerbRead, "app:first") {
		t.Fatal("a user subject and a group subject with the same id collapsed onto one row")
	}
	if a == GrantRowID(SubjectKindUser, "u1", VerbExecute, "app:first") {
		t.Fatal("two verbs collapsed onto one row")
	}
	// The separator-collision shape memql#2980 is about: moving a boundary
	// between parts must not produce the same id.
	if GrantRowID(SubjectKindUser, "u1:x", VerbRead, "y") == GrantRowID(SubjectKindUser, "u1", VerbRead, "x:y") {
		t.Fatal("a moved part boundary produced the same id; the parts are not digested individually")
	}
	if len(a) != 64 || strings.ContainsAny(a, ":/") {
		t.Fatalf("GrantRowID = %q; want a 64-hex digest a canonical id can carry as its short id", a)
	}
}

// TestEffectiveCapabilitiesCarriesProvenance (epic memql#5298): the whole
// set, one entry per pair the cluster knows, each saying which level answered
// -- and a pair only a grant names is IN the set, so a deny on something the
// role never held stays visible.
func TestEffectiveCapabilitiesCarriesProvenance(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	const part = "app:first/publish"
	src := &countingGrantSource{
		user: map[string][]Grant{"u1": {
			deny(VerbRead, app),
			allow(VerbExecute, part),
			{Verb: VerbCreate, Resource: "app:other", Effect: GrantAllow, Inactive: true},
		}},
		group: map[string][]Grant{"g1": {allow(VerbRead, "app:second")}},
	}
	installGrantFake(t, src)
	subject := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}

	got := map[string]Decision{}
	for _, d := range EffectiveCapabilities(ContextWithGrantMemo(context.Background()), subject) {
		got[d.Verb+" "+d.Resource] = d
	}
	// The role held it; the user deny overlays it.
	if d := got[VerbRead+" "+app]; d.Held || d.Source != SourceUser {
		t.Fatalf("read app = %+v, want denied from user", d)
	}
	// Not in the catalog at all; only the user grant names it.
	if d := got[VerbExecute+" "+part]; !d.Held || d.Source != SourceUser {
		t.Fatalf("execute part = %+v, want held from user", d)
	}
	// Only a group grant names it.
	if d := got[VerbRead+" app:second"]; !d.Held || d.Source != SourceGroup {
		t.Fatalf("read app:second = %+v, want held from group", d)
	}
	// An inactive grant neither decides nor widens the universe.
	if _, present := got[VerbCreate+" app:other"]; present {
		t.Fatal("an inactive grant's pair entered the effective set")
	}
	// One read of each level for the whole set.
	if src.reads != 2 {
		t.Fatalf("the effective set cost %d grant reads, want 2", src.reads)
	}

	// Sorted by resource then verb, so two reads list the same rows in the same order.
	list := EffectiveCapabilities(context.Background(), subject)
	for i := 1; i < len(list); i++ {
		a, b := list[i-1], list[i]
		if a.Resource > b.Resource || (a.Resource == b.Resource && a.Verb > b.Verb) {
			t.Fatalf("effective set is not sorted at %d: %+v then %+v", i, a, b)
		}
	}

	// An Unranked subject is the catalog alone and costs no read.
	before := src.reads
	for _, d := range EffectiveCapabilities(context.Background(), Subject{Role: "user", UserId: "u1", Unranked: true}) {
		if d.Source != SourceRole {
			t.Fatalf("an Unranked subject's entry came from %s", d.Source)
		}
	}
	if src.reads != before {
		t.Fatal("an Unranked subject cost a grant read")
	}
}

// TestDecideForIsCapableForWithProvenance: the two cannot disagree, because
// one is the other's Held field.
func TestDecideForIsCapableForWithProvenance(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	installGrantFake(t, &countingGrantSource{
		user:  map[string][]Grant{"u1": {allow(VerbRead, app)}},
		group: map[string][]Grant{"g1": {deny(VerbRead, app)}},
	})
	for _, subject := range []Subject{
		{Role: "user", UserId: "u1", GroupIds: []string{"g1"}},
		{Role: "user", UserId: "u2", GroupIds: []string{"g1"}},
		{Role: "user", UserId: "u2"},
		{Role: "viewer", UserId: "u2"},
	} {
		d := DecideFor(context.Background(), subject, VerbRead, app)
		if d.Held != CapableFor(context.Background(), subject, VerbRead, app) {
			t.Fatalf("DecideFor and CapableFor disagree for %+v", subject)
		}
	}
	if d := DecideFor(context.Background(), Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}, VerbRead, app); !d.Held || d.Source != SourceUser {
		t.Fatalf("user over group: %+v", d)
	}
	if d := DecideFor(context.Background(), Subject{Role: "user", UserId: "u2", GroupIds: []string{"g1"}}, VerbRead, app); d.Held || d.Source != SourceGroup {
		t.Fatalf("group over role: %+v", d)
	}
	if d := DecideFor(context.Background(), Subject{Role: "user", UserId: "u2"}, VerbRead, app); !d.Held || d.Source != SourceRole {
		t.Fatalf("role alone: %+v", d)
	}
}

// TestDecideForNamesWhoAnswered: beside the level, a decision names WHO at it
// answered -- the role's slug, the group whose grant decided (the DENYING one
// when the subject's groups disagree, since deny wins there), the person --
// and marks a pair a limit on the role refused before any level spoke. An
// operator's read of somebody's access (integration.rbac's
// effectiveAccessForSubject) renders exactly these, so DecideFor and
// EffectiveCapabilities must say the same.
func TestDecideForNamesWhoAnswered(t *testing.T) {
	installFake(t, &fakeCatalog{
		ranks:  map[string]int{"user": 100, "org-role": 20},
		names:  map[string]string{"user": "Member", "org-role": "Organization role"},
		scopes: map[string]string{"org-role": "acct-1"},
		grants: map[string]map[VerbResource]bool{
			"user":     {{Verb: VerbRead, Resource: "app:first"}: true},
			"org-role": {},
		},
	})
	const app = "app:first"
	by := func(g Grant, subject string) Grant { g.SubjectId = subject; return g }
	installGrantFake(t, &countingGrantSource{
		user: map[string][]Grant{"u1": {by(allow(VerbRead, "app:second"), "u1")}},
		group: map[string][]Grant{
			"g-allow": {by(allow(VerbRead, app), "g-allow"), by(allow(VerbRead, ResourceRole), "g-allow")},
			"g-deny":  {by(deny(VerbRead, app), "g-deny")},
		},
	})
	member := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g-allow", "g-deny"}}

	for _, tc := range []struct {
		name     string
		subject  Subject
		resource string
		want     Decision
	}{
		{"the role answers, naming itself", Subject{Role: "user", UserId: "u2"}, app,
			Decision{Held: true, Source: SourceRole, SourceId: "user"}},
		{"two groups disagree: the denying group answers", member, app,
			Decision{Held: false, Source: SourceGroup, SourceId: "g-deny"}},
		{"one group allows", member, ResourceRole,
			Decision{Held: true, Source: SourceGroup, SourceId: "g-allow"}},
		{"the person's own grant answers, naming them", member, "app:second",
			Decision{Held: true, Source: SourceUser, SourceId: "u1"}},
		{"an organization role is barred from the engine's administration whatever its group allows",
			Subject{Role: "org-role", UserId: "u3", GroupIds: []string{"g-allow"}}, ResourceRole,
			Decision{Held: false, Source: SourceRole, SourceId: "org-role", Barred: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.Verb, tc.want.Resource = VerbRead, tc.resource
			if got := DecideFor(context.Background(), tc.subject, VerbRead, tc.resource); got != tc.want {
				t.Fatalf("DecideFor = %+v, want %+v", got, tc.want)
			}
			found := false
			for _, d := range EffectiveCapabilities(context.Background(), tc.subject) {
				if d.Verb == VerbRead && d.Resource == tc.resource {
					found = true
					if d != tc.want {
						t.Fatalf("EffectiveCapabilities = %+v, want %+v", d, tc.want)
					}
				}
			}
			if !found {
				t.Fatalf("EffectiveCapabilities has no entry for read %s", tc.resource)
			}
		})
	}
}

// unreadableSource is a GrantSource whose reads fail, each level on its own
// switch: the database that blinked, at the level it blinked.
type unreadableSource struct{ user, group error }

func (s unreadableSource) ActiveGrantsForUser(context.Context, string) ([]Grant, error) {
	return nil, s.user
}

func (s unreadableSource) ActiveGrantsForGroups(context.Context, []string) ([]Grant, error) {
	return nil, s.group
}

// A GRANT THAT COULD NOT BE READ LEAVES NOTHING HELD, AND WHOEVER LISTENS HEARS OF IT. The
// role holds the pair here, and nobody can say whether a grant takes it away. The answer is
// the same with a holder on the context and without one; the holder is what tells "not held"
// from "not known just now".
func TestAGrantThatCouldNotBeReadLeavesNothingHeldAndWhoeverListensHearsOfIt(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	subject := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}
	unreadable := errors.New("the grant rows could not be read")

	for name, src := range map[string]unreadableSource{
		"the user level":  {user: unreadable},
		"the group level": {group: unreadable},
	} {
		t.Run(name, func(t *testing.T) {
			installGrantFake(t, src)
			if CapableFor(context.Background(), subject, VerbRead, app) {
				t.Fatal("with nobody listening, a pair is held whose grants could not be read")
			}
			ctx, failures := ContextWithReadFailures(context.Background())
			if CapableFor(ctx, subject, VerbRead, app) {
				t.Fatal("a holder changed the answer; it may only listen")
			}
			if !errors.Is(failures.Err(), unreadable) {
				t.Fatalf("failures = %v, want the failed read", failures.Err())
			}
		})
	}

	// A HOLDER BRINGS A GRANT MEMO OF ITS OWN. What the request read before the
	// holder is read again for it: a read that still fails is heard, and one that
	// answers by now leaves nothing to hear.
	installGrantFake(t, unreadableSource{user: unreadable})
	request := ContextWithGrantMemo(context.Background())
	CapableFor(request, subject, VerbRead, app)
	ctx, failures := ContextWithReadFailures(request)
	CapableFor(ctx, subject, VerbRead, app)
	if failures.Err() == nil {
		t.Fatal("the read was served from a memo filled before the holder, so its failure went unheard")
	}
	installGrantFake(t, &countingGrantSource{})
	ctx, failures = ContextWithReadFailures(request)
	CapableFor(ctx, subject, VerbRead, app)
	if failures.Err() != nil {
		t.Fatalf("failures = %v: the holder was told of a read that the request made before it", failures.Err())
	}

	// And it IS a memo: the reads made under the holder cost what they cost
	// anywhere else, one read of each level per subject.
	counting := &countingGrantSource{}
	installGrantFake(t, counting)
	ctx, _ = ContextWithReadFailures(context.Background())
	CapableFor(ctx, subject, VerbRead, app)
	CapableFor(ctx, subject, VerbRead, "app:second")
	if counting.reads != 2 {
		t.Fatalf("two questions under a holder cost %d reads, want 2 (one of each level)", counting.reads)
	}

	// No holder, nothing to note; an absent holder has heard of nothing.
	NoteReadFailure(context.Background(), unreadable)
	var none *ReadFailures
	if none.Err() != nil {
		t.Fatal("a nil holder reported a failure")
	}
}

// What can fail behind the answer to one question, and the one read that a decision about an
// account does not make: which of the groups bind.
const (
	ownGrants   = "their own grants"
	groupGrants = "the grants of their groups"
	allGroups   = "the groups, and none was read"
	oneGroup    = "the groups, and one was read"
	whichBind   = "which of the groups bind"
)

// partlyRead is somebody with grants of their own and in one group with some, for whom the
// read that fails says cannot be made. It is both sources, and counts what it is asked.
type partlyRead struct {
	own, group []Grant
	groups     []string
	fails      string
	reads      int
}

var errPartlyRead = errors.New("the rows could not be read")

func (s *partlyRead) ActiveGrantsForUser(context.Context, string) ([]Grant, error) {
	s.reads++
	if s.fails == ownGrants {
		return nil, errPartlyRead
	}
	return s.own, nil
}

func (s *partlyRead) ActiveGrantsForGroups(_ context.Context, groupIds []string) ([]Grant, error) {
	s.reads++
	if s.fails == groupGrants {
		return nil, errPartlyRead
	}
	if !slices.Contains(groupIds, "g1") {
		return nil, nil
	}
	return s.group, nil
}

func (s *partlyRead) GroupsBinding(ctx context.Context, subject Subject) []string {
	s.reads++
	if s.fails == whichBind {
		NoteReadFailure(ctx, errPartlyRead)
	}
	return subject.GroupIds
}

func (s *partlyRead) ActiveGroupIdsForUser(ctx context.Context, _ string) []string {
	s.reads++
	switch s.fails {
	case allGroups:
		NoteReadFailure(ctx, errPartlyRead)
		return nil
	case oneGroup:
		NoteReadFailure(ctx, errPartlyRead)
	}
	return s.groups
}

var _ GroupBindingSource = (*partlyRead)(nil)

// install makes s both sources for the rest of the test.
func (s *partlyRead) install(t *testing.T) {
	t.Helper()
	installGrantFake(t, s)
	SetMembershipSource(s)
	t.Cleanup(func() { SetMembershipSource(nil) })
}

// asks is u1 with this role in a request of their own.
func (s *partlyRead) asks(role Role) context.Context {
	return ContextWithGrantMemo(ContextWithAccess(context.Background(), &AccessContext{UserId: "u1", Role: role}))
}

// listingCatalog is grantTestCatalog's, and can say which roles there are, as the engine's
// can: the set of everything somebody holds begins with the pairs that any role holds.
type listingCatalog struct{ CapabilityCatalog }

func (listingCatalog) Slugs() []string { return []string{"user", "viewer"} }

// WHAT COULD NOT BE READ GIVES NOTHING, AND LIFTS NOTHING. A pair is held where nothing that
// could take it away is unread. Their own grants stand above everything else, so a grant of
// their own that names the pair decides whatever else could not be read, and while their own
// could not be read nothing is held. Where their own grants say nothing, the deny of a group
// that was read decides, and an allow, or the role's yes, counts only when everything about
// the groups was read. The set of everything somebody holds says the same of the pair, a
// second question of the request is answered like the first, and every listener hears of the
// read that failed.
func TestAPairIsHeldOnlyWhereNothingThatCouldTakeItAwayIsUnread(t *testing.T) {
	grantTestCatalog(t)
	installFake(t, listingCatalog{InstalledCapabilityCatalog()})
	const app, none, says, denies, elsewhere = "app:first", "none", "allow", "deny", "one that says nothing of the pair"
	grants := func(by, what string) []Grant {
		switch what {
		case says:
			return []Grant{{Verb: VerbRead, Resource: app, Effect: GrantAllow, SubjectId: by}}
		case denies:
			return []Grant{{Verb: VerbRead, Resource: app, Effect: GrantDeny, SubjectId: by}}
		case elsewhere:
			return []Grant{{Verb: VerbRead, Resource: "app:second", Effect: GrantDeny, SubjectId: by}}
		}
		return nil
	}

	for _, role := range []Role{"user", "viewer"} { // the first holds the pair, the second does not
		for _, group := range []string{none, says, denies, elsewhere} {
			for _, own := range []string{none, says, denies} {
				for _, fails := range []string{"", ownGrants, groupGrants, allGroups, oneGroup, whichBind} {
					t.Run(fmt.Sprintf("%s, own: %s, group: %s, unread: %s", role, own, group, fails), func(t *testing.T) {
						// Nobody asks for the grants of no group, nor which of none bind.
						groupsUnread := fails == allGroups || fails == oneGroup ||
							group != none && (fails == groupGrants || fails == whichBind)
						groupWasRead := group != none && fails != allGroups && fails != groupGrants
						want := Decision{Verb: VerbRead, Resource: app, Held: role == "user", Source: SourceRole, SourceId: string(role)}
						switch {
						case own != none && fails != ownGrants:
							want.Held, want.Source, want.SourceId = own == says, SourceUser, "u1"
						case fails == ownGrants:
							want.Held, want.Source, want.SourceId = false, SourceUser, ""
						case groupWasRead && group == denies:
							want.Held, want.Source, want.SourceId = false, SourceGroup, "g1"
						case groupsUnread:
							want.Held, want.Source, want.SourceId = false, SourceGroup, ""
						case group == says:
							want.Held, want.Source, want.SourceId = true, SourceGroup, "g1"
						}

						src := &partlyRead{own: grants("u1", own), group: grants("g1", group), fails: fails}
						if group != none {
							src.groups = []string{"g1"}
						}
						src.install(t)
						request := src.asks(role)
						for _, when := range []string{"the first question", "the second"} {
							ctx, failures := ContextHearingReadFailures(request)
							subject, _ := SubjectFromContext(ctx)
							if got := DecideFor(ctx, subject, VerbRead, app); got != want {
								t.Errorf("%s: %+v, want %+v", when, got, want)
							}
							if got := CapableFor(ctx, subject, VerbRead, app); got != want.Held {
								t.Errorf("%s: held = %v, want %v", when, got, want.Held)
							}
							if at := slices.IndexFunc(EffectiveCapabilities(ctx, subject), func(d Decision) bool {
								return d.Verb == VerbRead && d.Resource == app
							}); at < 0 {
								t.Errorf("%s: the whole set does not name the pair", when)
							} else if got := EffectiveCapabilities(ctx, subject)[at]; got != want {
								t.Errorf("%s: the whole set says %+v, want %+v", when, got, want)
							}
							if unread := fails == ownGrants || groupsUnread; unread != errors.Is(failures.Err(), errPartlyRead) {
								t.Errorf("%s: heard of %v, and a read failed: %v", when, failures.Err(), unread)
							}
						}
					})
				}
			}
		}
	}
}

// A PERSON WHOSE GROUPS COULD NOT BE READ IS NOT ANSWERED FOR BY THE SAME PERSON WITH THE
// SAME GROUPS, ALL OF THEM READ, and does not answer for them. One request can ask about
// both: the groups that could not all be read at its first question are read at a later one.
// Whoever listens is told at every question about the first, also when they began to listen
// after the groups were asked for.
func TestTheGrantMemoKeepsAPersonWhoseGroupsCouldNotAllBeReadApart(t *testing.T) {
	grantTestCatalog(t)
	src := &partlyRead{groups: []string{"g1"}, fails: oneGroup}
	src.install(t)
	building := src.asks("user")
	partly, _ := SubjectFromContext(building)
	src.fails = ""
	whole, _ := SubjectFromContext(building)

	for name, order := range map[string][]Subject{
		"the one whose groups were not all read first": {partly, whole, partly, whole},
		"the other one first":                          {whole, partly, whole, partly},
	} {
		t.Run(name, func(t *testing.T) {
			src.reads = 0
			request := src.asks("user")
			firstRead := name == "the other one first"
			for i, subject := range order {
				ctx, failures := ContextHearingReadFailures(request)
				read := (i%2 == 0) == firstRead
				if held := CapableFor(ctx, subject, VerbRead, "app:first"); held != read {
					t.Errorf("question %d, about groups that were read: %v; held = %v", i, read, held)
				}
				if heard := failures.Err() != nil; heard == read {
					t.Errorf("question %d, about groups that were read: %v; heard of %v", i, read, failures.Err())
				}
			}
			// Their own grants, which groups bind and the groups' grants, once for each.
			if src.reads != 6 {
				t.Errorf("four questions about two subjects cost %d reads, want 6", src.reads)
			}
		})
	}
}

// NOTHING IS ASKED WHERE NO GRANT DECIDES, so a read that would fail changes nothing: the
// server's own actors, whoever has an id that the server made up, a pair that a role is
// barred from, and a process with no source. A decision about an account does not ask which
// of the groups bind either. A person is asked about, however their id begins.
func TestWhatAsksForNoGrantIsAnsweredAsItIsWhateverCannotBeRead(t *testing.T) {
	installFake(t, &fakeCatalog{
		ranks:  map[string]int{"user": 100, "org-role": 60},
		scopes: map[string]string{"org-role": "organization"},
		grants: map[string]map[VerbResource]bool{"user": {{Verb: VerbRead, Resource: "app:first"}: true}},
	})
	for _, c := range []struct {
		name, fails, resource string
		subject               Subject
		sourceless            bool
		held                  bool
		reads                 int
	}{
		{"the server's own actor", ownGrants, "app:first", Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}, Unranked: true}, false, true, 0},
		{"a system actor's id", ownGrants, "app:first", Subject{Role: "user", UserId: SystemActor("sweep").UserId, GroupIds: []string{"g1"}}, false, true, 0},
		{"an id of the cluster's own", ownGrants, "app:first", Subject{Role: "user", UserId: OperatorSubject, GroupIds: []string{"g1"}}, false, true, 0},
		{"a connector's id", ownGrants, "app:first", Subject{Role: "user", UserId: ConnectorActor("mirror").UserId, GroupIds: []string{"g1"}}, false, true, 0},
		{"the visitors' id", ownGrants, "app:first", Subject{Role: "user", UserId: AnonymousUserId, GroupIds: []string{"g1"}}, false, true, 0},
		{"a person whose id begins like one of those", ownGrants, "app:first", Subject{Role: "user", UserId: "system-1", GroupIds: []string{"g1"}}, false, false, 3},
		{"the same person by their whole id", ownGrants, "app:first", Subject{Role: "user", UserId: "v1:identity:user:system-1", GroupIds: []string{"g1"}}, false, false, 3},
		{"a pair that the role is barred from", ownGrants, ResourcePrincipal, Subject{Role: "org-role", UserId: "u1", GroupIds: []string{"g1"}}, false, false, 0},
		{"a process with no source", ownGrants, "app:first", Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}, true, true, 0},
		{"which groups bind, about the cluster", whichBind, "app:first", Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}, false, false, 3},
		{"which groups bind, about an account", whichBind, "app:first", Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}, Account: "acme"}, false, true, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := &partlyRead{groups: []string{"g1"}, fails: c.fails}
			src.install(t)
			if c.sourceless {
				SetGrantSource(nil)
			}
			ctx, failures := ContextHearingReadFailures(context.Background())
			if held := CapableFor(ctx, c.subject, VerbRead, c.resource); held != c.held {
				t.Errorf("held = %v, want %v", held, c.held)
			}
			if src.reads != c.reads {
				t.Errorf("%d reads, want %d", src.reads, c.reads)
			}
			if heard := failures.Err() != nil; heard != (c.reads == 3) {
				t.Errorf("heard of %v after %d reads", failures.Err(), src.reads)
			}
			// The set of everything they hold says the same of the pair, and reads no more for
			// one that is held.
			held := slices.ContainsFunc(EffectiveCapabilities(ctx, c.subject), func(d Decision) bool {
				return d.Verb == VerbRead && d.Resource == c.resource && d.Held
			})
			if held != c.held || held && src.reads != 2*c.reads {
				t.Errorf("the whole set: held = %v, want %v; %d reads with it, want %d", held, c.held, src.reads, 2*c.reads)
			}
		})
	}
}

// TestTheGrantMemoTellsEveryHolderOfTheReadThatFailed: a request's memo answers
// every question after the first from what the first one read, and says of a read
// that failed so at each of them, to a holder that was installed after it too.
func TestTheGrantMemoTellsEveryHolderOfTheReadThatFailed(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	subject := Subject{Role: "user", UserId: "u1", GroupIds: []string{"g1"}}
	unreadable := errors.New("the grant rows could not be read")

	for name, src := range map[string]unreadableSource{
		"the user level":  {user: unreadable},
		"the group level": {group: unreadable},
	} {
		t.Run(name, func(t *testing.T) {
			installGrantFake(t, src)
			request := ContextWithGrantMemo(context.Background())
			CapableFor(request, subject, VerbRead, app)
			for _, when := range []string{"a second question", "a third"} {
				ctx, failures := ContextHearingReadFailures(request)
				CapableFor(ctx, subject, VerbRead, app)
				if !errors.Is(failures.Err(), unreadable) {
					t.Fatalf("%s: failures = %v, want the read that failed at the first", when, failures.Err())
				}
			}
		})
	}

	// The memo is the request's: nothing is read again, and what was read says
	// nothing of a failure.
	counting := &countingGrantSource{}
	installGrantFake(t, counting)
	request := ContextWithGrantMemo(context.Background())
	CapableFor(request, subject, VerbRead, app)
	ctx, failures := ContextHearingReadFailures(request)
	CapableFor(ctx, subject, VerbRead, app)
	if counting.reads != 2 {
		t.Fatalf("two questions of one request cost %d reads, want 2 (one of each level)", counting.reads)
	}
	if failures.Err() != nil {
		t.Fatalf("failures = %v, want none", failures.Err())
	}
}

// bindingGrantSource is a counting source that also says which of a subject's
// groups bind them in a decision about the cluster: for the people named in
// `unbound`, the groups listed there are left out. It stands for the engine's
// source, which leaves a client account's groups out for primary staff.
type bindingGrantSource struct {
	countingGrantSource
	unbound map[string]map[string]bool
	asked   int
}

func (s *bindingGrantSource) GroupsBinding(_ context.Context, subject Subject) []string {
	s.asked++
	out := []string{}
	for _, g := range subject.GroupIds {
		if !s.unbound[subject.UserId][g] {
			out = append(out, g)
		}
	}
	return out
}

// The optional interface is the one the resolver asks. A change of its
// signature that left this double behind would turn every test below into a
// test of "no source says which groups bind"; this line makes it a build
// error instead.
var _ GroupBindingSource = (*bindingGrantSource)(nil)

// TestAGroupThatDoesNotBindASubjectDecidesNothingForThem: rule 2 of the
// resolver is "the subject's group grants replace the role's answer". In a
// decision about the cluster, a group the source says does not bind a subject
// is left out of that level for them, allow and deny alike, and binds
// everybody else in it as before.
func TestAGroupThatDoesNotBindASubjectDecidesNothingForThem(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	const part = "app:first/publish"
	src := &bindingGrantSource{
		countingGrantSource: countingGrantSource{
			user: map[string][]Grant{},
			group: map[string][]Grant{
				"g-client": {{Verb: VerbRead, Resource: app, Effect: GrantDeny, SubjectId: "g-client"}, {Verb: VerbExecute, Resource: part, Effect: GrantAllow, SubjectId: "g-client"}},
				"g-own":    {{Verb: VerbExecute, Resource: "app:second/send", Effect: GrantAllow, SubjectId: "g-own"}},
			},
		},
		unbound: map[string]map[string]bool{"staff": {"g-client": true}},
	}
	installGrantFake(t, src)
	staff := Subject{Role: "user", UserId: "staff", GroupIds: []string{"g-client", "g-own"}}
	member := Subject{Role: "user", UserId: "member", GroupIds: []string{"g-client", "g-own"}}
	ctx := context.Background()

	// The deny does not bar the subject the group does not bind, and the allow
	// gives them nothing: both answers are the role's.
	if d := DecideFor(ctx, staff, VerbRead, app); !d.Held || d.Source != SourceRole {
		t.Fatalf("a deny on a group that does not bind the subject decided for them: %+v", d)
	}
	if d := DecideFor(ctx, staff, VerbExecute, part); d.Held || d.Source != SourceRole {
		t.Fatalf("an allow on a group that does not bind the subject decided for them: %+v", d)
	}
	// A group that does bind them still does.
	if d := DecideFor(ctx, staff, VerbExecute, "app:second/send"); !d.Held || d.Source != SourceGroup || d.SourceId != "g-own" {
		t.Fatalf("the subject's other group stopped binding them: %+v", d)
	}
	// And the same group binds everybody else in it, as before.
	if d := DecideFor(ctx, member, VerbRead, app); d.Held || d.Source != SourceGroup || d.SourceId != "g-client" {
		t.Fatalf("the group's deny stopped binding its other member: %+v", d)
	}
	if d := DecideFor(ctx, member, VerbExecute, part); !d.Held || d.Source != SourceGroup {
		t.Fatalf("the group's allow stopped binding its other member: %+v", d)
	}
	// The effective set is the same resolver: the pairs only the unbound group
	// names are not the subject's.
	for _, d := range EffectiveCapabilities(ctx, staff) {
		if d.Resource == part && d.Held {
			t.Fatalf("the effective set gave the subject what only the unbound group allows: %+v", d)
		}
		if d.Resource == app && d.Verb == VerbRead && !d.Held {
			t.Fatalf("the effective set barred the subject by the unbound group's deny: %+v", d)
		}
	}
}

// denialSource is a counting source that says of whom nothing that was denied binds. It stands for
// the engine's, which says it of whoever owns the instance beside an owner of the organization.
type denialSource struct {
	countingGrantSource
	free   map[string]bool
	unread error
	asked  int
}

func (s *denialSource) DenialsBind(ctx context.Context, subject Subject) bool {
	s.asked++
	NoteReadFailure(ctx, s.unread)
	return !s.free[subject.UserId]
}

var _ DenialBindingSource = (*denialSource)(nil)

// WHERE NOTHING THAT WAS DENIED BINDS SOMEBODY, neither a denial by name nor one of their groups
// takes anything from them, and what they were given they keep.
func TestADenialThatDoesNotBindASubjectTakesNothingFromThem(t *testing.T) {
	grantTestCatalog(t)
	const app, part = "app:first", "app:first/publish"
	ctx := context.Background()
	of := func(effect, resource string, verb string) Grant {
		return Grant{Verb: verb, Resource: resource, Effect: effect}
	}
	for name, tc := range map[string]struct {
		user, group []Grant
		resource    string
		verb        string
		source      string // of what they hold
	}{
		"by name":                                {user: []Grant{of(GrantDeny, app, VerbRead)}, resource: app, verb: VerbRead, source: SourceRole},
		"to a group":                             {group: []Grant{of(GrantDeny, app, VerbRead)}, resource: app, verb: VerbRead, source: SourceRole},
		"by name, and a group was given it":      {user: []Grant{of(GrantDeny, part, VerbExecute)}, group: []Grant{of(GrantAllow, part, VerbExecute)}, resource: part, verb: VerbExecute, source: SourceGroup},
		"to one group, and another was given it": {group: []Grant{of(GrantDeny, part, VerbExecute), of(GrantAllow, part, VerbExecute)}, resource: part, verb: VerbExecute, source: SourceGroup},
	} {
		t.Run(name, func(t *testing.T) {
			src := &denialSource{free: map[string]bool{"free": true}, countingGrantSource: countingGrantSource{
				user: map[string][]Grant{"free": tc.user, "bound": tc.user}, group: map[string][]Grant{"g": tc.group}}}
			installGrantFake(t, src)
			ask := func(ctx context.Context, who string) (Decision, bool) {
				subject := Subject{Role: "user", UserId: who, GroupIds: []string{"g"}}
				listed := false
				for _, d := range EffectiveCapabilities(ctx, subject) {
					listed = listed || d.Held && d.Verb == tc.verb && d.Resource == tc.resource
				}
				return DecideFor(ctx, subject, tc.verb, tc.resource), listed
			}
			if d, listed := ask(ctx, "free"); !d.Held || d.Source != tc.source || !listed {
				t.Errorf("whom it does not bind: %+v, and in their whole set: %v; want it held by the %s", d, listed, tc.source)
			}
			if d, listed := ask(ctx, "bound"); d.Held || listed {
				t.Errorf("whom it binds: %+v, and in their whole set: %v", d, listed)
			}
			// While that cannot be read it stands, and whoever listens hears why.
			src.unread = errors.New("no such table")
			src.free = nil
			listening, failures := ContextWithReadFailures(ContextWithGrantMemo(ctx))
			if d, listed := ask(listening, "free"); d.Held || listed || !errors.Is(failures.Err(), src.unread) {
				t.Errorf("not read: %+v, in their whole set: %v, heard %v", d, listed, failures.Err())
			}
		})
	}
	// It is a question only where something was denied.
	src := &denialSource{countingGrantSource: countingGrantSource{user: map[string][]Grant{"u": {of(GrantAllow, part, VerbExecute)}}}}
	installGrantFake(t, src)
	if !CapableFor(ctx, Subject{Role: "user", UserId: "u"}, VerbExecute, part) || src.asked != 0 {
		t.Errorf("asked %d times where nothing was denied", src.asked)
	}
}

// TestADecisionAboutAnAccountBindsEveryGroupItCarries: which groups bind is a
// question about the cluster. A subject whose decision is about an account
// (Subject.Account) carries the groups of that account, and every one of them
// decides for the subject: the source is not asked, so the group it would
// leave out for the cluster binds here, deny and allow alike.
func TestADecisionAboutAnAccountBindsEveryGroupItCarries(t *testing.T) {
	grantTestCatalog(t)
	const app = "app:first"
	const part = "app:first/publish"
	src := &bindingGrantSource{
		countingGrantSource: countingGrantSource{
			user: map[string][]Grant{},
			group: map[string][]Grant{
				"g-client": {{Verb: VerbRead, Resource: app, Effect: GrantDeny, SubjectId: "g-client"}, {Verb: VerbExecute, Resource: part, Effect: GrantAllow, SubjectId: "g-client"}},
			},
		},
		unbound: map[string]map[string]bool{"staff": {"g-client": true}},
	}
	installGrantFake(t, src)
	about := Subject{Role: "user", UserId: "staff", GroupIds: []string{"g-client"}, Account: "acme"}
	ctx := context.Background()

	if d := DecideFor(ctx, about, VerbRead, app); d.Held || d.Source != SourceGroup || d.SourceId != "g-client" {
		t.Fatalf("the account's group did not bind the subject in a decision about that account: %+v", d)
	}
	if d := DecideFor(ctx, about, VerbExecute, part); !d.Held || d.Source != SourceGroup {
		t.Fatalf("the account's group's allow did not reach the subject in a decision about that account: %+v", d)
	}
	for _, d := range EffectiveCapabilities(ctx, about) {
		if d.Resource == app && d.Verb == VerbRead && d.Held {
			t.Fatalf("the effective set of a decision about the account ignored the group's deny: %+v", d)
		}
	}
	if src.asked != 0 {
		t.Fatalf("a decision about an account asked which groups bind %d times, want 0", src.asked)
	}
}

// TestAskingWhichGroupsBindIsPartOfTheRequestsOneRead: the question is asked
// with the group read it narrows, so the request memo covers it, and a subject
// none of whose groups bind them costs no group read at all. The memo keeps a
// decision about an account apart from one about the cluster: the two can
// carry the same person and the same groups and still read different grants.
func TestAskingWhichGroupsBindIsPartOfTheRequestsOneRead(t *testing.T) {
	grantTestCatalog(t)
	src := &bindingGrantSource{
		countingGrantSource: countingGrantSource{user: map[string][]Grant{}, group: map[string][]Grant{"g-client": {deny(VerbRead, "app:first")}}},
		unbound:             map[string]map[string]bool{"staff": {"g-client": true}},
	}
	installGrantFake(t, src)
	staff := Subject{Role: "user", UserId: "staff", GroupIds: []string{"g-client"}}
	about := staff
	about.Account = "acme"

	for _, order := range []struct {
		name  string
		first Subject
		then  Subject
	}{{"the cluster first", staff, about}, {"the account first", about, staff}} {
		src.asked, src.reads = 0, 0
		ctx := ContextWithGrantMemo(context.Background())
		for _, subject := range []Subject{order.first, order.then, order.first, order.then} {
			held := CapableFor(ctx, subject, VerbRead, "app:first")
			CapableFor(ctx, subject, VerbExecute, "app:first/publish")
			if want := subject.Account == ""; held != want {
				t.Fatalf("%s: read for the subject about %q = %v, want %v (one question was served the other's grants)", order.name, subject.Account, held, want)
			}
		}
		if src.asked != 1 {
			t.Fatalf("%s: eight questions in one request asked which groups bind %d times, want 1", order.name, src.asked)
		}
		// The cluster's subject: the user read alone, since none of its groups
		// bind it. The account's subject: the user read and the group read.
		if src.reads != 3 {
			t.Fatalf("%s: the request cost %d reads, want 3", order.name, src.reads)
		}
	}
}

// roleBindingGrantSource answers which groups bind a subject by its role and
// its stand-in flag, as the engine's source does for a client account's group:
// g-client is left out for primary staff (here the developer role) and for a
// stand-in whose stored role says primary staff (every stand-in here), and
// binds everybody else.
type roleBindingGrantSource struct {
	countingGrantSource
}

func (s *roleBindingGrantSource) GroupsBinding(_ context.Context, subject Subject) []string {
	out := []string{}
	for _, g := range subject.GroupIds {
		if g == "g-client" && (subject.Role == "developer" || subject.Unranked) {
			continue
		}
		out = append(out, g)
	}
	return out
}

var _ GroupBindingSource = (*roleBindingGrantSource)(nil)

// TestTheGrantMemoKeepsTheRoleAndTheStandInApart: which groups bind a subject
// in a decision about the cluster depends on its role and on whether it is a
// stand-in, so the request memo keys on both. The writer case: one request
// decides for a primary person's own session and then for a writer the server
// builds for the same person. The client's deny on g-client does not bind the
// session and binds the writer, whichever is asked first. A stand-in of the
// same person reads grants of its own too: the resolver reads none for one
// (DecideFor answers from the role), so it is asked through grantsFor, where
// the memo is filled.
func TestTheGrantMemoKeepsTheRoleAndTheStandInApart(t *testing.T) {
	const app = "app:first"
	installFake(t, &fakeCatalog{
		ranks: map[string]int{"developer": 300, "writer": 100},
		grants: map[string]map[VerbResource]bool{
			"developer": {{Verb: VerbRead, Resource: app}: true},
			"writer":    {{Verb: VerbRead, Resource: app}: true},
		},
	})
	src := &roleBindingGrantSource{countingGrantSource{
		user:  map[string][]Grant{},
		group: map[string][]Grant{"g-client": {{Verb: VerbRead, Resource: app, Effect: GrantDeny, SubjectId: "g-client"}}},
	}}
	installGrantFake(t, src)
	session := Subject{Role: "developer", UserId: "dev", GroupIds: []string{"g-client"}}
	writer := Subject{Role: "writer", UserId: "dev", GroupIds: []string{"g-client"}}

	for _, order := range []struct {
		name  string
		first Subject
		then  Subject
	}{{"the session first", session, writer}, {"the writer first", writer, session}} {
		ctx := ContextWithGrantMemo(context.Background())
		for _, subject := range []Subject{order.first, order.then, order.first} {
			if got, want := CapableFor(ctx, subject, VerbRead, app), subject.Role == "developer"; got != want {
				t.Fatalf("%s: read %s for dev as %s = %v, want %v: the request memo answered one role with the other's grants",
					order.name, app, subject.Role, got, want)
			}
		}
	}

	ctx := ContextWithGrantMemo(context.Background())
	standIn := writer
	standIn.Unranked = true
	src.reads = 0
	if grantsFor(ctx, src, writer); src.reads != 2 {
		t.Fatalf("the writer cost %d reads, want 2: their own grants and the client's group's", src.reads)
	}
	if grantsFor(ctx, src, standIn); src.reads != 3 {
		t.Fatalf("a stand-in of the same person brought the reads to %d, want 3: 2 is an answer from the writer's entry, 4 is one that the client's group binds", src.reads)
	}
}
