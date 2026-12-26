package groups

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
)

// rosterAnswer stands in for the account roster the production adapter reads
// (engineAdapter.ManageAccount with no change): groupPeople asks it whether the
// caller sees a client account's people before it lists them. It
// answers reads only. A door that tried to change an account through it would
// be a case that meant the real adapter, so a change is an error here.
type rosterAnswer struct {
	Engine
	seesPeople bool
	refusal    error
	asked      *[]string
}

func (r rosterAnswer) ManageAccount(_ context.Context, accountID string, args map[string]any) (map[string]any, error) {
	if r.asked != nil {
		*r.asked = append(*r.asked, accountID)
	}
	if args != nil {
		return nil, fmt.Errorf("the roster double answers reads only, and was asked to %v on %s", args["operation"], accountID)
	}
	if r.refusal != nil {
		return nil, r.refusal
	}
	return map[string]any{"accountId": accountID, "seesPeople": r.seesPeople}, nil
}

func TestOrganizationPeopleNeverEnumeratesAnotherClient(t *testing.T) {
	_, stub := newFixture(t)
	// The account roster lets the caller see alpha's people, so what is held
	// here is what the roster lists once it may be listed.
	i := New(rosterAnswer{Engine: stub, seesPeople: true}, func(string, ...any) {})
	stub.groups["beta"] = map[string]any{"id": "beta", "accountId": "beta", "status": StatusActive, "kind": KindAccount}
	stub.users["our-person"] = map[string]any{"id": "our-person", "role": "reader", "active": true, "displayName": "Ours", "primaryEmail": "ours@example.test", "preferences": map[string]any{"private": "never-project"}}
	stub.users["their-person"] = map[string]any{"id": "their-person", "role": "reader", "active": true, "displayName": "Theirs"}
	stub.members["acct-alpha"] = []any{map[string]any{"id": "m-1", "groupId": "acct-alpha", "userId": "our-person", "status": StatusActive}}
	stub.members["beta"] = []any{map[string]any{"id": "m-2", "groupId": "beta", "userId": "their-person", "status": StatusActive}}
	ms := &organizationMembershipSource{groups: []string{"acct-alpha"}}
	previousMembership, previousGrants := auth.InstalledMembershipSource(), auth.InstalledGrantSource()
	auth.SetMembershipSource(ms)
	auth.SetGrantSource(organizationGrantSource{})
	t.Cleanup(func() { auth.SetMembershipSource(previousMembership); auth.SetGrantSource(previousGrants) })
	res, err := i.handleGroupPeople(memberCtx(), map[string]any{"groupId": "acct-alpha"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	rows := memql.MaterializeRows(res)
	if len(rows) != 1 {
		t.Fatalf("wrong roster: %#v", rows)
	}
	person, _ := rows[0]["payload"].(map[string]any)
	if rowString(person, "displayName") != "Ours" {
		t.Fatalf("wrong organization roster: %#v", rows)
	}
	if _, ok := person["preferences"]; ok {
		t.Fatal("private user fields leaked into the organization roster")
	}
	if _, err := i.handleGroupPeople(memberCtx(), map[string]any{"groupId": "beta"}, 0); err == nil {
		t.Fatal("cross-account roster admitted")
	}
	ms.groups = nil
	if _, err := New(rosterAnswer{Engine: stub, seesPeople: true}, nil).handleGroupPeople(memberCtx(), map[string]any{"groupId": "acct-alpha"}, 0); err == nil {
		t.Fatal("another node reused revoked membership")
	}
}

// A CLIENT ACCOUNT'S PEOPLE ARE LISTED ONLY WHEN ITS OWN ROSTER SAYS THE CALLER
// SEES THEM: its managers and
// the primary owner. The guards before it are unchanged, so each case below
// passes them (the caller is an admin, who holds group management by role) and
// is about the roster's answer alone.
func TestGroupPeopleOfAClientAccountAsksTheAccountsRoster(t *testing.T) {
	admin := callerCtx("u-admin", auth.RoleAdmin)
	roster := func(t *testing.T, engine Engine, group string) error {
		t.Helper()
		_, err := New(engine, func(string, ...any) {}).handleGroupPeople(admin, map[string]any{"groupId": group}, 0)
		return err
	}

	t.Run("seen", func(t *testing.T) {
		_, stub := newFixture(t)
		var asked []string
		if err := roster(t, rosterAnswer{Engine: stub, seesPeople: true, asked: &asked}, "g-custom"); err != nil {
			t.Fatalf("a caller the roster lets see alpha's people: %v", err)
		}
		// One read, of the group's own account, and never a change.
		if len(asked) != 1 || asked[0] != "alpha" {
			t.Fatalf("the roster was asked about %v, want [alpha]", asked)
		}
	})
	t.Run("not seen", func(t *testing.T) {
		_, stub := newFixture(t)
		err := roster(t, rosterAnswer{Engine: stub}, "acct-alpha")
		if RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("a caller the roster does not let see alpha's people: %v, want %s", err, CodeCapabilityMissing)
		}
	})
	t.Run("the roster refuses the caller", func(t *testing.T) {
		_, stub := newFixture(t)
		refused := errors.New("account_access_refused: this client account has not added you; its owner or one of its managers can")
		if err := roster(t, rosterAnswer{Engine: stub, refusal: refused}, "acct-alpha"); !errors.Is(err, refused) {
			t.Fatalf("err = %v, want the account's own refusal", err)
		}
	})
	t.Run("a node with no account roster lists no client's people", func(t *testing.T) {
		_, stub := newFixture(t)
		if err := roster(t, stub, "acct-alpha"); RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("err = %v, want %s", err, CodeCapabilityMissing)
		}
	})
	t.Run("a group of the primary account goes by who manages it", func(t *testing.T) {
		_, stub := newFixture(t)
		stub.groups["acct-self"] = map[string]any{"id": "acct-self", "name": "Primary", "kind": KindAccount, "accountId": "self", "status": StatusActive}
		var asked []string
		if err := roster(t, managedRoster{rosterAnswer{Engine: stub, asked: &asked}, true}, "acct-self"); err != nil {
			t.Fatalf("a manager of the primary account: %v", err)
		}
		if err := roster(t, managedRoster{rosterAnswer{Engine: stub, asked: &asked, seesPeople: true}, false}, "acct-self"); RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("somebody who does not manage the primary account: %v, want %s", err, CodeCapabilityMissing)
		}
		if err := roster(t, stub, "acct-self"); RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("on a node that cannot say who manages it: %v, want %s", err, CodeCapabilityMissing)
		}
		if len(asked) != 0 {
			t.Fatalf("the roster was asked about %v for the primary account", asked)
		}
	})
}

// managedRoster is the roster double with the engine's answer to who manages an account
// (memql.MemQLEngine.MayManageClientAccount) beside it.
type managedRoster struct {
	rosterAnswer
	manages bool
}

func (r managedRoster) MayManageClientAccount(context.Context, string) bool { return r.manages }

// judgedRoster is the roster double with the engine's answer to whom the
// client boundary judges (memql.MemQLEngine.ClientBoundaryJudges) beside it;
// judgedEngine is that answer on a node with no account roster at all.
type judgedRoster struct {
	rosterAnswer
	judged bool
}

func (r judgedRoster) ClientBoundaryJudges(context.Context) bool { return r.judged }

type judgedEngine struct {
	Engine
	judged bool
}

func (e judgedEngine) ClientBoundaryJudges(context.Context) bool { return e.judged }

// THE ROSTER IS ASKED ONLY FOR A PERSON THE CLIENT BOUNDARY JUDGES. Anybody
// else the organization
// guard admits is listed a client's people as before client approval, whatever
// the roster would have said and on a node with no roster; a judged caller
// still needs the roster's yes; and a double that cannot say whom the boundary
// judges is judged, as the cases above show.
func TestGroupPeopleAsksTheRosterOnlyForAPersonTheBoundaryJudges(t *testing.T) {
	admin := callerCtx("u-admin", auth.RoleAdmin)
	roster := func(t *testing.T, engine Engine) error {
		t.Helper()
		_, err := New(engine, func(string, ...any) {}).handleGroupPeople(admin, map[string]any{"groupId": "acct-alpha"}, 0)
		return err
	}

	t.Run("not judged: listed, and the roster not asked", func(t *testing.T) {
		_, stub := newFixture(t)
		var asked []string
		if err := roster(t, judgedRoster{rosterAnswer: rosterAnswer{Engine: stub, asked: &asked}}); err != nil {
			t.Fatalf("a caller the boundary does not judge: %v", err)
		}
		if len(asked) != 0 {
			t.Fatalf("the roster was asked about %v for a caller the boundary does not judge", asked)
		}
	})
	t.Run("not judged, on a node with no account roster: listed", func(t *testing.T) {
		_, stub := newFixture(t)
		if err := roster(t, judgedEngine{Engine: stub}); err != nil {
			t.Fatalf("a caller the boundary does not judge, with no roster to ask: %v", err)
		}
	})
	t.Run("judged: the roster's no refuses", func(t *testing.T) {
		_, stub := newFixture(t)
		var asked []string
		err := roster(t, judgedRoster{rosterAnswer: rosterAnswer{Engine: stub, asked: &asked}, judged: true})
		if RefusalCode(err) != CodeCapabilityMissing || len(asked) != 1 {
			t.Fatalf("a judged caller the roster does not show alpha's people: %v, asked %v", err, asked)
		}
	})
	t.Run("judged, on a node with no account roster: refused", func(t *testing.T) {
		_, stub := newFixture(t)
		if err := roster(t, judgedEngine{Engine: stub, judged: true}); RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("a judged caller with no roster to ask: %v, want %s", err, CodeCapabilityMissing)
		}
	})
}

// THE PRODUCTION ADAPTER JUDGES EVERYBODY WHEN ITS ENGINE CANNOT SAY WHOM THE
// BOUNDARY JUDGES: the narrowing then applies to all, which only takes away.
// The engine's own answer is asked through it in people_boundary_db_test.go.
func TestTheAdapterJudgesEverybodyWhenItsEngineCannotSay(t *testing.T) {
	if !(engineAdapter{}).ClientBoundaryJudges(callerCtx("u-member", auth.RoleWriter)) {
		t.Fatal("an adapter whose engine cannot say whom the client boundary judges answered not judged")
	}
}

// badgeCtx is somebody's badge at a terminal: they act with the lower of the two roles.
func badgeCtx(userID string, role, terminal auth.Role) context.Context {
	claims := map[string]any{"sub": userID, "class": auth.ForwardedClassBadge, "role": string(role), "role_ceiling": string(terminal)}
	return auth.ContextWithToken(auth.ContextWithAccess(context.Background(), auth.FallbackFromClaims(claims)), &auth.TokenInfo{Subject: userID})
}

var errConnectionLost = errors.New("the connection was lost")

// unreadRights answers who is in which group and what was granted to whom, or cannot read it.
// A reader of memberships says that by what it notes, as the engine's does.
type unreadRights struct {
	groups []string
	given  []auth.Grant // to whoever asks, themselves
	// The read of the memberships fails, of every grant, or of those of the groups.
	memberships, grants, groupsGrants bool
}

func (r unreadRights) ActiveGroupIdsForUser(ctx context.Context, _ string) []string {
	if r.memberships {
		auth.NoteReadFailure(ctx, errConnectionLost)
		return nil
	}
	return r.groups
}

func (r unreadRights) ActiveGrantsForUser(context.Context, string) ([]auth.Grant, error) {
	if r.grants {
		return nil, errConnectionLost
	}
	return r.given, nil
}

func (r unreadRights) ActiveGrantsForGroups(context.Context, []string) ([]auth.Grant, error) {
	if r.grants || r.groupsGrants {
		return nil, errConnectionLost
	}
	return nil, nil
}

// unreadJudge cannot read whom the client boundary judges, and judges then, as the engine does.
type unreadJudge struct{ rosterAnswer }

func (unreadJudge) ClientBoundaryJudges(ctx context.Context) bool {
	auth.NoteReadFailure(ctx, errConnectionLost)
	return true
}

// WHAT CANNOT BE READ IS NO REFUSAL. Whoever asks for a group's people while a read behind
// the answer fails hears that it could not be checked just now, and never that they may not,
// also where their role would let them through (auth.CapableFor). What was read and says no is
// a refusal in its own words. In their own session somebody is listed the people all the same
// where nothing that was not read could take that from them, as with a right that was given to
// them themselves. With a badge nothing is listed while any of it cannot be read.
func TestGroupPeopleThatCannotBeReadSaysToTryAgain(t *testing.T) {
	person := adminCtx()
	badge := badgeCtx("u-owner", auth.RoleOwner, auth.RoleAdmin)
	fixture := func(t *testing.T, rights unreadRights) *stubEngine {
		t.Helper()
		_, stub := newFixture(t)
		stub.members["acct-alpha"] = []any{map[string]any{"id": "m-1", "groupId": "acct-alpha", "userId": "u-dev", "status": StatusActive}}
		stub.users["u-dev"]["active"] = true
		memberships, grants := auth.InstalledMembershipSource(), auth.InstalledGrantSource()
		auth.SetMembershipSource(rights)
		auth.SetGrantSource(rights)
		t.Cleanup(func() { auth.SetMembershipSource(memberships); auth.SetGrantSource(grants) })
		return stub
	}
	ask := func(ctx context.Context, engine Engine) (int, error) {
		people, err := New(engine, func(string, ...any) {}).handleGroupPeople(ctx, map[string]any{"groupId": "acct-alpha"}, 0)
		return len(people), err
	}
	listed := func(t *testing.T, ctx context.Context, engine Engine) {
		t.Helper()
		if people, err := ask(ctx, engine); err != nil || people != 1 {
			t.Fatalf("%d people, %v; want the one there is", people, err)
		}
	}
	tryAgain := func(t *testing.T, ctx context.Context, engine Engine) {
		t.Helper()
		_, err := ask(ctx, engine)
		var unread *memql.BuiltinRefusal
		if !errors.As(err, &unread) || unread.Status != 14 || unread.Code != "group_check_unavailable" || RefusalCode(err) != unread.Code || !strings.Contains(err.Error(), "try again") {
			t.Fatalf("got %v, want to be told to try again", err)
		}
	}
	refused := func(t *testing.T, ctx context.Context, engine Engine) {
		t.Helper()
		if _, err := ask(ctx, engine); RefusalCode(err) != CodeCapabilityMissing {
			t.Fatalf("got %v, want %s", err, CodeCapabilityMissing)
		}
	}
	seen := func(engine Engine) Engine { return rosterAnswer{Engine: engine, seesPeople: true} }
	given := []auth.Grant{{Verb: auth.VerbUpdate, Resource: auth.ResourceGroup, Effect: auth.GrantAllow}}

	for _, query := range []string{"groupById", "groupsForAccount", "membersOfGroup", "userByIdSystem"} {
		t.Run("a row: "+query, func(t *testing.T) {
			stub := fixture(t, unreadRights{})
			for _, ctx := range []context.Context{person, badge} {
				listed(t, ctx, seen(stub))
				tryAgain(t, ctx, seen(failsToRead{stub, query}))
			}
		})
	}
	t.Run("which groups they are in", func(t *testing.T) {
		refused(t, memberCtx(), seen(fixture(t, unreadRights{})))
		tryAgain(t, memberCtx(), seen(fixture(t, unreadRights{memberships: true})))
		tryAgain(t, person, seen(fixture(t, unreadRights{memberships: true})))
		listed(t, person, seen(fixture(t, unreadRights{memberships: true, given: given})))
		tryAgain(t, badge, seen(fixture(t, unreadRights{memberships: true, given: given})))
	})
	t.Run("what was granted to them", func(t *testing.T) {
		in := []string{"acct-alpha"}
		refused(t, memberCtx(), seen(fixture(t, unreadRights{groups: in})))
		tryAgain(t, memberCtx(), seen(fixture(t, unreadRights{groups: in, grants: true})))
		tryAgain(t, person, seen(fixture(t, unreadRights{grants: true})))
		tryAgain(t, badge, seen(fixture(t, unreadRights{grants: true})))
		tryAgain(t, person, seen(fixture(t, unreadRights{groups: in, groupsGrants: true})))
		listed(t, person, seen(fixture(t, unreadRights{groups: in, groupsGrants: true, given: given})))
		tryAgain(t, badge, seen(fixture(t, unreadRights{groups: in, groupsGrants: true, given: given})))
	})
	t.Run("whom the boundary judges", func(t *testing.T) {
		stub := fixture(t, unreadRights{})
		for _, ctx := range []context.Context{person, badge} {
			refused(t, ctx, rosterAnswer{Engine: stub})
			tryAgain(t, ctx, unreadJudge{rosterAnswer{Engine: stub}})
		}
		listed(t, person, unreadJudge{rosterAnswer{Engine: stub, seesPeople: true}})
		tryAgain(t, badge, unreadJudge{rosterAnswer{Engine: stub, seesPeople: true}})
	})
	t.Run("the account says for itself that it cannot be read", func(t *testing.T) {
		stub := fixture(t, unreadRights{})
		unread := &memql.BuiltinRefusal{Status: 14, Code: "account_access_unavailable", Sentence: "try again"}
		for _, ctx := range []context.Context{person, badge} {
			if _, err := ask(ctx, rosterAnswer{Engine: stub, refusal: unread}); err != error(unread) {
				t.Fatalf("got %v, want the account's own answer", err)
			}
		}
	})
	t.Run("whoever has left asks for nothing any more", func(t *testing.T) {
		stub := fixture(t, unreadRights{})
		gone, leave := context.WithCancel(person)
		leave()
		if _, err := ask(gone, seen(failsToRead{stub, "groupById"})); err == nil || RefusalCode(err) != "" {
			t.Fatalf("got %v, want the failure itself", err)
		}
	})
}
