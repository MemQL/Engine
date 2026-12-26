package groups

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// The six verbs, driven end to end against a stub graph.
//
// The stub ANSWERS reads rather than only recording writes, which is what
// makes a guard testable at all: every refusal below depends on what a row
// says. render_parse_test.go is the second level that keeps the statements
// this stub accepts honest against the real front end.

// The rows are []any of map[string]any, NOT []map[string]any, and that is a
// faithfulness requirement rather than a style choice: MaterializeRows'
// envelope walk matches `[]any` and `map[string]any` and falls through a
// `[]map[string]any`, so a stub returning the tidier type reads as an EMPTY
// RESULT and every guard below refuses for the wrong reason. The real engine
// produces `[]any`, so the stub does too.
type stubEngine struct {
	groups   map[string]map[string]any
	accounts map[string]map[string]any
	users    map[string]map[string]any
	members  map[string][]any
	// joinDomains maps a domain to the account that has proven it and
	// switched joining on -- the three conditions accountForDomainJoin
	// tests, held here as the answer the query would give.
	joinDomains map[string]string
	// notTheirs is whom in the organization the caller does not decide about, bare ids;
	// placesErr a read behind that answer that failed.
	notTheirs map[string]bool
	placesErr error
	writes    []string
}

func (s *stubEngine) MayManageOrganizationPerson(_ context.Context, userID string) (bool, error) {
	return s.placesErr == nil && !s.notTheirs[userID], s.placesErr
}

func newStub() *stubEngine {
	return &stubEngine{
		groups:      map[string]map[string]any{},
		accounts:    map[string]map[string]any{},
		users:       map[string]map[string]any{},
		members:     map[string][]any{},
		joinDomains: map[string]string{},
	}
}

func (s *stubEngine) Execute(_ context.Context, query string) (any, error) {
	switch {
	case strings.HasPrefix(query, "query groupById("):
		return rowsFor(s.groups[argOf(query, "groupId")]), nil
	case strings.HasPrefix(query, "query clientAccountById("):
		return rowsFor(s.accounts[argOf(query, "accountId")]), nil
	case strings.HasPrefix(query, "query userByIdSystem("):
		// It finds active people only.
		if user := s.users[argOf(query, "userId")]; user["active"] != false {
			return rowsFor(user), nil
		}
		return rowsFor(nil), nil
	case strings.HasPrefix(query, "query userByIdIncludingInactive("):
		return rowsFor(s.users[argOf(query, "userId")]), nil
	case strings.HasPrefix(query, "query membersOfGroup("):
		return map[string]any{"rows": s.members[argOf(query, "groupId")]}, nil
	case strings.HasPrefix(query, "query accountForDomainJoin("):
		account := s.joinDomains[argOf(query, "domain")]
		if account == "" {
			return map[string]any{"rows": []any{}}, nil
		}
		return map[string]any{"rows": []any{map[string]any{"id": account}}}, nil
	case strings.HasPrefix(query, "query groupsForAccount("):
		// It finds an account's groups in either spelling of its id.
		var out []any
		for _, g := range s.groups {
			if memql.BareShortId(asString(g["accountId"])) == memql.BareShortId(argOf(query, "accountId")) {
				out = append(out, g)
			}
		}
		return map[string]any{"rows": out}, nil
	default:
		s.writes = append(s.writes, query)
		return map[string]any{"rows": []map[string]any{}}, nil
	}
}

func rowsFor(row map[string]any) any {
	if row == nil {
		return map[string]any{"rows": []any{}}
	}
	return map[string]any{"rows": []any{row}}
}

// argOf reads one quoted argument out of a rendered call.
func argOf(query, name string) string {
	marker := name + ": \""
	i := strings.Index(query, marker)
	if i < 0 {
		return ""
	}
	rest := query[i+len(marker):]
	if j := strings.Index(rest, "\""); j >= 0 {
		return rest[:j]
	}
	return ""
}

func (s *stubEngine) writesNamed(fn string) []string {
	var out []string
	for _, w := range s.writes {
		if strings.HasPrefix(w, "mutation "+fn+"(") {
			out = append(out, w)
		}
	}
	return out
}

func newFixture(t *testing.T) (*Integration, *stubEngine) {
	t.Helper()
	stub := newStub()
	stub.accounts["alpha"] = map[string]any{"id": "alpha", "name": "Alpha", "status": StatusActive}
	stub.accounts["gone"] = map[string]any{"id": "gone", "name": "Gone", "status": StatusArchived}
	stub.groups["g-custom"] = map[string]any{
		"id": "g-custom", "name": "Team", "kind": KindCustom, "accountId": "alpha", "status": StatusActive,
	}
	stub.groups["acct-alpha"] = map[string]any{
		"id": "acct-alpha", "name": "Alpha", "kind": KindAccount, "accountId": "alpha", "status": StatusActive,
	}
	stub.groups["g-archived"] = map[string]any{
		"id": "g-archived", "name": "Old", "kind": KindCustom, "accountId": "", "status": StatusArchived,
	}
	stub.users["u-writer"] = map[string]any{"id": "u-writer", "role": "writer"}
	stub.users["u-admin2"] = map[string]any{"id": "u-admin2", "role": "admin"}
	stub.users["u-dev"] = map[string]any{"id": "u-dev", "role": "developer"}
	return New(stub, func(string, ...any) {}), stub
}

func adminCtx() context.Context  { return callerCtx("u-admin", auth.RoleAdmin) }
func memberCtx() context.Context { return callerCtx("u-writer", auth.RoleWriter) }

// ---------------------------------------------------------------------

func TestEveryVerbRefusesAMember(t *testing.T) {
	// A Member holds `read` on group and nothing else, so every one of the
	// five caller-facing verbs must refuse them -- including the two whose
	// guard is `create` rather than `update`.
	i, _ := newFixture(t)
	ctx := memberCtx()
	cases := map[string]map[string]any{
		"groupCreate":    {"name": "Mine"},
		"groupUpdate":    {"groupId": "g-custom", "name": "Renamed"},
		"groupArchive":   {"groupId": "g-custom"},
		"groupMemberAdd": {"groupId": "g-custom", "userId": "u-dev"},
	}
	for verb, args := range cases {
		t.Run(verb, func(t *testing.T) {
			var err error
			switch verb {
			case "groupCreate":
				_, err = i.handleGroupCreate(ctx, args, 0)
			case "groupUpdate":
				_, err = i.handleGroupUpdate(ctx, args, 0)
			case "groupArchive":
				_, err = i.handleGroupArchive(ctx, args, 0)
			case "groupMemberAdd":
				_, err = i.handleGroupMemberAdd(ctx, args, 0)
			}
			if err == nil {
				t.Fatalf("%s admitted a member", verb)
			}
			if RefusalCode(err) != CodeCapabilityMissing {
				t.Fatalf("%s: code %q, want %q", verb, RefusalCode(err), CodeCapabilityMissing)
			}
		})
	}
	// The fifth verb is the exception, and it is the one asymmetry of the guards: a
	// person may always remove THEMSELVES, capability or not.
	if _, err := i.handleGroupMemberRemove(ctx, map[string]any{
		"groupId": "g-custom", "userId": "u-writer",
	}, 0); err != nil {
		t.Fatalf("a member removing themselves: want admit, got %v", err)
	}
}

func TestAnAdminMayDoEachVerb(t *testing.T) {
	// The positive control for the test above. Without it, every assertion
	// there would pass against verbs that refuse everybody.
	i, stub := newFixture(t)
	ctx := adminCtx()
	if _, err := i.handleGroupCreate(ctx, map[string]any{"name": "New", "accountId": "alpha"}, 0); err != nil {
		t.Fatalf("groupCreate: %v", err)
	}
	if _, err := i.handleGroupUpdate(ctx, map[string]any{"groupId": "g-custom", "name": "Renamed"}, 0); err != nil {
		t.Fatalf("groupUpdate: %v", err)
	}
	if _, err := i.handleGroupMemberAdd(ctx, map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0); err != nil {
		t.Fatalf("groupMemberAdd: %v", err)
	}
	if _, err := i.handleGroupMemberRemove(ctx, map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0); err != nil {
		t.Fatalf("groupMemberRemove: %v", err)
	}
	if _, err := i.handleGroupArchive(ctx, map[string]any{"groupId": "g-custom"}, 0); err != nil {
		t.Fatalf("groupArchive: %v", err)
	}
	if len(stub.writesNamed("writeGroup")) == 0 || len(stub.writesNamed("writeGroupMembership")) == 0 {
		t.Fatal("no rows were written, so the admissions above proved nothing")
	}
}

func TestGroupCreateAlwaysWritesACustomKind(t *testing.T) {
	// A caller who could mint an ACCOUNT-kind group could split an account's
	// membership across two rows with no way to tell which one grants.
	i, stub := newFixture(t)
	if _, err := i.handleGroupCreate(adminCtx(), map[string]any{
		"name": "Sneaky", "accountId": "alpha", "kind": KindAccount,
	}, 0); err != nil {
		t.Fatal(err)
	}
	writes := stub.writesNamed("writeGroup")
	if len(writes) != 1 {
		t.Fatalf("want one write, got %d", len(writes))
	}
	if !strings.Contains(writes[0], `kind: "custom"`) {
		t.Fatalf("groupCreate wrote %s, want kind custom regardless of what the caller asked for", writes[0])
	}
}

func TestGroupCreateRefusesAnAbsentOrArchivedAccount(t *testing.T) {
	i, _ := newFixture(t)
	if _, err := i.handleGroupCreate(adminCtx(), map[string]any{"name": "X", "accountId": "nope"}, 0); err == nil {
		t.Fatal("an unknown account: want a refusal")
	} else if RefusalCode(err) != CodeAccountNotFound {
		t.Fatalf("code %q, want %q", RefusalCode(err), CodeAccountNotFound)
	}
	if _, err := i.handleGroupCreate(adminCtx(), map[string]any{"name": "X", "accountId": "gone"}, 0); err == nil {
		t.Fatal("an archived account: want a refusal")
	} else if RefusalCode(err) != CodeAccountNotActive {
		t.Fatalf("code %q, want %q", RefusalCode(err), CodeAccountNotActive)
	}
	// Newly created groups always have an explicitly selected organization.
	if _, err := i.handleGroupCreate(adminCtx(), map[string]any{"name": "Just organising"}, 0); err == nil {
		t.Fatal("a group with no organization was accepted")
	}
}

func TestNobodyAddsThemselves(t *testing.T) {
	i, stub := newFixture(t)
	stub.users["u-admin"] = map[string]any{"id": "u-admin", "role": "admin"}
	_, err := i.handleGroupMemberAdd(adminCtx(), map[string]any{"groupId": "g-custom", "userId": "u-admin"}, 0)
	if err == nil {
		t.Fatal("self-add: want a refusal")
	}
	if RefusalCode(err) != CodeSelfAddRefused {
		t.Fatalf("code %q, want %q -- and the code matters: self-add refused by the RANK rule "+
			"would say \"does not rank below your own\", which is true and a confusing way to "+
			"say \"not this way\"", RefusalCode(err), CodeSelfAddRefused)
	}
	if len(stub.writesNamed("writeGroupMembership")) != 0 {
		t.Fatal("a refused self-add still wrote a membership")
	}
}

// WHO DECIDES ABOUT ONE OF THE ORGANIZATION'S PEOPLE is the engine's to say, and nothing is
// written on a node that cannot say it, or while it cannot be read.
func TestOnlyWhoeverDecidesAboutSomebodyPutsThemInAGroup(t *testing.T) {
	for name, tc := range map[string]struct {
		engine func(*stubEngine) Engine
		code   string
	}{
		"whoever does":     {func(s *stubEngine) Engine { return s }, ""},
		"whoever does not": {func(s *stubEngine) Engine { s.notTheirs = map[string]bool{"u-writer": true}; return s }, CodeCapabilityMissing},
		"not read":         {func(s *stubEngine) Engine { s.placesErr = errors.New("no such table"); return s }, CodeCheckUnavailable},
		"nobody to ask":    {func(s *stubEngine) Engine { return struct{ Engine }{s} }, CodeCapabilityMissing},
	} {
		t.Run(name, func(t *testing.T) {
			_, stub := newFixture(t)
			i := New(tc.engine(stub), func(string, ...any) {})
			for _, move := range []func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error){i.handleGroupMemberAdd, i.handleGroupMemberRemove} {
				stub.writes = nil
				_, err := move(adminCtx(), map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0)
				if RefusalCode(err) != tc.code || (err == nil) != (tc.code == "") || (len(stub.writes) == 0) != (tc.code != "") {
					t.Errorf("%v, written %v; want the code %q", err, stub.writes, tc.code)
				}
			}
			stub.writes = nil
			if _, err := i.handleGroupMemberRemove(memberCtx(), map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0); err != nil || len(stub.writes) == 0 {
				t.Errorf("they leave: %v, written %v", err, stub.writes)
			}
		})
	}
}

func TestAnAdminMayNotAddADeveloperOrAPeer(t *testing.T) {
	// developer ranks 300, ABOVE admin's 200 -- the ordering memql#4833
	// established. Every requirement written under the older ladder changed
	// meaning when that landed, and this is the one that would have read as
	// "an admin manages developers".
	i, _ := newFixture(t)
	for _, target := range []string{"u-dev", "u-admin2"} {
		_, err := i.handleGroupMemberAdd(adminCtx(), map[string]any{"groupId": "g-custom", "userId": target}, 0)
		if err == nil {
			t.Fatalf("an admin adding %s: want a refusal", target)
		}
		if RefusalCode(err) != CodeRankNotBelowCaller {
			t.Fatalf("%s: code %q, want %q", target, RefusalCode(err), CodeRankNotBelowCaller)
		}
	}
	// ...and somebody genuinely below is admitted, or the rule above is a
	// refusal of everything.
	if _, err := i.handleGroupMemberAdd(adminCtx(), map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0); err != nil {
		t.Fatalf("an admin adding a writer: want admit, got %v", err)
	}
}

func TestAddingAnUnknownUserIsRefused(t *testing.T) {
	i, _ := newFixture(t)
	_, err := i.handleGroupMemberAdd(adminCtx(), map[string]any{"groupId": "g-custom", "userId": "ghost"}, 0)
	if err == nil {
		t.Fatal("an unknown user: want a refusal")
	}
	if RefusalCode(err) != CodeTargetUserNotFound {
		t.Fatalf("code %q, want %q -- an unresolvable role ranks 0, which reads as the least "+
			"privileged person in the cluster and would admit every ghost id",
			RefusalCode(err), CodeTargetUserNotFound)
	}
}

func TestReAddingWritesTheSameDerivedId(t *testing.T) {
	// History is the versions. Two rows for one (group, user) pair
	// would make "is this person a member" a question with two answers.
	i, stub := newFixture(t)
	args := map[string]any{"groupId": "g-custom", "userId": "u-writer"}
	if _, err := i.handleGroupMemberAdd(adminCtx(), args, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := i.handleGroupMemberRemove(adminCtx(), args, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := i.handleGroupMemberAdd(adminCtx(), args, 0); err != nil {
		t.Fatal(err)
	}
	writes := stub.writesNamed("writeGroupMembership")
	if len(writes) != 3 {
		t.Fatalf("want three writes, got %d", len(writes))
	}
	want := `membershipId: "g-custom-u-writer"`
	for n, w := range writes {
		if !strings.Contains(w, want) {
			t.Fatalf("write %d does not carry the derived id %s:\n  %s", n, want, w)
		}
	}
	if !strings.Contains(writes[1], `status: "removed"`) || !strings.Contains(writes[1], "removedBy") {
		t.Fatalf("the removal did not stamp its own fields: %s", writes[1])
	}
	if !strings.Contains(writes[2], `status: "active"`) {
		t.Fatalf("the re-add did not restore active: %s", writes[2])
	}
}

func TestAnAccountKindGroupIsNotArchivableWhileItsAccountIsActive(t *testing.T) {
	i, _ := newFixture(t)
	_, err := i.handleGroupArchive(adminCtx(), map[string]any{"groupId": "acct-alpha"}, 0)
	if err == nil {
		t.Fatal("archiving an account's own group while the account is live: want a refusal")
	}
	if RefusalCode(err) != CodeGroupAccountActive {
		t.Fatalf("code %q, want %q", RefusalCode(err), CodeGroupAccountActive)
	}
}

func TestArchivingAGroupRemovesItsMemberships(t *testing.T) {
	i, stub := newFixture(t)
	stub.members["g-custom"] = []any{
		map[string]any{"id": "g-custom-u-1", "groupId": "g-custom", "userId": "u-1", "status": StatusActive},
		map[string]any{"id": "g-custom-u-2", "groupId": "g-custom", "userId": "u-2", "status": StatusActive},
		// Already removed: not touched again, or a second version says
		// somebody left twice.
		map[string]any{"id": "g-custom-u-3", "groupId": "g-custom", "userId": "u-3", "status": StatusRemoved},
	}
	if _, err := i.handleGroupArchive(adminCtx(), map[string]any{"groupId": "g-custom"}, 0); err != nil {
		t.Fatal(err)
	}
	if got := len(stub.writesNamed("writeGroupMembership")); got != 2 {
		t.Fatalf("removed %d memberships, want 2", got)
	}
	groupWrites := stub.writesNamed("writeGroup")
	if len(groupWrites) != 1 || !strings.Contains(groupWrites[0], `status: "archived"`) {
		t.Fatalf("the group was not archived: %v", groupWrites)
	}
	if !strings.Contains(groupWrites[0], "archivedAt") {
		t.Fatalf("no archivedAt stamp: %s", groupWrites[0])
	}
}

func TestAnArchivedGroupRefusesEdits(t *testing.T) {
	i, _ := newFixture(t)
	for _, call := range []func() error{
		func() error {
			_, err := i.handleGroupUpdate(adminCtx(), map[string]any{"groupId": "g-archived", "name": "X"}, 0)
			return err
		},
		func() error {
			_, err := i.handleGroupArchive(adminCtx(), map[string]any{"groupId": "g-archived"}, 0)
			return err
		},
		func() error {
			_, err := i.handleGroupMemberAdd(adminCtx(), map[string]any{"groupId": "g-archived", "userId": "u-writer"}, 0)
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatal("an archived group admitted an edit")
		} else if RefusalCode(err) != CodeGroupNotActive {
			t.Fatalf("code %q, want %q", RefusalCode(err), CodeGroupNotActive)
		}
	}
	// Removing somebody FROM an archived group is allowed: it is tidying
	// history, and refusing it would strand memberships nobody can clear.
	if _, err := i.handleGroupMemberRemove(adminCtx(), map[string]any{
		"groupId": "g-archived", "userId": "u-writer",
	}, 0); err != nil {
		t.Fatalf("removing from an archived group: want admit, got %v", err)
	}
}

// Whoever suspends somebody takes them out of their groups as well. So a suspended
// person is taken out by whom an active one is, and put in by nobody. The same goes for
// a person whose account was deleted, whose row keeps their role and nothing personal.
func TestASuspendedPersonIsTakenOutOfAGroupByRank(t *testing.T) {
	owner, developer := callerCtx("u-owner", auth.RoleOwner), callerCtx("u-dev", auth.RoleDeveloper)
	for _, tc := range []struct {
		name string
		by   context.Context
		user string
		want string
	}{
		{"a writer, by an admin", adminCtx(), "u-writer", ""},
		{"an admin, by an admin", adminCtx(), "u-admin2", CodeRankNotBelowCaller},
		{"an admin, by a developer", developer, "u-admin2", ""},
		{"a developer, by an admin", adminCtx(), "u-dev", CodeRankNotBelowCaller},
		{"a developer, by the owner", owner, "u-dev", ""},
		{"an owner, by an admin", adminCtx(), "u-boss", CodeRankNotBelowCaller},
		{"an owner, by a developer", developer, "u-boss", CodeRankNotBelowCaller},
		{"an owner, by the owner", owner, "u-boss", CodeRankNotBelowCaller},
		{"somebody whose role is not known, by a developer", developer, "u-lead", CodeRankNotBelowCaller},
		{"somebody whose role is not known, by the owner", owner, "u-lead", ""},
		{"nobody, by the owner", owner, "u-nobody", CodeTargetUserNotFound},
	} {
		for _, state := range []string{"active", "suspended", "deleted"} {
			t.Run(tc.name+", "+state, func(t *testing.T) {
				i, stub := newFixture(t)
				stub.users["u-boss"] = map[string]any{"id": "u-boss", "role": "owner"}
				stub.users["u-lead"] = map[string]any{"id": "u-lead", "role": "support-lead"}
				if person := stub.users[tc.user]; person != nil {
					person["active"], person["primaryEmail"] = state == "active", tc.user+"@example.test"
					if state != "active" {
						person["suspendedAt"] = "2026-05-02T08:00:00Z"
					}
					if state == "deleted" {
						person["primaryEmail"] = ""
					}
				}
				args := map[string]any{"groupId": "g-custom", "userId": tc.user}
				_, err := i.handleGroupMemberRemove(tc.by, args, 0)
				if RefusalCode(err) != tc.want || (err == nil) != (tc.want == "") {
					t.Fatalf("taken out: got %v, want the code %q", err, tc.want)
				}
				if removed := len(stub.writesNamed("writeGroupMembership")); (removed == 1) != (tc.want == "") {
					t.Fatalf("taken out: %d memberships were written", removed)
				}
				if state == "active" {
					return
				}
				if _, err := i.handleGroupMemberAdd(tc.by, args, 0); RefusalCode(err) != CodeTargetUserNotFound {
					t.Fatalf("put in: got %v, want the code %q", err, CodeTargetUserNotFound)
				}
			})
		}
	}
}

// failsToRead is an engine on which one query fails.
type failsToRead struct {
	*stubEngine
	query string
}

func (e failsToRead) Execute(ctx context.Context, query string) (any, error) {
	if strings.HasPrefix(query, "query "+e.query+"(") {
		return nil, errors.New("the connection was lost")
	}
	return e.stubEngine.Execute(ctx, query)
}

// A person who could not be read is not known to stand below anybody. Nobody takes
// them out, and the answer is the failure, not that there is no such person.
func TestAPersonWhoCannotBeReadIsTakenOutOfAGroupByNobody(t *testing.T) {
	_, stub := newFixture(t)
	i := New(failsToRead{stub, "userByIdIncludingInactive"}, func(string, ...any) {})
	for _, by := range []context.Context{adminCtx(), callerCtx("u-owner", auth.RoleOwner)} {
		_, err := i.handleGroupMemberRemove(by, map[string]any{"groupId": "g-custom", "userId": "u-writer"}, 0)
		if err == nil || RefusalCode(err) != "" {
			t.Fatalf("got %v, want the failure itself", err)
		}
	}
	if len(stub.writes) != 0 {
		t.Fatalf("written: %v", stub.writes)
	}
}

func TestEnsureForAccountIsIdempotent(t *testing.T) {
	i, stub := newFixture(t)
	// The account already has its group, so a re-run writes nothing.
	res, err := i.handleGroupEnsureForAccount(SystemActorContext(context.Background()), map[string]any{"accountId": "alpha"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(stub.writesNamed("writeGroup")) != 0 {
		t.Fatal("an account that already has its group was given a second one")
	}
	if len(res) != 1 {
		t.Fatalf("want one result node, got %d", len(res))
	}

	// An account with none gets exactly one.
	stub.accounts["beta"] = map[string]any{"id": "beta", "name": "Beta", "status": StatusActive}
	if _, err := i.handleGroupEnsureForAccount(SystemActorContext(context.Background()), map[string]any{"accountId": "beta"}, 0); err != nil {
		t.Fatal(err)
	}
	writes := stub.writesNamed("writeGroup")
	if len(writes) != 1 {
		t.Fatalf("want one write, got %d", len(writes))
	}
	if !strings.Contains(writes[0], `groupId: "acct-beta"`) {
		t.Fatalf("the group was not written at the derived id: %s", writes[0])
	}
	if !strings.Contains(writes[0], `kind: "account"`) {
		t.Fatalf("the group is not account-kind: %s", writes[0])
	}
	if !strings.Contains(writes[0], `name: "Beta"`) {
		t.Fatalf("the group is not named after its account: %s", writes[0])
	}
}

func TestEnsureForAccountSkipsAnArchivedAccount(t *testing.T) {
	// The cascade archives an account's groups; a backfill that re-created
	// one would undo that on the next boot, forever, with nobody watching.
	i, stub := newFixture(t)
	if _, err := i.handleGroupEnsureForAccount(SystemActorContext(context.Background()), map[string]any{"accountId": "gone"}, 0); err != nil {
		t.Fatal(err)
	}
	if len(stub.writesNamed("writeGroup")) != 0 {
		t.Fatal("an archived account was given a group")
	}
}

func TestArchiveGroupsForAccountTakesBothKinds(t *testing.T) {
	// A CUSTOM group tied to an archived account grants access to a client
	// that is gone. Leaving it active would mean the archive changed what
	// the screens show and not what the people can reach.
	i, stub := newFixture(t)
	stub.accounts["alpha"]["status"] = StatusArchived
	stub.groups["g-made-in-it"] = map[string]any{
		"id": "g-made-in-it", "name": "Board", "kind": KindCustom, "accountId": "v1:accounts:account:alpha", "status": StatusActive,
	}
	stub.members["acct-alpha"] = []any{
		map[string]any{"id": "acct-alpha-u-1", "groupId": "acct-alpha", "userId": "u-1", "status": StatusActive},
	}
	groups, memberships, err := i.ArchiveGroupsForAccount(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if groups != 3 {
		t.Fatalf("archived %d groups, want 3 (the account-kind one AND the custom ones tied to it)", groups)
	}
	if memberships != 1 {
		t.Fatalf("removed %d memberships, want 1", memberships)
	}
}

// The groups of an account end when it has ended: not while it is active, and not for
// an id that names no account.
func TestTheGroupsOfAnAccountThatIsNotArchivedStay(t *testing.T) {
	i, stub := newFixture(t)
	for account, want := range map[string]string{
		"alpha": CodeGroupAccountActive, "v1:accounts:account:alpha": CodeGroupAccountActive,
		"not-there": CodeAccountNotFound, "": CodeAccountNotFound,
	} {
		_, err := i.handleGroupArchiveForAccount(SystemActorContext(context.Background()), map[string]any{"accountId": account}, 0)
		require.Error(t, err, "%q", account)
		require.Equal(t, want, RefusalCode(err), "%q: %v", account, err)
	}
	require.Empty(t, stub.writes)
}

// unasked is an engine that nobody may ask.
type unasked struct{ t *testing.T }

func (e unasked) Execute(_ context.Context, query string) (any, error) {
	e.t.Errorf("the engine is asked: %s", query)
	return nil, errors.New("not to be asked")
}

// The groups of an account begin and end with it, and both are the server's to do.
// Whoever else calls is refused before anything is read, whatever they may do besides,
// and in the same words for every account, so that they learn nothing of one.
func TestTheServerAloneBeginsAndEndsTheGroupsOfAnAccount(t *testing.T) {
	i := New(unasked{t}, func(string, ...any) {})
	for name, call := range map[string]func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error){
		"groupEnsureForAccount":  i.handleGroupEnsureForAccount,
		"groupArchiveForAccount": i.handleGroupArchiveForAccount,
	} {
		t.Run(name, func(t *testing.T) {
			said := map[string]bool{}
			for who, by := range map[string]context.Context{
				"nobody": context.Background(), "a member": memberCtx(), "an admin": adminCtx(),
				"a developer": callerCtx("u-dev", auth.RoleDeveloper), "the owner": callerCtx("u-owner", auth.RoleOwner),
				"the server's name from outside": auth.ContextWithClientOrigin(SystemActorContext(context.Background())),
			} {
				for _, account := range []string{"alpha", "gone", "not-there", ""} {
					_, err := call(by, map[string]any{"accountId": account}, 0)
					require.ErrorContains(t, err, "requires internal origin", "%s, %q", who, account)
					said[err.Error()] = true
				}
			}
			require.Len(t, said, 1, "the refusal differs")
		})
	}
}
