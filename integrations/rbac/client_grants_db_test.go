package rbac

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	componentAuth "github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// GRANTS, AND READING ACCESS, INSIDE A CLIENT ACCOUNT ARE ITS MANAGERS'.
//
// Against the real engine and database, through the builtins as a client calls
// them, because the answer is the engine's own (who is in which client account,
// at which role, read from the rows) and the gate under test is the one place
// that asks it.
//
// THE CAST, built by each case from what it names. The client account comes
// from accessWorld.organization: its owner is a client's own person on the
// cluster role viewer, and its group is acct-<account>. The cluster owner is
// `owner`, who is in no client account unless a case puts him there. A primary
// person comes to be in a client account the one way the engine allows, by the
// account's own owner adding them (accessWorld.place), which records the
// owner's approval on the membership.

// place has the account's own owner add user to the account's group at role,
// through account access management. That records the owner's approval
// (clientApprovedBy), without which a membership does not put a primary
// person in a client account.
func (w *accessWorld) place(account, user, role string) {
	w.t.Helper()
	owner := accessCaller(w.id(account+"-owner"), componentAuth.Role("viewer"))
	state := w.accountAccess(owner, account)
	_, err := w.eng.Execute(owner, fmt.Sprintf(
		`builtin accountAccessUpdate(accountId: %s, revision: %s, operation: "members", userIds: [%s], role: %s)`,
		langparser.QuoteString(account), langparser.QuoteString(fmt.Sprint(state["revision"])),
		langparser.QuoteString(user), langparser.QuoteString(role)))
	if err != nil {
		w.t.Fatalf("the owner of %s placing %s as %s: %v", account, user, role, err)
	}
}

// remove has the account's own owner remove user from the account's group,
// through account access management.
func (w *accessWorld) remove(account, user string) {
	w.t.Helper()
	owner := accessCaller(w.id(account+"-owner"), componentAuth.Role("viewer"))
	state := w.accountAccess(owner, account)
	_, err := w.eng.Execute(owner, fmt.Sprintf(
		`builtin accountAccessUpdate(accountId: %s, revision: %s, operation: "members", userIds: [%s], remove: true)`,
		langparser.QuoteString(account), langparser.QuoteString(fmt.Sprint(state["revision"])), langparser.QuoteString(user)))
	if err != nil {
		w.t.Fatalf("the owner of %s removing %s: %v", account, user, err)
	}
}

// otherReplica boots a second engine over the database accessEngine uses,
// with this package's integration registered on it: another replica, which
// shares nothing with the first but the rows.
func otherReplica(t *testing.T) *memql.MemQLEngine {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	eng, err := memql.New(db)
	if err != nil {
		t.Fatalf("the second replica: %v", err)
	}
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := eng.Init(memorynodes.DefaultRegistry()); err != nil {
		t.Fatalf("the second replica's Init: %v", err)
	}
	if err := eng.RegisterIntegration(New(eng, nil)); err != nil {
		t.Fatalf("the second replica's integration: %v", err)
	}
	return eng
}

// accountAccess is the account's roster as the caller reads it.
func (w *accessWorld) accountAccess(ctx context.Context, account string) map[string]any {
	w.t.Helper()
	res, err := w.eng.Execute(ctx, fmt.Sprintf(`builtin accountAccess(accountId: %s)`, langparser.QuoteString(account)))
	if err != nil {
		w.t.Fatalf("reading the roster of %s: %v", account, err)
	}
	state := memql.MaterializeRows(res)[0]
	if payload, ok := state["payload"].(map[string]any); ok {
		state = payload
	}
	return state
}

// standIn writes a client account the cluster owner owns, as he does one that
// primary staff below him created, and its group, and returns the group's id.
// He is in it as its Owner.
func (w *accessWorld) standIn(account string) string {
	w.t.Helper()
	payload, _ := json.Marshal(map[string]any{"name": account, "ownerUserId": w.person("owner", "owner"), "status": "active", "domainStatus": "unverified"})
	w.exec(fmt.Sprintf(`insert("v1:accounts:account", id=%s, payload=%s)`, langparser.QuoteString(account), payload))
	group := "acct-" + account
	w.group(group, "account", account)
	return group
}

// decide runs one grantSet as the caller: whether it was written, and the
// refusal's code when it was not.
func (w *accessWorld) decide(ctx context.Context, kind, subject, verb, resource, effect string) (bool, string) {
	w.t.Helper()
	res, err := w.eng.Execute(ctx, fmt.Sprintf(
		`builtin grantSet(subjectKind: %s, subjectId: %s, verb: %s, resourceType: %s, effect: %s)`,
		langparser.QuoteString(kind), langparser.QuoteString(subject), langparser.QuoteString(verb),
		langparser.QuoteString(resource), langparser.QuoteString(effect)))
	return w.decision(res, err, "grantSet")
}

// lift runs one grantRevoke as the caller.
func (w *accessWorld) lift(ctx context.Context, grantId string) (bool, string) {
	w.t.Helper()
	res, err := w.eng.Execute(ctx, fmt.Sprintf(`builtin grantRevoke(grantId: %s)`, langparser.QuoteString(grantId)))
	return w.decision(res, err, "grantRevoke")
}

func (w *accessWorld) decision(res *memql.ExecuteResult, err error, name string) (bool, string) {
	w.t.Helper()
	if err != nil {
		w.t.Fatalf("%s: %v", name, err)
	}
	rows := memql.MaterializeRows(res)
	if len(rows) != 1 {
		w.t.Fatalf("%s answered %d rows", name, len(rows))
	}
	ok, _ := rows[0]["ok"].(bool)
	code, _ := rows[0]["code"].(string)
	return ok, code
}

// active reports whether the grant at id is written and in force.
func (w *accessWorld) active(id string) bool {
	w.t.Helper()
	ctx := componentAuth.ContextWithInternalOrigin(
		componentAuth.ContextWithAccess(context.Background(), componentAuth.SystemActor("access-db-fixture")))
	res, err := w.eng.Execute(ctx, fmt.Sprintf(`query grantById(grantId: %s)`, langparser.QuoteString(id)))
	if err != nil {
		w.t.Fatalf("reading grant %s: %v", id, err)
	}
	for _, row := range memql.MaterializeRows(res) {
		payload, _ := row["payload"].(map[string]any)
		if payload == nil {
			payload = row
		}
		if on, _ := payload["active"].(bool); on {
			return true
		}
	}
	return false
}

// holdsForTheCluster is one decision about the CLUSTER for a person, the one
// that decides whether they open an app's door at all: their role, their
// groups as the engine resolves them and the grants on both, with no account
// named. It runs on ContextForPerson, the context effectiveAccessForSubject
// resolves a named person on.
func (w *accessWorld) holdsForTheCluster(userId string, role componentAuth.Role, verb, resource string) bool {
	ctx := w.eng.ContextForPerson(context.Background(), userId, role)
	subject, _ := componentAuth.SubjectFromContext(ctx)
	return componentAuth.CapableFor(ctx, subject, verb, resource)
}

func refusedAs(t *testing.T, what string, ok bool, code, want string) {
	t.Helper()
	if ok || code != want {
		t.Fatalf("%s: ok=%v code=%q, want refused %s", what, ok, code, want)
	}
}

func written(t *testing.T, what string, ok bool, code string) {
	t.Helper()
	if !ok {
		t.Fatalf("%s: refused %q", what, code)
	}
}

func TestAGrantToAClientsGroupNeedsItsManager(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	team := w.id("harbor-team")
	w.group(team, "custom", harbor)
	w.join(group, harbor, w.person("member", "writer"))
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	adm := w.person("adm", "admin")
	w.place(harbor, adm, "member")
	existing := w.grant(group, "read", "app:second", "allow")

	// OUTSIDE HARBOR the cluster owner and a primary developer hold every rule a
	// grant had to pass before, and write nothing on its groups, its own or a
	// custom group tied to it, and lift nothing there either.
	for name, caller := range map[string]context.Context{
		"the cluster owner":   accessCaller(w.id("owner"), componentAuth.RoleOwner),
		"a primary developer": accessCaller(w.person("outsider", "developer"), componentAuth.RoleDeveloper),
	} {
		for _, subject := range []string{group, team} {
			ok, code := w.decide(caller, "group", subject, "read", "app:first", "deny")
			refusedAs(t, name+" granting on "+subject, ok, code, "grant_client_not_managed")
			if w.active(componentAuth.GrantRowID("group", subject, "read", "app:first")) {
				t.Fatalf("%s's refused grant on %s was written", name, subject)
			}
		}
		ok, code := w.lift(caller, existing)
		refusedAs(t, name+" revoking on harbor's group", ok, code, "grant_client_not_managed")
		if !w.active(existing) {
			t.Fatalf("%s's refused revoke lifted the grant", name)
		}
	}

	// A place below Admin is in the account and is not one of its managers.
	ok, code := w.decide(accessCaller(adm, componentAuth.RoleAdmin), "group", team, "read", "app:first", "allow")
	refusedAs(t, "a primary admin harbor made a Member", ok, code, "grant_client_not_managed")

	// HARBOR'S MANAGER: a primary developer its owner made a Developer.
	asLead := accessCaller(lead, componentAuth.RoleDeveloper)
	ok, code = w.decide(asLead, "group", group, "read", "app:first", "deny")
	written(t, "harbor's Developer granting on its group", ok, code)
	ok, code = w.decide(asLead, "group", team, "read", "app:first", "allow")
	written(t, "harbor's Developer granting on a custom group of harbor", ok, code)
	ok, code = w.lift(asLead, existing)
	written(t, "harbor's Developer revoking on its group", ok, code)
	if w.active(existing) {
		t.Fatal("the manager's revoke left the grant in force")
	}

	// THE ACCOUNT'S OWN OWNER: the cluster owner standing in for an account
	// he owns writes and lifts there, as its owner.
	generalLedger := w.id("generalledger")
	generalLedgerGroup := w.standIn(generalLedger)
	owner := accessCaller(w.id("owner"), componentAuth.RoleOwner)
	ok, code = w.decide(owner, "group", generalLedgerGroup, "read", "app:first", "deny")
	written(t, "the cluster owner granting on the group of an account he owns", ok, code)
	ok, code = w.lift(owner, componentAuth.GrantRowID("group", generalLedgerGroup, "read", "app:first"))
	written(t, "the cluster owner revoking on the group of an account he owns", ok, code)
}

// statementThatFails fails one statement of the call it is on, the at-th, and counts them.
type statementThatFails struct{ at, seen atomic.Int64 }

type statementThatFailsKey struct{}

func (*statementThatFails) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	s, _ := ctx.Value(statementThatFailsKey{}).(*statementThatFails)
	if s == nil || s.seen.Add(1) != s.at.Load() {
		return ctx
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	return gone
}

func (*statementThatFails) AfterQuery(context.Context, *bun.QueryEvent) {}

// AN ACCOUNT'S MANAGER IS NEVER TOLD THAT THEY ARE NONE, whichever read behind a call of theirs
// fails: one that says who manages the account ends the call, and they are told to try again.
func TestAnAccountsManagerIsNotTakenForAnybodyElseWhileAReadFails(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "viewer")
	w.join(group, harbor, member)
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	accessEngineState.db.AddQueryHook(&statementThatFails{})
	asLead := accessCaller(lead, componentAuth.RoleDeveloper)

	itsGroup := `subjectKind: "group", subjectId: ` + langparser.QuoteString(group)
	itsPerson := `subjectKind: "user", subjectId: ` + langparser.QuoteString(member)
	const denied = `, verb: "read", resourceType: "app:first", effect: "deny")`
	for name, call := range map[string]string{
		"a grant to its group":            `builtin grantSet(` + itsGroup + denied,
		"a grant to one of its people":    `builtin grantSet(` + itsPerson + denied,
		"taking a grant from its group":   `builtin grantRevoke(grantId: ` + langparser.QuoteString(componentAuth.GrantRowID("group", group, "read", "app:second")) + `)`,
		"what its group can open":         `builtin effectiveAccessForSubject(` + itsGroup + `)`,
		"what one of its people can open": `builtin effectiveAccessForSubject(` + itsPerson + `)`,
	} {
		t.Run(name, func(t *testing.T) {
			run := func(at int64) (said string, statements int64) {
				t.Helper()
				w.grant(group, "read", "app:second", "allow")
				failing := &statementThatFails{}
				failing.at.Store(at)
				res, err := w.eng.Execute(context.WithValue(asLead, statementThatFailsKey{}, failing), call)
				if err != nil {
					return err.Error(), failing.seen.Load()
				}
				answer, _ := json.Marshal(memql.MaterializeRows(res))
				return string(answer), failing.seen.Load()
			}
			whole, statements := run(0)
			if strings.Contains(whole, `"ok":false`) || !strings.HasPrefix(whole, "[") {
				t.Fatalf("where everything can be read: %s", whole)
			}
			waits := 0
			for at := int64(1); at <= statements; at++ {
				said, _ := run(at)
				if strings.Contains(said, codeGrantClientNotManaged) || strings.Contains(said, codeAccessCallerNotPermitted) {
					t.Errorf("statement %d of %d failed: %s", at, statements, said)
				}
				if strings.Contains(said, codeAccessUnavailable+": who manages the ") && strings.Contains(said, "try again: ") {
					waits++
				}
			}
			if waits == 0 {
				t.Errorf("no statement of %d that fails leaves it open who manages the account, so nothing is tried here", statements)
			}
		})
	}
}

func TestAGrantToAClientsPersonNeedsTheirManager(t *testing.T) {
	w := newAccessWorld(t)
	harbor, generalLedger := w.id("harbor"), w.id("generalledger")
	w.installCatalog(harbor)
	harborGroup, generalLedgerGroup := w.organization(harbor), w.organization(generalLedger)
	member := w.person("member", "writer")
	w.join(harborGroup, harbor, member)
	both := w.person("both", "writer")
	w.join(harborGroup, harbor, both)
	w.join(generalLedgerGroup, generalLedger, both)
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	existing := w.grantTo(componentAuth.SubjectKindUser, member, "read", "app:second", "deny")

	for name, caller := range map[string]context.Context{
		"the cluster owner":   accessCaller(w.id("owner"), componentAuth.RoleOwner),
		"a primary developer": accessCaller(w.person("outsider", "developer"), componentAuth.RoleDeveloper),
	} {
		ok, code := w.decide(caller, "user", member, "read", "app:first", "deny")
		refusedAs(t, name+" granting to harbor's member", ok, code, "grant_client_not_managed")
		ok, code = w.lift(caller, existing)
		refusedAs(t, name+" lifting harbor's member's deny", ok, code, "grant_client_not_managed")
		if !w.active(existing) {
			t.Fatalf("%s's refused revoke lifted the deny", name)
		}
	}

	asLead := accessCaller(lead, componentAuth.RoleDeveloper)
	ok, code := w.decide(asLead, "user", member, "read", "app:first", "deny")
	written(t, "harbor's Developer granting to harbor's member", ok, code)
	ok, code = w.lift(asLead, existing)
	written(t, "harbor's Developer lifting harbor's member's deny", ok, code)

	// A person in two client accounts is managed only by somebody who manages
	// both: a grant follows the person into each.
	ok, code = w.decide(asLead, "user", both, "read", "app:first", "deny")
	refusedAs(t, "harbor's Developer granting to a person who is also generalLedger's", ok, code, "grant_client_not_managed")
}

// A person of a client account is suspended. What they were given is still that account's
// managers' to take back, and nobody gives them anything until they are let in again.
func TestAGrantOfAClientsSuspendedPersonIsTakenBackByTheirManager(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "writer")
	w.join(group, harbor, member)
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	existing := w.grantTo(componentAuth.SubjectKindUser, member, "read", "app:second", "allow")
	w.exec(fmt.Sprintf(`mutation updateUser(userId: %s, payload: {active: false, suspendedAt: "2026-05-02T08:00:00Z", suspendedReason: "left"})`, langparser.QuoteString(member)))

	asLead := accessCaller(lead, componentAuth.RoleDeveloper)
	for name, caller := range map[string]context.Context{
		"the cluster owner":   accessCaller(w.id("owner"), componentAuth.RoleOwner),
		"a primary developer": accessCaller(w.person("outsider", "developer"), componentAuth.RoleDeveloper),
	} {
		ok, code := w.lift(caller, existing)
		refusedAs(t, name+" lifting what harbor's suspended member was given", ok, code, "grant_client_not_managed")
		if !w.active(existing) {
			t.Fatalf("%s's refused revoke lifted the grant", name)
		}
	}
	ok, code := w.decide(asLead, "user", member, "read", "app:first", "allow")
	refusedAs(t, "harbor's Developer granting to harbor's suspended member", ok, code, codeGrantUnknownSubject)
	ok, code = w.lift(asLead, existing)
	written(t, "harbor's Developer lifting what harbor's suspended member was given", ok, code)
	if w.active(existing) {
		t.Fatal("the manager's revoke left the grant in force")
	}
}

// A role is held by everybody who has it when they come in next, somebody whose suspension can
// be lifted among them. A deleted account keeps no role from being retired.
func TestARoleIsHeldByWhoeverMayComeBackToIt(t *testing.T) {
	w := newAccessWorld(t)
	w.installCatalog(w.id("harbor"))
	role := w.id("lead")
	inactive := func(name, state string) {
		w.exec(fmt.Sprintf(`mutation updateUser(userId: %s, payload: %s)`, langparser.QuoteString(w.person(name, role)), state))
	}
	w.person("active", role)
	w.person("other", "writer")
	inactive("suspended", `{active: false, suspendedAt: "2026-05-02T08:00:00Z"}`)
	inactive("deleted", `{active: false, suspendedAt: "2026-05-02T08:00:00Z", primaryEmail: ""}`)
	inactive("inactive", `{active: false}`)

	holders, err := New(w.eng, func() *bun.DB { return accessEngineState.db }).holdersOf(context.Background(), role)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"v1:identity:user:" + w.id("active"), "v1:identity:user:" + w.id("suspended")}
	if slices.Sort(holders); !slices.Equal(holders, want) {
		t.Fatalf("the role is held by %v, want %v", holders, want)
	}
}

// THE SAME ANSWER ON EVERY REPLICA. Who manages a client account is read from
// rows on each request (memql.MayManageClientAccount, MayManageClientPerson),
// never from memory one node holds: a primary developer the account places on
// one replica grants into it and reads its people on another, and once the
// account removes him on the first, the other refuses him both at his next
// request. Nothing tells the second engine about either change.
func TestAPlaceGivenOrTakenOnOneReplicaDecidesGrantsOnAnother(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "writer")
	w.join(group, harbor, member)
	lead := w.person("lead", "developer")
	asLead := accessCaller(lead, componentAuth.RoleDeveloper)
	other := &accessWorld{t: t, eng: otherReplica(t), suffix: w.suffix}

	ok, code := other.decide(asLead, "group", group, "read", "app:first", "deny")
	refusedAs(t, "a primary developer harbor has not placed", ok, code, "grant_client_not_managed")

	w.place(harbor, lead, "developer")
	ok, code = other.decide(asLead, "group", group, "read", "app:first", "deny")
	written(t, "placed as harbor's Developer on one replica, granting on the other", ok, code)
	if _, err := readAccess(t, other.eng, asLead, "user", member); err != nil {
		t.Fatalf("placed as harbor's Developer on one replica, reading harbor's member on the other: %v", err)
	}

	w.remove(harbor, lead)
	ok, code = other.decide(asLead, "group", group, "read", "app:first", "allow")
	refusedAs(t, "removed from harbor on one replica, granting on the other", ok, code, "grant_client_not_managed")
	if _, err := readAccess(t, other.eng, asLead, "user", member); err == nil || !strings.Contains(err.Error(), "access_caller_not_permitted") {
		t.Fatalf("removed from harbor on one replica, reading harbor's member on the other: err = %v, want access_caller_not_permitted", err)
	}
}

// THE RULED QUESTION, decided for the owner: may a client account's own
// manager write a grant on their group that would bind a primary person of
// higher rank in it? No. The manager test is asked in addition to the
// writer's rank check, never in its place, and the rank check counts every
// active member of the group, primary staff included. So a group ranks as its
// highest-ranked member here too: a primary admin harbor made an Admin
// manages harbor, and writes nothing on a group that holds a primary
// developer, while that group's grants still bind the developer in decisions
// about harbor.
func TestAClientsManagerCannotGrantOverAPrimaryPersonWhoOutranksThem(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "writer")
	w.join(group, harbor, member)
	dev := w.person("dev", "developer")
	w.place(harbor, dev, "member")
	adm := w.person("adm", "admin")
	w.place(harbor, adm, "admin")
	asAdm := accessCaller(adm, componentAuth.RoleAdmin)

	ok, code := w.decide(asAdm, "group", group, "read", "app:first", "deny")
	refusedAs(t, "harbor's Admin granting on a group a primary developer is in", ok, code, codeGrantSubjectOutranksCaller)
	ok, code = w.decide(asAdm, "user", dev, "read", "app:first", "deny")
	refusedAs(t, "harbor's Admin granting to the primary developer", ok, code, codeGrantSubjectOutranksCaller)

	// The manager test passes for them: where nobody outranks them, their
	// grants into harbor are written.
	team := w.id("harbor-team")
	w.group(team, "custom", harbor)
	w.join(team, harbor, member)
	ok, code = w.decide(asAdm, "group", team, "read", "app:first", "deny")
	written(t, "harbor's Admin granting on a group of harbor's own people", ok, code)
	ok, code = w.decide(asAdm, "user", member, "read", "app:first", "deny")
	written(t, "harbor's Admin granting to harbor's member", ok, code)
}

// WHOM A GRANT ON A CLIENT'S GROUP BINDS IS UNCHANGED
// (component/auth/grant_resolver.go). Rule 5 lets the account's manager write
// it; it does not change who it reaches. In a decision about the cluster the
// client's group binds the client's own member and leaves the primary people
// in it out, a deny and an allow alike; in a decision about the account it
// binds them all.
func TestAGrantOnAClientsGroupStillDoesNotBindThePrimaryPeopleInIt(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "writer")
	w.join(group, harbor, member)
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	dev := w.person("dev", "developer")
	w.place(harbor, dev, "member")
	adm := w.person("adm", "admin")
	w.place(harbor, adm, "member")
	asLead := accessCaller(lead, componentAuth.RoleDeveloper)

	// Preconditions: both hold the app, and neither the admin's role nor the
	// member's holds the reviews part.
	if !w.holdsForTheCluster(member, componentAuth.RoleWriter, "read", "app:first") ||
		!w.holdsForTheCluster(dev, componentAuth.RoleDeveloper, "read", "app:first") {
		t.Fatal("precondition: the member and the developer open the app by role")
	}
	if w.holdsForTheCluster(adm, componentAuth.RoleAdmin, "execute", "app:first/reviews") ||
		w.holdsForTheCluster(member, componentAuth.RoleWriter, "execute", "app:first/reviews") {
		t.Fatal("precondition: neither the admin's role nor the member's holds the reviews part")
	}

	// THE MANAGER WRITES THE DENY, although a primary developer is in the
	// group. It bars harbor's own member and not the developer.
	ok, code := w.decide(asLead, "group", group, "read", "app:first", "deny")
	written(t, "harbor's manager denying the app on its group", ok, code)
	if w.holdsForTheCluster(member, componentAuth.RoleWriter, "read", "app:first") {
		t.Fatal("the deny on harbor's group did not bar harbor's own member")
	}
	if !w.holdsForTheCluster(dev, componentAuth.RoleDeveloper, "read", "app:first") {
		t.Fatal("the deny on harbor's group barred a primary developer from the app on the whole cluster")
	}
	// Inside harbor it binds him, as it binds harbor's own people, and the read
	// an operator decides access from shows it: the cluster owner, who sees a
	// client's people, reads it about him.
	rows, err := readAccess(t, w.eng, accessCaller(w.id("owner"), componentAuth.RoleOwner), "user", dev)
	if err != nil {
		t.Fatalf("the cluster owner reading the developer: %v", err)
	}
	expectAccess(t, rows, harbor, "read", "app:first", false, "group", group)

	// AN ALLOW THERE gives a primary admin in the group nothing their role
	// lacks, and gives it to harbor's own member.
	ok, code = w.decide(asLead, "group", group, "execute", "app:first/reviews", "allow")
	written(t, "harbor's manager allowing the reviews part on its group", ok, code)
	if w.holdsForTheCluster(adm, componentAuth.RoleAdmin, "execute", "app:first/reviews") {
		t.Fatal("an allow on harbor's group gave a primary admin a part their role does not hold")
	}
	if !w.holdsForTheCluster(member, componentAuth.RoleWriter, "execute", "app:first/reviews") {
		t.Fatal("the allow on harbor's group did not reach harbor's own member")
	}
}

func TestGrantsToPrimaryPeopleAndUntiedGroupsAreAsBefore(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	w.organization(harbor)
	adm := w.person("adm", "admin")
	w.place(harbor, adm, "admin")
	loner := w.person("loner", "writer")
	untied := w.id("untied")
	w.group(untied, "custom", "")
	w.join(untied, "", loner)
	ours := w.id("ours")
	w.group(ours, "custom", "self")
	w.join(ours, "self", loner)
	// A primary developer in no client account at all.
	outsider := accessCaller(w.person("outsider", "developer"), componentAuth.RoleDeveloper)

	for _, tc := range []struct{ what, kind, subject string }{
		{"a group of no account", "group", untied},
		{"a group of the primary account", "group", ours},
		// Primary staff are not a client's people, whichever client accounts
		// they are in.
		{"a primary admin a client account placed", "user", adm},
		{"a person in no client account", "user", loner},
	} {
		ok, code := w.decide(outsider, tc.kind, tc.subject, "read", "app:first", "deny")
		written(t, tc.what, ok, code)
		ok, code = w.lift(outsider, componentAuth.GrantRowID(tc.kind, tc.subject, "read", "app:first"))
		written(t, tc.what+", revoked", ok, code)
	}
	// And the rules before the new one still answer first.
	ok, code := w.decide(outsider, "user", w.id("owner"), "read", "app:first", "deny")
	refusedAs(t, "the owner, by a developer", ok, code, codeGrantSubjectOutranksCaller)
}

func TestReadingAClientsAccessNeedsAManagerOrTheClusterOwner(t *testing.T) {
	w := newAccessWorld(t)
	harbor := w.id("harbor")
	w.installCatalog(harbor)
	group := w.organization(harbor)
	member := w.person("member", "writer")
	w.join(group, harbor, member)
	w.grant(group, "read", "app:settings/language", "allow")
	lead := w.person("lead", "developer")
	w.place(harbor, lead, "developer")
	low := w.person("low", "admin")
	w.place(harbor, low, "member")
	adm := w.person("adm", "admin")
	w.place(harbor, adm, "admin")
	untied := w.id("untied")
	w.group(untied, "custom", "")
	w.grant(untied, "read", "app:third", "allow")
	outsider := accessCaller(w.person("outsider", "developer"), componentAuth.RoleDeveloper)

	refused := func(t *testing.T, who string, ctx context.Context, kind, subject string) {
		t.Helper()
		rows, err := readAccess(t, w.eng, ctx, kind, subject)
		if err == nil || !strings.Contains(err.Error(), "access_caller_not_permitted") {
			t.Fatalf("%s reading %s %s: err = %v, want access_caller_not_permitted", who, kind, subject, err)
		}
		if len(rows) != 0 {
			t.Fatalf("a refusal answered %d rows", len(rows))
		}
	}
	answered := func(t *testing.T, who string, ctx context.Context, kind, subject string) map[string]accessAnswer {
		t.Helper()
		rows, err := readAccess(t, w.eng, ctx, kind, subject)
		if err != nil || len(rows) == 0 {
			t.Fatalf("%s reading %s %s: rows=%d err=%v, want the answer", who, kind, subject, len(rows), err)
		}
		return rows
	}

	// A primary developer outside harbor reads neither its member nor its group.
	refused(t, "a primary developer outside harbor", outsider, "user", member)
	refused(t, "a primary developer outside harbor", outsider, "group", group)
	// Nor does somebody harbor placed below Admin.
	refused(t, "a primary admin harbor made a Member", accessCaller(low, componentAuth.RoleAdmin), "user", member)
	refused(t, "a primary admin harbor made a Member", accessCaller(low, componentAuth.RoleAdmin), "group", group)

	// The cluster owner sees a client account's people, in it or not, and the
	// answers are the engine's own.
	owner := accessCaller(w.id("owner"), componentAuth.RoleOwner)
	expectAccess(t, answered(t, "the cluster owner", owner, "user", member), "", "read", "app:settings/language", true, "group", group)
	expectAccess(t, answered(t, "the cluster owner", owner, "group", group), harbor, "read", "app:settings/language", true, "group", group)
	// So do harbor's managers.
	for who, ctx := range map[string]context.Context{
		"harbor's Developer": accessCaller(lead, componentAuth.RoleDeveloper),
		"harbor's Admin":     accessCaller(adm, componentAuth.RoleAdmin),
	} {
		answered(t, who, ctx, "user", member)
		answered(t, who, ctx, "group", group)
	}

	// As before for everybody else: primary staff a client account placed are
	// not its people, and a group of no account is nobody's.
	answered(t, "a primary developer outside harbor", outsider, "user", adm)
	answered(t, "a primary developer outside harbor", outsider, "group", untied)
}
