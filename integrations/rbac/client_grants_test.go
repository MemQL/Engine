package rbac

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// A GRANT OR A READ THAT REACHES INTO A CLIENT ACCOUNT ASKS THE ENGINE WHO
// MANAGES IT.
//
// No database here. The engine's answers (memql.MayManageClientAccount,
// MayManageClientPerson, MayManageOrganizationPerson and SeparateOrganizationOwner) are the
// double's, so what these cases hold is the guard's side: it asks them for the
// subjects that belong to an account and for no other, after the four rules and
// never in place of one, and a node that cannot answer opens nothing.
// client_grants_db_test.go and organization_grants_db_test.go hold the same rules
// against the engine's own answers.

// clientAnswers is the recording engine with the engine's answers about a
// client account's managers. Every subject the plain recording engine knows
// is in no client account, so by default the caller manages all of them, which
// keeps the governance cases in grants_test.go about the rule they name.
type clientAnswers struct {
	*recordingEngine
	// groupAccounts is the account a group of the recording engine is tied to,
	// in the spelling a row would carry it. A group it does not name is tied
	// to none.
	groupAccounts map[string]string
	// notManaged is the client accounts, bare, the caller is not a manager of;
	// notManagedPeople the people, bare, the caller does not manage.
	notManaged       map[string]bool
	notManagedPeople map[string]bool
	// personErr is what MayManageClientPerson answers when the rows behind it
	// could not be read.
	personErr error
	// accountErr is a read behind MayManageClientAccount that failed. The
	// engine's answer has no place for it, so it is noted.
	accountErr error
	// organizationOwner is who owns the organization apart from the instance, bare, "" for
	// nobody; notManagedInOrganization the people, bare, whom the caller does not decide about
	// there; organizationErr a read behind either answer that failed.
	organizationOwner        string
	notManagedInOrganization map[string]bool
	organizationErr          error
	// onlyLooks is a caller who only looks in the organization and holds no
	// right to give there; placeErr a read behind that answer which failed.
	onlyLooks bool
	placeErr  error
	// asked records every question, as "account:<id>", "person:<id>", or "organization
	// person:<id>".
	asked []string
}

func (e *clientAnswers) Execute(ctx context.Context, q string) (*memql.ExecuteResult, error) {
	res, err := e.recordingEngine.Execute(ctx, q)
	if err != nil || res == nil || res.Bundle == nil || !strings.HasPrefix(q, "query groupById") {
		return res, err
	}
	if account := e.groupAccounts[bareTestId(quotedArg(q, "groupId"))]; account != "" {
		for _, n := range res.Bundle.Nodes {
			if n.Payload != nil {
				n.Payload.Fields["accountId"] = structpb.NewStringValue(account)
			}
		}
	}
	return res, nil
}

func (e *clientAnswers) MayManageClientAccount(ctx context.Context, accountID string) bool {
	e.asked = append(e.asked, "account:"+accountID)
	componentAuth.NoteReadFailure(ctx, e.accountErr)
	return !e.notManaged[accountID]
}

func (e *clientAnswers) MayManageClientPerson(_ context.Context, targetUserID string) (bool, error) {
	e.asked = append(e.asked, "person:"+bareTestId(targetUserID))
	if e.personErr != nil {
		return false, e.personErr
	}
	return !e.notManagedPeople[bareTestId(targetUserID)], nil
}

func (e *clientAnswers) MayManageOrganizationPerson(_ context.Context, userID string) (bool, error) {
	e.asked = append(e.asked, "organization person:"+bareTestId(userID))
	if e.organizationErr != nil {
		return false, e.organizationErr
	}
	return !e.notManagedInOrganization[bareTestId(userID)], nil
}

func (e *clientAnswers) SeparateOrganizationOwner(context.Context) (string, error) {
	return e.organizationOwner, e.organizationErr
}

func (e *clientAnswers) MayGiveByName(ctx context.Context, _, _ string) bool {
	componentAuth.NoteReadFailure(ctx, e.placeErr)
	return !e.onlyLooks
}

// answersOf is the double grantsEngine installed.
func answersOf(t *testing.T, i *Integration) *clientAnswers {
	t.Helper()
	answers, ok := i.engine.(*clientAnswers)
	if !ok {
		t.Fatalf("the integration's engine is %T, not the double grantsEngine installs", i.engine)
	}
	return answers
}

var errManagersUnreadable = errors.New("the rows saying who manages them could not be read")

func TestAGrantIntoAClientAccountAsksWhoManagesIt(t *testing.T) {
	const app = "app:first"
	for _, tc := range []struct {
		name  string
		setup func(*clientAnswers)
		args  map[string]any
		ok    bool
		code  string
		asked []string
	}{
		{
			name: "a person the caller manages", args: setArgs("user", "member", "read", app, "allow"),
			ok: true, asked: []string{"person:member", "organization person:member"},
		},
		{
			name:  "a person the caller does not decide about in the organization",
			setup: func(e *clientAnswers) { e.notManagedInOrganization = map[string]bool{"member": true} },
			args:  setArgs("user", "v1:identity:user:member", "read", app, "allow"),
			code:  "grant_client_not_managed", asked: []string{"person:member", "organization person:member"},
		},
		{
			name:  "a person the caller does not manage",
			setup: func(e *clientAnswers) { e.notManagedPeople = map[string]bool{"member": true} },
			args:  setArgs("user", "v1:identity:user:member", "read", app, "deny"),
			code:  "grant_client_not_managed", asked: []string{"person:member"},
		},
		{
			name:  "a group of a client account the caller manages",
			setup: func(e *clientAnswers) { e.groupAccounts = map[string]string{"support": "harbor"} },
			args:  setArgs("group", "support", "read", app, "allow"),
			ok:    true, asked: []string{"account:harbor"},
		},
		{
			name: "a group of a client account the caller does not manage, the account stored canonical",
			setup: func(e *clientAnswers) {
				e.groupAccounts = map[string]string{"support": "v1:accounts:account:harbor"}
				e.notManaged = map[string]bool{"harbor": true}
			},
			args: setArgs("group", "support", "read", app, "deny"),
			code: "grant_client_not_managed", asked: []string{"account:harbor"},
		},
		{
			name:  "a group of no account asks nothing",
			setup: func(e *clientAnswers) { e.notManaged = map[string]bool{"harbor": true} },
			args:  setArgs("group", "support", "read", app, "allow"),
			ok:    true,
		},
		{
			name:  "a group of the primary account that the caller manages",
			setup: func(e *clientAnswers) { e.groupAccounts = map[string]string{"support": "self"} },
			args:  setArgs("group", "support", "read", app, "allow"),
			ok:    true, asked: []string{"account:self"},
		},
		{
			name: "a group of the primary account that the caller does not manage",
			setup: func(e *clientAnswers) {
				e.groupAccounts = map[string]string{"support": "self"}
				e.notManaged = map[string]bool{"self": true}
			},
			args: setArgs("group", "support", "read", app, "allow"),
			code: "grant_client_not_managed", asked: []string{"account:self"},
		},
		{
			name:  "a deny on a group that the organization's owner is not in",
			setup: func(e *clientAnswers) { e.organizationOwner = "dev" },
			args:  setArgs("group", "support", "read", app, "deny"),
			ok:    true,
		},
		{
			name: "a deny on a group that they are in, by whoever decides about them",
			setup: func(e *clientAnswers) {
				e.organizationOwner = "member"
			},
			args: setArgs("group", "support", "read", app, "deny"),
			ok:   true, asked: []string{"organization person:member"},
		},
		{
			name: "a deny on a group that they are in, by anybody else",
			setup: func(e *clientAnswers) {
				e.organizationOwner, e.notManagedInOrganization = "member", map[string]bool{"member": true}
			},
			args: setArgs("group", "support", "read", app, "deny"),
			code: "grant_client_not_managed", asked: []string{"organization person:member"},
		},
		{
			name: "a right for a group that they are in",
			setup: func(e *clientAnswers) {
				e.organizationOwner, e.notManagedInOrganization = "member", map[string]bool{"member": true}
			},
			args: setArgs("group", "support", "read", app, "allow"),
			ok:   true,
		},
		{
			// AFTER THE FOUR RULES: the rank rule answers first and the
			// engine is not asked, so the manager test is never asked in
			// place of it.
			name:  "a subject who outranks the caller is refused by rank, not asked about",
			setup: func(e *clientAnswers) { e.notManagedPeople = map[string]bool{"dev": true} },
			args:  setArgs("user", "dev", "read", app, "allow"),
			code:  codeGrantSubjectOutranksCaller,
		},
		{
			name: "a group that outranks the caller is refused by rank, not asked about",
			setup: func(e *clientAnswers) {
				e.groupAccounts = map[string]string{"board": "harbor"}
				e.notManaged = map[string]bool{"harbor": true}
			},
			args: setArgs("group", "board", "read", app, "deny"),
			code: codeGrantSubjectOutranksCaller,
		},
		{
			name:  "yourself is refused as yourself, not asked about",
			setup: func(e *clientAnswers) { e.notManagedPeople = map[string]bool{"caller": true} },
			args:  setArgs("user", "caller", "read", app, "allow"),
			code:  codeGrantSelf,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, eng := grantsEngine(t)
			answers := answersOf(t, i)
			if tc.setup != nil {
				tc.setup(answers)
			}
			ok, code, _ := setDecision(t, i, asRole("admin"), tc.args)
			if ok != tc.ok || code != tc.code {
				t.Fatalf("ok=%v code=%q, want ok=%v code=%q", ok, code, tc.ok, tc.code)
			}
			if got := strings.Join(answers.asked, ","); got != strings.Join(tc.asked, ",") {
				t.Fatalf("the engine was asked [%s], want [%s]", got, strings.Join(tc.asked, ","))
			}
			if !tc.ok && eng.wrote("mutation writeGrant") {
				t.Fatal("a refused set wrote a grant")
			}
		})
	}
}

// NOBODY HAS FOUND OUT THAT THE CALLER IS NO MANAGER while a read behind that fails, and
// refusing them as "not a manager" would send them to the account's owner for a database that
// blinked. They are told to try again, as while a right of their own cannot be read, and
// nothing is written. That they manage the account stands, whatever else could not be read.
func TestAGrantIntoAClientAccountWaitsWhileItsManagersCannotBeRead(t *testing.T) {
	const app = "app:first"
	for _, subject := range []struct{ kind, id, account string }{
		{"user", "member", ""}, {"group", "support", "harbor"}, {"group", "support", "self"},
	} {
		for name, call := range map[string]func(*Integration, context.Context) ([]memorynodes.MemoryNode, error){
			"grantSet": func(i *Integration, ctx context.Context) ([]memorynodes.MemoryNode, error) {
				return i.handleGrantSet(ctx, setArgs(subject.kind, subject.id, "read", app, "allow"), 0)
			},
			"grantRevoke": func(i *Integration, ctx context.Context) ([]memorynodes.MemoryNode, error) {
				return i.handleGrantRevoke(ctx, map[string]any{"grantId": "of-theirs"}, 0)
			},
		} {
			name += " for a " + subject.kind + " of the account " + strconv.Quote(subject.account)
			ask := func(t *testing.T, answers clientAnswers, asked string) (*recordingEngine, []memorynodes.MemoryNode, error, error) {
				t.Helper()
				i, eng := grantsEngine(t)
				eng.grant = &testGrant{id: "of-theirs", kind: subject.kind, subject: subject.id, verb: "read", resource: app, effect: "deny", active: true}
				answers.recordingEngine, answers.groupAccounts = eng, map[string]string{"support": subject.account}
				i.engine = &answers
				asking, failures := componentAuth.ContextHearingReadFailures(asRole("admin"))
				nodes, err := call(i, asking)
				if got := strings.Join(answers.asked, ","); got != asked {
					t.Errorf("the engine was asked [%s], want [%s]", got, asked)
				}
				return eng, nodes, err, failures.Err()
			}
			first, all := "account:"+subject.account, "account:"+subject.account
			if subject.kind == "user" {
				first, all = "person:member", "person:member,organization person:member"
			}
			t.Run(name, func(t *testing.T) {
				eng, nodes, err, heard := ask(t, clientAnswers{
					notManaged: map[string]bool{subject.account: true}, accountErr: errRightsUnreadable, personErr: errRightsUnreadable}, first)
				toldToTryAgain(t, nodes, err)
				if eng.wrote("mutation") {
					t.Fatalf("written: %v", eng.statementsWith("mutation"))
				}
				if subject.kind == "group" && !errors.Is(heard, errRightsUnreadable) {
					t.Errorf("whoever listens to the call heard %v, want the read that failed", heard)
				}
			})
			if subject.kind == "user" {
				t.Run(name+", in the organization", func(t *testing.T) {
					eng, nodes, err, _ := ask(t, clientAnswers{organizationErr: errRightsUnreadable}, all)
					toldToTryAgain(t, nodes, err)
					if eng.wrote("mutation") {
						t.Fatalf("written: %v", eng.statementsWith("mutation"))
					}
				})
			}
			t.Run(name+" that they manage", func(t *testing.T) {
				eng, nodes, err, _ := ask(t, clientAnswers{accountErr: errRightsUnreadable}, all)
				if ok, code := readDecision(t, nodes, err); !ok || !eng.wrote("mutation") {
					t.Fatalf("ok=%v code=%q, written %v; want it done", ok, code, eng.statementsWith("mutation"))
				}
			})
		}
	}
}

// A DENY ON A GROUP WAITS TOO while it cannot be read who owns the organization, whether they
// are in it, or whether whoever asks decides about them. Taking one back does not ask.
func TestADenyOnAGroupWaitsWhileItCannotBeReadWhetherItBindsTheOrganizationsOwner(t *testing.T) {
	i, eng := grantsEngine(t)
	unread := answersOf(t, i)
	unread.organizationErr = errRightsUnreadable
	for _, engine := range []roleEngine{&failsAtARead{&clientAnswers{recordingEngine: eng, organizationOwner: "self-owner"}, "query membersOfGroup", 1}, unread} {
		i.engine = engine
		nodes, err := i.handleGrantSet(asRole("admin"), setArgs("group", "support", "read", "app:first", "deny"), 0)
		toldToTryAgain(t, nodes, err)
		if eng.wrote("mutation") {
			t.Fatalf("written: %v", eng.statementsWith("mutation"))
		}
	}
	eng.grant = &testGrant{id: componentAuth.GrantRowID("group", "support", "read", "app:first"), kind: "group", subject: "support",
		verb: "read", resource: "app:first", effect: "deny", active: true}
	if ok, code, _ := revokeDecision(t, i, asRole("admin"), map[string]any{"grantId": eng.grant.id}); !ok {
		t.Fatalf("taken back: code=%q", code)
	}
}

// NOBODY HAS FOUND OUT THAT THERE IS NO SUCH PERSON OR GROUP while their rows cannot be read.
// Whoever decides about them is told to try again, and nothing is written.
func TestAGrantWaitsWhileWhomItIsForCannotBeRead(t *testing.T) {
	for name, tc := range map[string]struct {
		kind, subject, query string
		answered             int
	}{
		"the person":            {"user", "member", "query userByIdIncludingInactive", 0},
		"the group":             {"group", "support", "query groupById", 0},
		"who is in the group":   {"group", "support", "query membersOfGroup", 0},
		"somebody in the group": {"group", "support", "query userByIdIncludingInactive", 1},
		"whose the group is":    {"group", "support", "query groupById", 1},
	} {
		t.Run(name, func(t *testing.T) {
			i, eng := grantsEngine(t)
			eng.grant = &testGrant{id: "of-theirs", kind: tc.kind, subject: tc.subject, verb: "read", resource: "app:first", effect: "deny", active: true}
			fails := func() { i.engine = &failsAtARead{&clientAnswers{recordingEngine: eng}, tc.query, tc.answered} }
			fails()
			nodes, err := i.handleGrantSet(asRole("admin"), setArgs(tc.kind, tc.subject, "read", "app:first", "allow"), 0)
			toldToTryAgain(t, nodes, err)
			fails()
			nodes, err = i.handleGrantRevoke(asRole("admin"), map[string]any{"grantId": "of-theirs"}, 0)
			toldToTryAgain(t, nodes, err)
			if eng.wrote("mutation") {
				t.Fatalf("written: %v", eng.statementsWith("mutation"))
			}
		})
	}
}

// failsAtARead answers one of the reads so many times, and then it fails.
type failsAtARead struct {
	*clientAnswers
	query    string
	answered int
}

func (e *failsAtARead) Execute(ctx context.Context, q string) (*memql.ExecuteResult, error) {
	if strings.HasPrefix(q, e.query) {
		if e.answered == 0 {
			return nil, errRightsUnreadable
		}
		e.answered--
	}
	return e.clientAnswers.Execute(ctx, q)
}

func TestARevokeIntoAClientAccountAsksTheSame(t *testing.T) {
	const app = "app:first"
	i, eng := grantsEngine(t)
	answers := answersOf(t, i)
	answers.notManagedPeople = map[string]bool{"member": true}
	eng.grant = &testGrant{
		id:   componentAuth.GrantRowID("user", "member", "read", app),
		kind: "user", subject: "member", verb: "read", resource: app, effect: "deny", active: true,
	}
	// Lifting a client person's deny hands them the app, so it is their
	// manager's to do, exactly as writing it was.
	ok, code, id := revokeDecision(t, i, asRole("admin"), map[string]any{"grantId": eng.grant.id})
	if ok || code != "grant_client_not_managed" || id != eng.grant.id {
		t.Fatalf("ok=%v code=%q id=%s, want refused grant_client_not_managed naming the grant", ok, code, id)
	}
	if eng.wrote("mutation deactivateGrant") {
		t.Fatal("a refused revoke deactivated the grant")
	}

	answers.notManagedPeople = nil
	if ok, code, _ := revokeDecision(t, i, asRole("admin"), map[string]any{"grantId": eng.grant.id}); !ok {
		t.Fatalf("their manager's revoke: code=%q", code)
	}
}

// A NODE THAT CANNOT SAY WHO MANAGES A CLIENT ACCOUNT GRANTS NOTHING THERE.
// Every production engine answers (memql.MemQLEngine implements both); a node
// that did not would otherwise hand every client's people and groups to
// whoever passed the four rules.
func TestAnEngineThatCannotSayWhoManagesGrantsNothingIntoAClientAccount(t *testing.T) {
	const app = "app:first"
	i, eng := grantsEngine(t)
	i.engine = eng // the plain recording engine: no answer about managers

	ok, code, _ := setDecision(t, i, asRole("admin"), setArgs("user", "member", "read", app, "allow"))
	if ok || code != codeGrantUnknownSubject {
		t.Fatalf("a person, with nobody to ask: ok=%v code=%q, want refused %s", ok, code, codeGrantUnknownSubject)
	}
	// A client account's group, on a node that reads which account the group
	// is tied to and cannot say who manages it.
	i.engine = &clientGroupsOnly{recordingEngine: eng, groupAccounts: map[string]string{"support": "harbor"}}
	ok, code, _ = setDecision(t, i, asRole("admin"), setArgs("group", "support", "read", app, "allow"))
	if ok || code != codeGrantUnknownSubject {
		t.Fatalf("a client account's group, with nobody to ask: ok=%v code=%q, want refused %s", ok, code, codeGrantUnknownSubject)
	}
	if eng.wrote("mutation writeGrant") {
		t.Fatal("a refused set wrote a grant")
	}
	// A group of no account is judged as before, and needs no answer.
	i.engine = eng
	if ok, code, _ := setDecision(t, i, asRole("admin"), setArgs("group", "support", "read", app, "allow")); !ok {
		t.Fatalf("a group of no account, with nobody to ask: code=%q", code)
	}
}

// WHOEVER ONLY LOOKS IN THE ORGANIZATION gives and takes back what they hold there and no more.
// A client account's group is another matter: what is given to it counts in that account alone.
// While a read behind their answer fails nobody has found out what they hold, and an engine
// that cannot answer has shown nobody to hold anything.
func TestWhoeverOnlyLooksGivesWhatTheyHoldInTheOrganization(t *testing.T) {
	const app = "app:first"
	people := []struct{ kind, id, account string }{
		{"user", "member", ""}, {"group", "support", ""}, {"group", "support", "self"}, {"group", "support", "harbor"},
	}
	tries := func(t *testing.T, subject struct{ kind, id, account string }, narrow func(*Integration, *clientAnswers), check func(*testing.T, *recordingEngine, []memorynodes.MemoryNode, error, error)) {
		for name, call := range map[string]func(*Integration, context.Context) ([]memorynodes.MemoryNode, error){
			"gives": func(i *Integration, ctx context.Context) ([]memorynodes.MemoryNode, error) {
				return i.handleGrantSet(ctx, setArgs(subject.kind, subject.id, "read", app, "allow"), 0)
			},
			"denies": func(i *Integration, ctx context.Context) ([]memorynodes.MemoryNode, error) {
				return i.handleGrantSet(ctx, setArgs(subject.kind, subject.id, "read", app, "deny"), 0)
			},
			"takes back": func(i *Integration, ctx context.Context) ([]memorynodes.MemoryNode, error) {
				return i.handleGrantRevoke(ctx, map[string]any{"grantId": "of-theirs"}, 0)
			},
		} {
			t.Run(name+" for a "+subject.kind+" of the account "+strconv.Quote(subject.account), func(t *testing.T) {
				i, eng := grantsEngine(t)
				eng.grant = &testGrant{id: "of-theirs", kind: subject.kind, subject: subject.id, verb: "read", resource: app, effect: "deny", active: true}
				answers := answersOf(t, i)
				if subject.account != "" {
					answers.groupAccounts = map[string]string{subject.id: subject.account}
				}
				narrow(i, answers)
				asking, failures := componentAuth.ContextHearingReadFailures(asRole("admin"))
				nodes, err := call(i, asking)
				check(t, eng, nodes, err, failures.Err())
			})
		}
	}
	done := func(t *testing.T, eng *recordingEngine, nodes []memorynodes.MemoryNode, err, _ error) {
		if ok, code := readDecision(t, nodes, err); !ok || !eng.wrote("mutation") {
			t.Fatalf("ok=%v code=%q, written %v; want it done", ok, code, eng.statementsWith("mutation"))
		}
	}
	refused := func(t *testing.T, eng *recordingEngine, nodes []memorynodes.MemoryNode, err, _ error) {
		if ok, code := readDecision(t, nodes, err); ok || code != codeGrantCapabilityNotHeld || eng.wrote("mutation") {
			t.Fatalf("ok=%v code=%q, written %v; want refused %s", ok, code, eng.statementsWith("mutation"), codeGrantCapabilityNotHeld)
		}
	}
	waits := func(t *testing.T, eng *recordingEngine, nodes []memorynodes.MemoryNode, err, heard error) {
		toldToTryAgain(t, nodes, err)
		if eng.wrote("mutation") || !errors.Is(heard, errRightsUnreadable) {
			t.Fatalf("written %v, heard %v; want nothing written and the read that failed", eng.statementsWith("mutation"), heard)
		}
	}
	for _, subject := range people {
		ours := !clientAccount(subject.account)
		answer := func(inTheOrganization func(*testing.T, *recordingEngine, []memorynodes.MemoryNode, error, error)) func(*testing.T, *recordingEngine, []memorynodes.MemoryNode, error, error) {
			if ours {
				return inTheOrganization
			}
			return done
		}
		t.Run("whoever holds it there", func(t *testing.T) {
			tries(t, subject, func(*Integration, *clientAnswers) {}, done)
		})
		t.Run("whoever holds it there, while another read fails", func(t *testing.T) {
			tries(t, subject, func(_ *Integration, e *clientAnswers) { e.placeErr = errRightsUnreadable }, done)
		})
		t.Run("whoever does not", func(t *testing.T) {
			tries(t, subject, func(_ *Integration, e *clientAnswers) { e.onlyLooks = true }, answer(refused))
		})
		t.Run("whoever is not found out about", func(t *testing.T) {
			tries(t, subject, func(_ *Integration, e *clientAnswers) { e.onlyLooks, e.placeErr = true, errRightsUnreadable }, answer(waits))
		})
		t.Run("an engine that cannot answer", func(t *testing.T) {
			tries(t, subject, func(i *Integration, e *clientAnswers) { i.engine = onlyAboutManagers{e, e} }, answer(refused))
		})
	}
}

// onlyAboutManagers is an engine that says who manages a client account and nothing about
// whoever only looks in the organization.
type onlyAboutManagers struct {
	roleEngine
	clientManagers
}

// READING A CLIENT ACCOUNT'S PEOPLE AND GROUPS (effectiveAccessForSubject) IS
// FOR THEIR MANAGERS AND THE CLUSTER OWNER. The person half refuses before the
// engine's resolver is asked, so the recording engine (which has none) shows
// where each case stopped: refused by this rule, or past it.
func TestReadingAClientsAccessAsksWhoManagesThem(t *testing.T) {
	read := func(t *testing.T, i *Integration, role, kind, subject string) error {
		t.Helper()
		nodes, err := i.handleEffectiveAccessForSubject(asRole(role), map[string]any{"subjectKind": kind, "subjectId": subject}, 0)
		if err != nil && len(nodes) != 0 {
			t.Fatalf("a refusal answered %d rows", len(nodes))
		}
		return err
	}
	refusedWith := func(t *testing.T, err error, code string) {
		t.Helper()
		if err == nil || !strings.HasPrefix(err.Error(), code+": ") {
			t.Fatalf("err = %v, want a refusal starting with %s", err, code)
		}
	}

	t.Run("a person the caller does not manage", func(t *testing.T) {
		i, _ := grantsEngine(t)
		answers := answersOf(t, i)
		answers.notManagedPeople = map[string]bool{"member": true}
		refusedWith(t, read(t, i, "admin", "user", "member"), codeAccessCallerNotPermitted)
		if strings.Join(answers.asked, ",") != "person:member" {
			t.Fatalf("asked %v", answers.asked)
		}
	})
	t.Run("the cluster owner is not asked about, and reads on", func(t *testing.T) {
		i, _ := grantsEngine(t)
		answers := answersOf(t, i)
		answers.notManagedPeople = map[string]bool{"member": true}
		// Past this rule the recording engine cannot resolve the person, so
		// the read stops at the resolver, which is the next refusal in line.
		err := read(t, i, "owner", "user", "member")
		refusedWith(t, err, codeAccessUnavailable)
		if !strings.Contains(err.Error(), "per-organization") || len(answers.asked) != 0 {
			t.Fatalf("err = %v, asked %v: want the resolver's refusal and no question", err, answers.asked)
		}
	})
	t.Run("a person whose managers could not be read", func(t *testing.T) {
		i, _ := grantsEngine(t)
		answersOf(t, i).personErr = errManagersUnreadable
		err := read(t, i, "admin", "user", "member")
		refusedWith(t, err, codeAccessUnavailable)
		if !strings.Contains(err.Error(), "try again: "+errManagersUnreadable.Error()) {
			t.Fatalf("err = %v: the refusal must carry the failed read", err)
		}
	})
	t.Run("a node that cannot say who manages a person", func(t *testing.T) {
		i, eng := grantsEngine(t)
		i.engine = eng
		err := read(t, i, "admin", "user", "member")
		refusedWith(t, err, codeAccessUnavailable)
		if strings.Contains(err.Error(), "per-organization") {
			t.Fatalf("err = %v: refused by the resolver, not by the missing answer", err)
		}
	})

	groupGrants := func(t *testing.T) {
		t.Helper()
		componentAuth.SetGrantSource(&fakeGrantSource{group: map[string][]componentAuth.Grant{
			"support": {{Verb: "read", Resource: "app:first", Effect: componentAuth.GrantAllow}},
		}})
		t.Cleanup(func() { componentAuth.SetGrantSource(nil) })
	}
	t.Run("a group of a client account the caller does not manage", func(t *testing.T) {
		i, _ := grantsEngine(t)
		groupGrants(t)
		answers := answersOf(t, i)
		answers.groupAccounts = map[string]string{"support": "harbor"}
		answers.notManaged = map[string]bool{"harbor": true}
		refusedWith(t, read(t, i, "admin", "group", "support"), codeAccessCallerNotPermitted)
		// The cluster owner sees a client account's groups whether or not he is in it.
		if err := read(t, i, "owner", "group", "support"); err != nil {
			t.Fatalf("the cluster owner reading a client's group: %v", err)
		}
		if strings.Join(answers.asked, ",") != "account:harbor" {
			t.Fatalf("asked %v, want the admin's one question", answers.asked)
		}
	})
	t.Run("a group whose managers could not be read", func(t *testing.T) {
		i, _ := grantsEngine(t)
		groupGrants(t)
		answers := answersOf(t, i)
		answers.groupAccounts = map[string]string{"support": "harbor"}
		answers.notManaged, answers.accountErr = map[string]bool{"harbor": true}, errManagersUnreadable
		err := read(t, i, "admin", "group", "support")
		refusedWith(t, err, codeAccessUnavailable)
		if !strings.Contains(err.Error(), "try again: "+errManagersUnreadable.Error()) {
			t.Fatalf("err = %v: the refusal must carry the failed read", err)
		}
		// That they manage it stands, whatever else could not be read.
		answers.notManaged = nil
		if err := read(t, i, "admin", "group", "support"); err != nil {
			t.Fatalf("its manager reading the group: %v", err)
		}
	})
	t.Run("an archived group of a client account says nothing more to a non-manager", func(t *testing.T) {
		i, _ := grantsEngine(t)
		answers := answersOf(t, i)
		answers.groupAccounts = map[string]string{"archived": "harbor"}
		answers.notManaged = map[string]bool{"harbor": true}
		refusedWith(t, read(t, i, "admin", "group", "archived"), codeAccessCallerNotPermitted)
		// Whoever may read it learns it is archived, as before.
		answers.notManaged = nil
		refusedWith(t, read(t, i, "admin", "group", "archived"), codeAccessUnknownSubject)
	})
	t.Run("a group of no account or of the primary account asks nothing", func(t *testing.T) {
		i, _ := grantsEngine(t)
		groupGrants(t)
		answers := answersOf(t, i)
		answers.notManaged = map[string]bool{"self": true}
		if err := read(t, i, "admin", "group", "support"); err != nil {
			t.Fatalf("a group of no account: %v", err)
		}
		answers.groupAccounts = map[string]string{"support": "self"}
		if err := read(t, i, "admin", "group", "support"); err != nil {
			t.Fatalf("a group of the primary account: %v", err)
		}
		if len(answers.asked) != 0 {
			t.Fatalf("asked %v about groups that belong to no client account", answers.asked)
		}
	})
	t.Run("a node that cannot say who manages a client account", func(t *testing.T) {
		i, eng := grantsEngine(t)
		groupGrants(t)
		i.engine = &clientGroupsOnly{recordingEngine: eng, groupAccounts: map[string]string{"support": "harbor"}}
		refusedWith(t, read(t, i, "admin", "group", "support"), codeAccessUnavailable)
	})
}

// clientGroupsOnly answers which account a group is tied to and nothing about
// who manages it: a node that cannot say.
type clientGroupsOnly struct {
	*recordingEngine
	groupAccounts map[string]string
}

func (e *clientGroupsOnly) Execute(ctx context.Context, q string) (*memql.ExecuteResult, error) {
	return (&clientAnswers{recordingEngine: e.recordingEngine, groupAccounts: e.groupAccounts}).Execute(ctx, q)
}
