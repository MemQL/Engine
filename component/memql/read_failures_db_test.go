package memql

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// unreadablePeople fails every read of a person's row while it is on.
func unreadablePeople(t *testing.T, e *MemQLEngine) *blindTo {
	t.Helper()
	blind := &blindTo{names: []string{"'" + conceptIdentityUser + "'"}}
	e.database().AddQueryHook(blind)
	t.Cleanup(func() { blind.while.Store(false) })
	return blind
}

// While a person's row cannot be read, nobody knows what they may do in an account, so
// they are refused as somebody without the right is. Whoever asks with a list of the
// failed reads (auth.ReadFailures) is told which it was: at the first question of a
// request, and at a later one with a list of its own, which the request's memo answers.
func TestARefusalForAReadThatFailedIsToldFromOneForAMissingRight(t *testing.T) {
	installSeededCatalog(t)
	e := boundaryCast(t)
	blind := unreadablePeople(t, e)
	request := func() context.Context { return contextWithAccountScopeMemo(context.Background(), e) }
	as := func(ctx context.Context, user string, role auth.Role) context.Context {
		return auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: user, Role: role})
	}
	may := func(ctx context.Context) (bool, error) {
		listening, failures := auth.ContextWithReadFailures(ctx)
		held := e.OrganizationCapable(listening, "client", auth.VerbUpdate, auth.ResourceData)
		return held, failures.Err()
	}

	for name, asks := range map[string]func() context.Context{
		"the account's owner":              func() context.Context { return ownSession(t, e, "client-owner", clientOwnerRole) },
		"a token of the account's owner":   func() context.Context { return as(request(), "client-owner", clientOwnerRole) },
		"work for the account's owner":     func() context.Context { return auth.ContextWithUserActor(request(), "client-owner") },
		"work for them, outside a request": func() context.Context { return auth.ContextWithUserActor(context.Background(), "client-owner") },
		"the instance's owner, in it too":  func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) },
		"work for the instance's owner":    func() context.Context { return auth.ContextWithUserActor(request(), "primary-owner") },
		"the instance's owner, by a token": func() context.Context { return as(request(), "primary-owner", auth.RoleOwner) },
		"their session, outside any request": func() context.Context {
			return ownSessionContext(t, context.Background(), "primary-owner", auth.RoleOwner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := asks()
			for _, question := range []string{"the first question", "a later one"} {
				held, failed := may(ctx)
				require.True(t, held, question)
				require.NoError(t, failed, question)
			}

			blind.while.Store(true)
			defer blind.while.Store(false)
			ctx = asks()
			for _, question := range []string{"the first question", "a later one"} {
				held, failed := may(ctx)
				require.False(t, held, question)
				require.Error(t, failed, question)
			}
		})
	}
}

// What was read and says no is an answer, and no list holds it.
func TestARefusalForAMissingRightNamesNoFailedRead(t *testing.T) {
	installSeededCatalog(t)
	e := boundaryCast(t)
	seedInactivePerson(t, e, "switched-off", auth.RoleOwner)
	seedPrincipal(t, e, "of-no-known-role", auth.Role("no-such-role"))
	seedMembership(t, e, "acct-other", "member", "active")
	seedAuthorityFixture(t, e, conceptAccount, "other", map[string]any{"ownerUserId": "primary-owner", "name": "Other", "status": "archived"})
	request := func() context.Context { return contextWithAccountScopeMemo(context.Background(), e) }

	for name, tc := range map[string]struct {
		ctx     context.Context
		account string
	}{
		"nobody by that id":                {auth.ContextWithUserActor(request(), "nobody"), "client"},
		"somebody who was switched off":    {auth.ContextWithUserActor(request(), "switched-off"), "client"},
		"a role that nobody knows":         {auth.ContextWithUserActor(request(), "of-no-known-role"), "client"},
		"somebody who is in no account":    {auth.ContextWithUserActor(request(), "stranger"), "client"},
		"the same, in their own session":   {ownSession(t, e, "stranger", clientOwnerRole), "client"},
		"an administrator nobody let in":   {ownSession(t, e, "adm", auth.RoleAdmin), "client"},
		"an account that was archived":     {ownSession(t, e, "member", clientOwnerRole), "other"},
		"the same, for work in their name": {auth.ContextWithUserActor(request(), "member"), "other"},
	} {
		for _, question := range []string{"the first question", "a later one"} {
			listening, failures := auth.ContextWithReadFailures(tc.ctx)
			require.False(t, e.OrganizationCapable(listening, tc.account, auth.VerbUpdate, auth.ResourceData), "%s, %s", name, question)
			require.NoError(t, failures.Err(), "%s, %s", name, question)
		}
	}
}

// readThatFails fails one statement of the context it is on, the at-th, and counts them.
type readThatFails struct{ at, seen atomic.Int64 }

type readThatFailsKey struct{}

func (*readThatFails) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	r, _ := ctx.Value(readThatFailsKey{}).(*readThatFails)
	if r == nil || r.seen.Add(1) != r.at.Load() {
		return ctx
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	return gone
}

func (*readThatFails) AfterQuery(context.Context, *bun.QueryEvent) {}

// Every read behind an answer about somebody fails in turn. Whoever asks then has the
// true answer, or less of it and the failure on their list (auth.ReadFailures), and in
// no case more: at the first question of a request, and at a later one with a list of
// its own, which the request's memos answer.
func TestAnAnswerIsWholeOrTellsOfTheReadThatFailed(t *testing.T) {
	mountCatalogKinds(t)
	e, _, revision := hierarchyFixture(t)
	seedBoundaryCast(t, e)
	_, err := hierarchyCall(t, e, "client-owner", clientOwnerRole, "client", map[string]any{
		"revision": revision, "operation": "members", "userIds": []string{"developer-a", "developer-b"}, "role": "developer"})
	require.NoError(t, err)
	admitToAccount(t, e, "client", "dev", auth.AccountDeveloper)
	// Another developer of the instance owns an account, which has a Developer too.
	seedPrincipal(t, e, "dev2", auth.RoleDeveloper)
	seedAccountOwnedBy(t, e, "dev2", auth.RoleDeveloper, "held", "Held")
	seedGroup(t, e, "acct-held", "Held", "account", "held")
	admitToAccount(t, e, "held", "developer-b", auth.AccountDeveloper)
	// The organization has an owner of its own, who has no role of the instance's.
	seedPrincipal(t, e, "org-owner", clientOwnerRole)
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	seedMembership(t, e, "acct-self", "org-owner", "active")
	seedAuthorityFixture(t, e, conceptAccount, "self", map[string]any{"ownerUserId": "org-owner", "name": "Primary", "status": "active", "separateOwnership": true})
	seedAuthorityFixture(t, e, "v1:rbac:role", "auditor", map[string]any{"slug": "auditor", "name": "Auditor", "rank": 250, "active": true})
	seedPrincipal(t, e, "auditor", "auditor")
	for owner, account := range map[string]string{"dev": "self", "dev2": "self", "developer-a": "client", "developer-b": "client", "member": "client"} {
		seedBoardFor(t, e, "of-"+owner, owner, account)
	}
	seedGroup(t, e, "reviewers", "Reviewers", "custom", "")
	seedMembership(t, e, "reviewers", "stranger", "active")
	installSeededCatalog(t)
	e.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(nil); auth.SetMembershipSource(nil) })
	stated := CapabilityRequirement{Verb: auth.VerbExecute, Resource: "app:probe"}
	for kind, subject := range map[string]string{auth.SubjectKindUser: "member", auth.SubjectKindGroup: "reviewers"} {
		for _, right := range []CapabilityRequirement{stated, {Verb: auth.VerbRead, Resource: auth.ResourcePrincipal}} {
			seedAuthorityFixture(t, e, conceptRbacGrant, auth.GrantRowID(kind, subject, right.Verb, right.Resource), map[string]any{
				"subjectKind": kind, "subjectId": subject, "verb": right.Verb, "resourceType": right.Resource, "effect": auth.GrantAllow, "active": true})
		}
	}
	boards, err := authorityRows(context.Background(), e.database(), catalogBoard)
	require.NoError(t, err)
	e.database().AddQueryHook(&readThatFails{})

	yes := func(held bool) []string {
		if held {
			return []string{"yes"}
		}
		return nil
	}
	person := func(ctx context.Context) string { ac, _ := auth.AccessFromContext(ctx); return ac.UserId }
	those := func(shown func(board memorynodes.MemoryNode) bool) (records []string) {
		for _, board := range boards {
			if shown(board) {
				records = append(records, BareShortId(board.ID))
			}
		}
		return records
	}
	accounts := []string{"self", "client"}
	questions := map[string]func(context.Context) []string{
		"an operation that states a right": func(ctx context.Context) []string {
			return yes(e.refuseBelowRequiredCapability(ctx, &Function{RequiresCapability: stated}, "probe") == nil)
		},
		"the groups they are told of": func(ctx context.Context) (told []string) {
			grant := e.ResolveAccessGrant(ctx)
			for _, g := range grant.Groups {
				told = append(told, "group "+g.ID)
				if g.AccountName != "" {
					told = append(told, "of "+g.AccountName)
				}
			}
			return append(told, grant.AccountIDs...)
		},
		"the accounts they reach": func(ctx context.Context) []string { return slices.Collect(maps.Keys(e.accountScopeFor(ctx).accounts)) },
		// Two people in one request: what the first is told stays on a list of their own.
		"the accounts of whoever is borrowed next": func(ctx context.Context) []string {
			first, _ := auth.ContextWithReadFailures(ctx)
			e.accountScopeFor(first)
			return slices.Collect(maps.Keys(e.accountScopeFor(auth.ContextWithUserActor(ctx, "member")).accounts))
		},
		"the accounts they reach, where somebody else asked first": func(ctx context.Context) []string {
			first, _ := auth.ContextWithReadFailures(auth.ContextWithUserActor(ctx, "member"))
			e.accountScopeFor(first)
			return slices.Collect(maps.Keys(e.accountScopeFor(ctx).accounts))
		},
		"the accounts they own": func(ctx context.Context) []string {
			return slices.Collect(maps.Keys(e.ownedAccountScope(ctx).accounts))
		},
		"the accounts they are in": func(ctx context.Context) []string {
			return slices.Collect(maps.Keys(e.clientAccountRoles(ctx, person(ctx))))
		},
		"whether they open the content of an account": func(ctx context.Context) (opened []string) {
			for _, account := range accounts {
				if e.MayAccessAccountContent(ctx, account) {
					opened = append(opened, account)
				}
			}
			return opened
		},
		"the records in hand that their accounts open": func(ctx context.Context) []string {
			ctx = contextWithAccountScopeMemo(ctx, e)
			return those(func(board memorynodes.MemoryNode) bool {
				return contentRowAllowed(ctx, board.Concept, board.ID, board.Payload)
			})
		},
		"the records in hand that are theirs to see": func(ctx context.Context) []string {
			ctx = contextWithRankScopeMemo(contextWithAccountScopeMemo(ctx, e), e)
			return those(func(board memorynodes.MemoryNode) bool { return admitRowAuthzNode(ctx, board) })
		},
		"the records that a read of every kind finds them": func(ctx context.Context) []string {
			condition := e.readableKind(ctx, catalogBoard).expr
			return those(func(board memorynodes.MemoryNode) bool {
				found, err := nodeMatchesExpression(board, condition, map[string]map[string]any{})
				return err == nil && found
			})
		},
		// A place that was not read is less here too, and whoever asks is told by an error of its own.
		"what their places count for": func(ctx context.Context) (forWhat []string) {
			listening, failures := auth.ContextWithReadFailures(ctx)
			places, primary, err := e.callerAccountRoles(listening)
			if err == nil && failures.Err() != nil {
				return []string{"a read failed, and it is no error"}
			}
			auth.NoteReadFailure(ctx, err)
			places["self"] = primary.role
			for account, place := range places {
				for _, lesser := range placesGiven {
					if auth.AccountRoleRank(place) >= auth.AccountRoleRank(lesser) {
						forWhat = append(forWhat, account+" as "+string(lesser))
					}
				}
			}
			return forWhat
		},
		"whether they handle all of an account": func(ctx context.Context) []string { return yes(e.AccountBulkAccess(ctx, "client")) },
		// What was not read is an error here, and is never said as a no.
		"whether they act for one of its people": func(ctx context.Context) []string {
			may, err := e.MayManageClientPerson(ctx, "member")
			if err != nil {
				auth.NoteReadFailure(ctx, err)
				return nil
			}
			return []string{fmt.Sprint(may)}
		},
		"whether they are told who made a record": func(ctx context.Context) []string { return yes(mayReadPeople(ctx)) },
		"whether no account holds them back":      func(ctx context.Context) []string { return yes(!e.humanContentOperator(ctx)) },
		"whether they act as the owner":           func(ctx context.Context) []string { return yes(e.primaryOwnerActs(ctx)) },
		"the account of their call": func(ctx context.Context) []string {
			if account := e.CallAccount(ctx); account != "" {
				return []string{account}
			}
			return nil
		},
		"whether their peers are known": func(ctx context.Context) []string { _, known := e.developerPeerOwners(ctx); return yes(known) },
		"who is no peer of theirs": func(ctx context.Context) (others []string) {
			peers, known := e.developerPeerOwners(ctx)
			for _, who := range []string{"dev", "dev2", "developer-a", "developer-b", "member"} {
				if _, peer := peers[who]; known && !peer {
					others = append(others, who)
				}
			}
			return others
		},
		"whose records their rank opens": func(ctx context.Context) []string {
			scope := e.rankScopeFor(ctx)
			return append(slices.Collect(maps.Keys(scope.readOwners)), slices.Collect(maps.Keys(scope.writeOwners))...)
		},
		"the same, for a record in hand": func(ctx context.Context) []string {
			return slices.Collect(maps.Keys(rankScopeFromContext(contextWithRankScopeMemo(ctx, e)).readOwners))
		},
	}
	for _, account := range accounts {
		questions["what they may do in "+account] = func(ctx context.Context) (may []string) {
			for _, d := range []auth.VerbResource{{Verb: auth.VerbUpdate, Resource: auth.ResourceData}, {Verb: auth.VerbRead, Resource: "app:first"}, {Verb: auth.VerbRead, Resource: "app:users"}} {
				if e.OrganizationCapable(ctx, account, d.Verb, d.Resource) {
					may = append(may, d.Verb+" "+d.Resource)
				}
			}
			return may
		}
	}
	const shown = "the records they are shown"
	readsRecords := func(ctx context.Context) (records []string) {
		res, err := e.Execute(ContextWithFreshRead(ctx), fmt.Sprintf(`concept==%s`, langparser.QuoteString(catalogBoard)))
		if err != nil {
			auth.NoteReadFailure(ctx, err)
			return nil
		}
		for _, node := range res.Bundle.GetNodes() {
			records = append(records, BareShortId(node.GetId()))
		}
		return records
	}

	session := func(user string, role auth.Role) func() context.Context {
		return func() context.Context { return contextWithRankScopeMemo(ownSession(t, e, user, role), e) }
	}
	work := func(user string) func() context.Context {
		return func() context.Context {
			return contextWithRankScopeMemo(contextWithAccountScopeMemo(auth.ContextWithUserActor(context.Background(), user), e), e)
		}
	}
	badge := func(user, terminal string) func() context.Context {
		return func() context.Context { return contextWithRankScopeMemo(badgeAt(t, e, user, terminal), e) }
	}
	less := map[string]bool{}
	for name, asks := range map[string]func() context.Context{
		"a client's owner, with a badge":             badge("client-owner", "writer"),
		"the organization's owner, with a badge":     badge("org-owner", "viewer"),
		"the instance's owner, with a badge":         badge("primary-owner", "developer"),
		"with a badge, a developer of the instance":  badge("dev", "developer"),
		"the same, who owns an account":              badge("dev2", "developer"),
		"a developer at an administrator's terminal": badge("dev", "admin"),
		"with a badge, whoever was a developer when their stream began": func() context.Context {
			stream := badgeOn(t, context.Background(), "client-owner", auth.RoleDeveloper, "developer")
			return contextWithRankScopeMemo(contextWithAccountScopeMemo(stream, e), e)
		},
		"a client's owner":                     session("client-owner", clientOwnerRole),
		"work for a client's owner":            work("client-owner"),
		"unattended work for a client's owner": func() context.Context { return auth.ContextWithUnattendedAccount(work("client-owner")(), "client") },
		"a client's owner, outside a request":  func() context.Context { return rankActorCtx("client-owner", clientOwnerRole) },
		"a client's developer":                 session("developer-a", clientOwnerRole),
		"the organization's owner":             session("org-owner", clientOwnerRole),
		"the instance's owner":                 session("primary-owner", auth.RoleOwner),
		"work for the instance's owner":        work("primary-owner"),
		"work for somebody in no account":      work("stranger"),
		"a developer of the instance":          session("dev", auth.RoleDeveloper),
		"somebody with a role made here":       session("auditor", "auditor"),
		"somebody with a right of their own":   session("member", clientOwnerRole),
		"somebody with a group's right":        session("stranger", clientOwnerRole),
	} {
		asked := maps.Clone(questions)
		if strings.HasSuffix(name, "developer of the instance") || strings.HasSuffix(name, "client's developer") {
			asked[shown] = readsRecords
		}
		for question, ask := range asked {
			t.Run(name+"/"+question, func(t *testing.T) {
				counted := &readThatFails{}
				listening, failures := auth.ContextWithReadFailures(context.WithValue(asks(), readThatFailsKey{}, counted))
				whole := ask(listening)
				require.NoError(t, failures.Err())
				for at := int64(1); at <= counted.seen.Load(); at++ {
					failing := &readThatFails{}
					failing.at.Store(at)
					request := context.WithValue(asks(), readThatFailsKey{}, failing)
					for _, when := range []string{"the first question", "a later one"} {
						listening, failures := auth.ContextWithReadFailures(request)
						answer := ask(listening)
						require.Subset(t, whole, answer, "read %d failed, %s: more than the true answer", at, when)
						if len(answer) < len(whole) {
							less[question] = true
							require.Error(t, failures.Err(), "read %d failed, %s: less than the true answer, and nobody is told", at, when)
						}
					}
				}
			})
		}
	}
	for question := range questions {
		require.True(t, less[question], "%s: no read that fails takes anything from it, so nothing is tried here", question)
	}
	require.True(t, less[shown])
}
