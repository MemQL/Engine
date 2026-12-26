package memql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// WHAT A BADGE IS SHOWN OF THE ACCOUNTS. Whoever holds their badge to a shared terminal acts
// with the lower of two: on the instance of their own role and the terminal's, and in an account
// of their own place and the one that the terminal's role stands for. Owning the account counts
// like a place in it, the primary account too, and so does standing over that one by owning the
// instance.
// accountAccess and the preview of an owner change answer them as they answer somebody who has
// that role and that place. The same person's own session is judged by all that they are.
// (accountAsker, account_access.go.)

// lentRoles is the role that a terminal lends, by the name it may be written with.
var lentRoles = map[string]auth.Role{
	"viewer": "viewer", "reader": "viewer", "writer": "writer", "user": "writer",
	"admin": "admin", "Admin": "admin", "developer": "developer",
}

// placeOfRole is the place in an account that each of those roles stands for.
var placeOfRole = map[auth.Role]auth.AccountRole{
	"viewer": auth.AccountViewer, "writer": auth.AccountMember, "admin": auth.AccountAdmin, "developer": auth.AccountDeveloper,
}

// badgeCast is boundaryCast and the people who are the measure: for every role that a
// terminal lends, "plain-<role>" has it and is in no client account, and "placed-<role>" has
// it and is in each of them, in the place that the role stands for. "viewer-as-<place>" is a
// viewer on the instance and has that place in each of them. "lead" is a developer whom the
// client account made its Developer.
func badgeCast(t *testing.T) *MemQLEngine {
	t.Helper()
	installSeededCatalog(t)
	e := boundaryCast(t)
	for role, place := range placeOfRole {
		seedPrincipal(t, e, "plain-"+string(role), role)
		seedPrincipal(t, e, "placed-"+string(role), role)
		seedPrincipal(t, e, "viewer-as-"+string(place), "viewer")
		for _, account := range []string{"client", "other", "third"} {
			placeStaff(t, e, account, "placed-"+string(role), place)
			placeStaff(t, e, account, "viewer-as-"+string(place), place)
		}
	}
	seedPrincipal(t, e, "lead", auth.RoleDeveloper)
	placeStaff(t, e, "client", "lead", auth.AccountDeveloper)
	return e
}

// badgeOn puts somebody's badge at a terminal on ctx, as the stream has it: the actor that
// auth.IdentityResolver.LoadFromClaims builds from the role in their row, which is stored
// here, and from the claims of the badge's grant.
func badgeOn(t *testing.T, ctx context.Context, user string, stored auth.Role, terminal string) context.Context {
	t.Helper()
	claims := map[string]any{"sub": userRef(user), "class": auth.ForwardedClassBadge, "role_ceiling": terminal}
	ac, err := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
		return map[string]any{"role": string(stored)}, nil
	}), nil).LoadFromClaims(ctx, claims)
	require.NoError(t, err)
	return actingOn(ctx, claims, ac)
}

func actingOn(ctx context.Context, claims map[string]any, ac *auth.AccessContext) context.Context {
	ctx = auth.ContextWithToken(auth.ContextWithClaims(ctx, claims), auth.BuildTokenInfo(claims))
	return auth.ContextWithAccess(ctx, ac)
}

// storedRole is the role that a person's row has now.
func storedRole(t *testing.T, e *MemQLEngine, user string) auth.Role {
	t.Helper()
	return auth.Role(stringFromAny(storedVersionOf(t, e, conceptIdentityUser, user)["role"]))
}

// badgeAt is a request of somebody's badge at a terminal, with the role their row has now.
func badgeAt(t *testing.T, e *MemQLEngine, user, terminal string) context.Context {
	t.Helper()
	return contextWithAccountScopeMemo(badgeOn(t, context.Background(), user, storedRole(t, e, user), terminal), e)
}

// badgesAt is the same badge by every way a call of it arrives: on the stream, from its token
// alone, which may name the person by their bare id, and on the node that a call was passed
// on to.
func badgesAt(t *testing.T, e *MemQLEngine, user, terminal string) map[string]context.Context {
	t.Helper()
	stream := badgeAt(t, e, user, terminal)
	token := map[string]any{"sub": user, "class": auth.ForwardedClassBadge, "role_ceiling": terminal, "role": string(storedRole(t, e, user))}
	ac, _ := auth.AccessFromContext(stream)
	now := time.Now()
	passedOn, err := auth.ForwardedAuthorityForUser(ac, auth.ForwardedClassBadge, lentRoles[terminal], now.Add(time.Minute), now)
	require.NoError(t, err)
	verified, err := auth.VerifyForwardedAuthority(passedOn, now)
	require.NoError(t, err)
	return map[string]context.Context{
		"on the stream":   stream,
		"by its token":    contextWithAccountScopeMemo(actingOn(context.Background(), token, auth.FallbackFromClaims(token)), e),
		"on another node": contextWithAccountScopeMemo(auth.BindForwardedContext(context.Background(), passedOn.Principal().Claims, verified, passedOn), e),
	}
}

// shownOf is what accountAccess tells somebody of an account: the answer as its reader has
// it, or the words it was refused with.
func shownOf(t *testing.T, e *MemQLEngine, ctx context.Context, account string) any {
	t.Helper()
	answer, err := callAccountBuiltin(e, ctx, fmt.Sprintf("accountAccess(accountId: %q)", account))
	if err != nil {
		return err.Error()
	}
	return rosterForComparison(t, answer)
}

const (
	toldBelow   = "account_access_refused: this account requires an owner, developer or admin"
	toldOutside = "account_access_refused: this client account has not added you; its owner or one of its managers can"
)

// Whoever wears the badge, an account tells them what it tells somebody whose own role is the
// one they act with, and who has no higher place in it than the terminal's role stands for: the
// same names, addresses, groups and candidates, and the same about what they may do.
func TestAnAccountTellsABadgeWhatItTellsTheRoleItActsWith(t *testing.T) {
	e := badgeCast(t)
	told := map[string]any{}
	tells := func(like string, role auth.Role, account string) any {
		t.Helper()
		key := like + ", of " + account
		if _, asked := told[key]; !asked {
			told[key] = shownOf(t, e, ownSession(t, e, like, role), account)
		}
		return told[key]
	}
	for wearer, placedIn := range map[string][]string{
		"primary-owner": {"client", "other"}, // owns the instance, the primary account and the other account, and is the client's Developer
		"own2":          nil,                 // has the owner's role too
		"lead":          {"client"},
		"dev":           nil,
		"adm":           nil,
		"client-owner":  {"client", "third"}, // owns both, and has no role on the instance above a viewer's
	} {
		for terminal, lent := range lentRoles {
			role := auth.RoleAtMost(storedRole(t, e, wearer), lent)
			for _, account := range []string{"self", "client", "other", "third"} {
				like := "plain-" + string(role)
				if slices.Contains(placedIn, account) {
					like = "placed-" + string(role)
					if role != lent { // the terminal's stands above a viewer's, who is the only one of these below it
						like = "viewer-as-" + string(placeOfRole[lent])
					}
				}
				require.Equal(t, tells(like, role, account), shownOf(t, e, badgeAt(t, e, wearer, terminal), account),
					"%s's badge at a terminal of the role %q, of %s: not what %s is told", wearer, terminal, account, like)
			}
		}
	}
}

// The same, written out, so that nothing they agree on can hide: what each role is told by
// every way its badge arrives, and what the same people are told in their own sessions.
func TestWhatABadgeAndItsWearersOwnSessionAreToldOfAnAccount(t *testing.T) {
	e := badgeCast(t)
	const inAccount, manages, people, transfers, replaces, owner, apps = "inAccount", "canManageMembers", "seesPeople", "canTransfer", "canReplaceOwner", "clusterOwner", "assignsApps"
	type told struct {
		refused    string // the words, or nothing
		role       string
		holds      []string // what the answer says they are and may do
		candidates bool     // it names people to bring in
	}
	below, outside := told{refused: toldBelow}, told{refused: toldOutside}
	admin := told{role: "admin", holds: []string{inAccount, manages, people}}
	adminOfClient := told{role: "admin", holds: admin.holds, candidates: true}
	developer := told{role: "developer", holds: admin.holds}
	developerOfClient := told{role: "developer", holds: []string{inAccount, manages, people, apps}, candidates: true}
	theirOwnDeveloper := told{role: "developer", holds: admin.holds, candidates: true} // who is no developer of the instance
	appsAlone := told{holds: []string{apps}}

	for _, tc := range []struct {
		who, at string // at no terminal: in their own session
		want    map[string]told
	}{
		{"primary-owner", "viewer", map[string]told{"self": below, "client": below, "other": below, "third": outside}},
		{"primary-owner", "writer", map[string]told{"self": below, "client": below, "other": below, "third": outside}},
		{"primary-owner", "admin", map[string]told{"self": admin, "client": adminOfClient, "other": adminOfClient, "third": outside}},
		{"primary-owner", "developer", map[string]told{"self": developer, "client": developerOfClient, "other": developerOfClient, "third": appsAlone}},
		{"primary-owner", "", map[string]told{
			"self":   {role: "owner", holds: []string{inAccount, manages, people, owner}, candidates: true},
			"client": {role: "developer", holds: []string{inAccount, manages, people, transfers, replaces, owner, apps}, candidates: true},
			"other":  {role: "owner", holds: []string{inAccount, manages, people, transfers, replaces, owner, apps}, candidates: true},
			"third":  {holds: []string{people, transfers, replaces, owner, apps}},
		}},
		{"own2", "admin", map[string]told{"self": admin, "client": outside, "third": outside}},
		{"own2", "", map[string]told{
			"self":  {role: "owner", holds: []string{inAccount, manages, people, owner}, candidates: true},
			"third": {holds: []string{owner, apps}},
		}},
		{"client-owner", "viewer", map[string]told{"self": below, "client": below, "third": below, "other": outside}},
		{"client-owner", "writer", map[string]told{"self": below, "client": below, "third": below, "other": outside}},
		{"client-owner", "admin", map[string]told{"self": below, "client": adminOfClient, "third": adminOfClient, "other": outside}},
		{"client-owner", "developer", map[string]told{"self": below, "client": theirOwnDeveloper, "third": theirOwnDeveloper, "other": outside}},
		{"client-owner", "", map[string]told{
			"client": {role: "owner", holds: []string{inAccount, manages, people, transfers}, candidates: true},
			"third":  {role: "owner", holds: []string{inAccount, manages, people, transfers}, candidates: true},
			"other":  outside, "self": below,
		}},
		{"lead", "writer", map[string]told{"client": below, "third": outside}},
		{"lead", "admin", map[string]told{"client": adminOfClient, "third": outside, "self": admin}},
		{"lead", "", map[string]told{"client": developerOfClient, "third": appsAlone, "self": developer}},
	} {
		ways := map[string]context.Context{"in their own session": ownSession(t, e, tc.who, storedRole(t, e, tc.who))}
		if tc.at != "" {
			ways = badgesAt(t, e, tc.who, tc.at)
		}
		for way, ctx := range ways {
			for account, want := range tc.want {
				for _, id := range []string{account, conceptAccount + ":" + account} {
					name := fmt.Sprintf("%s, at %q, %s, of %s", tc.who, tc.at, way, id)
					answer := shownOf(t, e, ctx, id)
					if want.refused != "" {
						require.Equal(t, want.refused, answer, name)
						continue
					}
					roster, ok := answer.(map[string]any)
					require.True(t, ok, "%s: %v", name, answer)
					require.Equal(t, want.role, roster["actorRole"], name)
					holds := []string{}
					for _, flag := range []string{inAccount, manages, people, transfers, replaces, owner, apps} {
						if roster[flag] == true {
							holds = append(holds, flag)
						}
					}
					require.Equal(t, want.holds, holds, name)
					if !slices.Contains(want.holds, people) {
						requireNoPeople(t, roster)
						continue
					}
					require.NotEmpty(t, rosterEntries(t, roster, "people"), name)
					require.Equal(t, want.candidates, len(rosterEntries(t, roster, "candidates")) > 0, name)
				}
			}
		}
	}
}

// Of the people who are listed, their rows say what is told of each, whoever asks and with
// what: the wearer of a badge keeps the place and the role they have.
func TestABadgeIsToldOfItsWearerWhatTheirRowsSay(t *testing.T) {
	e := badgeCast(t)
	entry := func(ctx context.Context, account, person string) map[string]any {
		t.Helper()
		roster, ok := shownOf(t, e, ctx, account).(map[string]any)
		require.True(t, ok)
		return rosterEntries(t, roster, "people")[person]
	}
	for account, role := range map[string]string{"client": "developer", "other": "owner", "self": "owner"} {
		own := entry(ownSession(t, e, "primary-owner", auth.RoleOwner), account, "primary-owner")
		require.Equal(t, role, own["role"], account)
		require.Equal(t, own, entry(badgeAt(t, e, "primary-owner", "admin"), account, "primary-owner"), account)
	}
}

// The role on a badge's call was read when its stream opened. What goes by the role goes by a
// lower one that its wearer has since, and a higher one waits for the next stream. Their place in
// an account is the one they have there, whatever their role, as in their own session.
func TestABadgeWhoseWearerHasAnotherRoleNow(t *testing.T) {
	e := badgeCast(t)
	told := func(ctx context.Context, account string) string {
		t.Helper()
		roster, ok := shownOf(t, e, ctx, account).(map[string]any)
		require.True(t, ok, account)
		return fmt.Sprintf("as %q, sets its apps: %v", roster["actorRole"], roster["assignsApps"])
	}
	lowered, raised := badgeAt(t, e, "primary-owner", "developer"), badgeAt(t, e, "client-owner", "admin")
	require.Equal(t, `as "developer", sets its apps: true`, told(lowered, "client"))
	require.Equal(t, `as "", sets its apps: true`, told(lowered, "third"))
	require.Equal(t, `as "admin", sets its apps: false`, told(raised, "client"))
	require.Equal(t, toldBelow, shownOf(t, e, raised, "self"))
	time.Sleep(2 * time.Millisecond)
	seedPrincipal(t, e, "primary-owner", "viewer")
	seedPrincipal(t, e, "client-owner", auth.RoleAdmin)
	require.Equal(t, `as "developer", sets its apps: false`, told(lowered, "client"))
	require.Equal(t, toldOutside, shownOf(t, e, lowered, "third"))
	require.Equal(t, `as "admin", sets its apps: false`, told(raised, "client"))
	require.Equal(t, toldBelow, shownOf(t, e, raised, "self"))
	require.Equal(t, `as "admin", sets its apps: false`, told(badgeAt(t, e, "client-owner", "admin"), "self"), "by their next badge")
}

// OWNING THE PRIMARY ACCOUNT COUNTS LIKE A PLACE IN IT, whether its owner owns the instance too or
// not. Once the two have an owner each, its owner is told at a terminal what somebody is told whom
// the account gave the place that the terminal's role stands for. Whom they could bring into it is
// for its owner's own session.
func TestABadgeOfTheOrganizationsOwnerHasAPlaceThereLikeAnybodyElse(t *testing.T) {
	installSeededCatalog(t)
	e, _ := claimedInstance(t)
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	for role := range placeOfRole {
		seedPrincipal(t, e, "plain-"+string(role), role)
	}
	role := func(ctx context.Context) any {
		t.Helper()
		answer := shownOf(t, e, ctx, "self")
		roster, ok := answer.(map[string]any)
		if !ok {
			return answer
		}
		require.NotEmpty(t, rosterEntries(t, roster, "people"))
		require.Equal(t, roster["actorRole"] == "owner", len(rosterEntries(t, roster, "candidates")) > 0, "whom they could bring in")
		for _, flag := range []string{"canTransfer", "canReplaceOwner", "clusterOwner", "assignsApps"} {
			require.False(t, auth.BadgeCredential(ctx) && roster[flag] == true, flag)
		}
		return roster["actorRole"]
	}
	atTerminals := map[string]any{"viewer": toldBelow, "reader": toldBelow, "writer": toldBelow, "user": toldBelow, "admin": "admin", "Admin": "admin", "developer": "developer"}
	// They own both, and are an operator whom nobody else gave a place.
	require.Equal(t, "owner", role(ownSession(t, e, "operator", auth.RoleOwner)))
	for terminal, lent := range lentRoles {
		require.Equal(t, toldBelow, role(ownSession(t, e, "plain-"+string(lent), lent)), "fixture: %s, whom nobody gave a place", lent)
		require.Equal(t, atTerminals[terminal], role(badgeAt(t, e, "operator", terminal)), terminal)
	}
	// A developer kept the place they had.
	require.Equal(t, "developer", role(ownSession(t, e, "staff", auth.RoleDeveloper)))
	for terminal := range lentRoles {
		require.Equal(t, atTerminals[terminal], role(badgeAt(t, e, "staff", terminal)), terminal)
	}

	// The organization has an owner of its own, who has no role on the instance above a viewer's.
	handOn(t, e, "organization", "operator", "recipient")
	require.Equal(t, "owner", role(ownSession(t, e, "recipient", "viewer")))
	for terminal := range lentRoles {
		require.Equal(t, atTerminals[terminal], role(badgeAt(t, e, "recipient", terminal)), terminal)
	}
}

// A role in a row may be written in capitals. With a badge it counts for no more than the
// terminal's role, and for no more than it does in its wearer's own session: an account goes by
// the name as it is written, and gives a viewer's place to one that it does not know.
func TestABadgeCountsForNoMoreWhereTheRoleIsWrittenInCapitals(t *testing.T) {
	e := badgeCast(t)
	seedPrincipal(t, e, "owner-in-capitals", "OWNER")
	seedPrincipal(t, e, "admin-in-capitals", "ADMIN")
	of := func(user, terminal string) any {
		t.Helper()
		return shownOf(t, e, badgeAt(t, e, user, terminal), "self")
	}
	for _, terminal := range []string{"viewer", "writer"} {
		require.Equal(t, toldBelow, of("owner-in-capitals", terminal), terminal)
	}
	like := shownOf(t, e, ownSession(t, e, "plain-admin", auth.RoleAdmin), "self")
	require.IsType(t, map[string]any{}, like)
	require.Equal(t, like, of("owner-in-capitals", "admin"), "they act with the terminal's role, which is written as it is known")
	require.Equal(t, toldBelow, shownOf(t, e, ownSession(t, e, "admin-in-capitals", "ADMIN"), "self"))
	for terminal := range lentRoles {
		require.Equal(t, toldBelow, of("admin-in-capitals", terminal), terminal)
	}

	// A node that has not read the instance's roles ranks the names that it is built with, as
	// they are written, and no other.
	auth.SetCapabilityCatalog(nil)
	for _, user := range []string{"owner-in-capitals", "admin-in-capitals"} {
		for _, terminal := range []string{"reader", "writer", "admin", "developer"} {
			require.Equal(t, toldBelow, of(user, terminal), "%s at %s", user, terminal)
		}
	}
}

// No terminal lends the owner's role (auth.UsableBadgeCeiling). An actor that has a badge's
// mark and that role all the same is nobody's owner here, and has the place that its terminal's
// role stands for in what its wearer owns.
func TestABadgeIsNobodysOwnerWhateverItsRoleSays(t *testing.T) {
	e := badgeCast(t)
	ctx := badgeAt(t, e, "primary-owner", "developer")
	ac, _ := auth.AccessFromContext(ctx)
	actor := *ac
	actor.Role = auth.RoleOwner
	ctx = auth.ContextWithAccess(ctx, &actor)
	require.True(t, auth.BadgeCredential(ctx))
	require.Equal(t, toldOutside, shownOf(t, e, ctx, "third"))
	for _, account := range []string{"self", "client", "other"} {
		roster, ok := shownOf(t, e, ctx, account).(map[string]any)
		require.True(t, ok, account)
		require.Equal(t, "developer", roster["actorRole"], account)
		for _, flag := range []string{"canTransfer", "canReplaceOwner", "clusterOwner", "assignsApps"} {
			require.Equal(t, false, roster[flag], "%s, of %s", flag, account)
		}
	}
}

// WHAT AN OWNER CHANGE WOULD DO names the account's people, and is told to its owner and to
// the instance's. A badge is neither, whoever wears it and wherever: it is answered as
// somebody who owns nothing is, about every account.
func TestABadgeIsNotToldWhatAnOwnerChangeWouldDo(t *testing.T) {
	e := badgeCast(t)
	asked := func(ctx context.Context, account string) string {
		t.Helper()
		preview, err := e.PreviewAccountOwnerChange(ctx, account, "member")
		if err == nil {
			return fmt.Sprintf("allowed %v, with %d notices", preview.Allowed, len(preview.Notices))
		}
		require.Empty(t, preview)
		return err.Error()
	}
	toldNobody := map[string]string{}
	for _, account := range []string{"client", conceptAccount + ":client", "other", "third", "self", "no-such-account"} {
		toldNobody[account] = asked(ownSession(t, e, "plain-developer", auth.RoleDeveloper), account)
	}
	require.Equal(t, errOwnerChangeOwnerOnly.Error(), toldNobody["client"])
	require.Equal(t, errOwnershipPage.Error(), toldNobody["self"])
	require.Equal(t, errAccountUnavailable.Error(), toldNobody["no-such-account"])
	for _, wearer := range []string{"primary-owner", "own2", "client-owner", "lead", "member"} {
		for terminal := range placeOfRole {
			for way, ctx := range badgesAt(t, e, wearer, string(terminal)) {
				for account, told := range toldNobody {
					require.Equal(t, told, asked(ctx, account), "%s's badge at %s, %s, about %s", wearer, terminal, way, account)
				}
			}
		}
	}
	// Both owners, in their own sessions.
	for wearer, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "client-owner": clientOwnerRole} {
		require.Regexp(t, `^allowed true, with [1-9]`, asked(ownSession(t, e, wearer, role), "client"), wearer)
	}
}

// WHAT CANNOT BE READ IS NO REFUSAL. Every read behind the two answers fails in turn. Whoever
// asks then has the whole answer or hears to try again, and is told in no case that they may
// not: whether they may was not read. Whoever has left asked for nothing any more.
func TestAnAccountThatCannotBeReadSaysToTryAgain(t *testing.T) {
	e := badgeCast(t)
	e.database().AddQueryHook(&readThatFails{})
	for name, ask := range map[string]func(context.Context) (any, error){
		"accountAccess": func(ctx context.Context) (any, error) {
			answer, err := callAccountBuiltin(e, ctx, `accountAccess(accountId: "client")`)
			return rosterForComparison(t, answer), err
		},
		"the preview": func(ctx context.Context) (any, error) {
			preview, err := e.PreviewAccountOwnerChange(ctx, "client", "member")
			return fmt.Sprint(preview.Allowed, preview.Refusal, len(preview.Notices)), err
		},
	} {
		for who, as := range map[string]func() context.Context{
			"the account's owner":                func() context.Context { return ownSession(t, e, "client-owner", clientOwnerRole) },
			"the instance's owner":               func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) },
			"somebody it has not added":          func() context.Context { return ownSession(t, e, "stranger", clientOwnerRole) },
			"a badge at an admin's terminal":     func() context.Context { return badgeAt(t, e, "primary-owner", "admin") },
			"a badge at a viewer's terminal":     func() context.Context { return badgeAt(t, e, "primary-owner", "viewer") },
			"a badge of the account's own owner": func() context.Context { return badgeAt(t, e, "client-owner", "admin") },
		} {
			t.Run(name+", "+who, func(t *testing.T) {
				want, refused := ask(as())
				unread := 0
				for at := int64(1); ; at++ {
					failing := &readThatFails{}
					failing.at.Store(at)
					got, err := ask(context.WithValue(as(), readThatFailsKey{}, failing))
					if failing.seen.Load() < at {
						break // every statement has had its turn
					}
					var unavailable *BuiltinRefusal
					if !errors.As(err, &unavailable) {
						require.Equal(t, refused, err, "statement %d", at)
						require.Equal(t, want, got, "statement %d", at)
						continue
					}
					unread++
					require.EqualValues(t, 14, unavailable.Status, "statement %d", at)
					require.Equal(t, "account_access_unavailable", unavailable.Code, "statement %d", at)
					require.Contains(t, err.Error(), "try again", "statement %d", at)
				}
				require.Greater(t, unread, 5, "the account, its people, groups, members and grants are each a read")

				gone, leave := context.WithCancel(as())
				leave()
				_, err := ask(gone)
				var unavailable *BuiltinRefusal
				require.False(t, errors.As(err, &unavailable), "%v", err)
				require.ErrorIs(t, err, context.Canceled)
			})
		}
	}
}

// So it is on a node that has no database, for whoever reads an account and for whoever changes it.
func TestAnAccountOnANodeWithNoDatabaseSaysToTryAgain(t *testing.T) {
	e := &MemQLEngine{}
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: userRef("somebody"), Role: auth.RoleOwner})
	args := map[string]any{"accountId": "client"}
	for name, ask := range map[string]func() error{
		"accountAccess":       func() error { _, err := e.accountAccessBuiltin(ctx, args, 0); return err },
		"accountAccessUpdate": func() error { _, err := e.accountAccessUpdateBuiltin(ctx, args, 0); return err },
		"the preview":         func() error { _, err := e.PreviewAccountOwnerChange(ctx, "client", "member"); return err },
	} {
		var unavailable *BuiltinRefusal
		require.ErrorAs(t, ask(), &unavailable, name)
		require.EqualValues(t, 14, unavailable.Status, name)
		require.Equal(t, "account_access_unavailable", unavailable.Code, name)
		require.Contains(t, unavailable.Sentence, "try again", name)
	}
}

// WHOEVER INVITES NOBODY READS OF NO ROLE THAT THEY MIGHT INVITE AT. Neither a badge nor a
// program that runs with somebody's token changes who may do what (auth.MayChangeAuthority),
// whatever place its person has. So an app, which goes by this field, offers no invitation.
func TestABadgeAndAProgramReadOfNobodyThatTheyMayInvite(t *testing.T) {
	e := badgeCast(t)
	e.SetInvitationPage(true)
	program := func(user string) context.Context {
		claims := map[string]any{"sub": userRef(user), "class": auth.ForwardedClassAppSession}
		ac, err := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": string(storedRole(t, e, user))}, nil
		}), nil).LoadFromClaims(context.Background(), claims)
		require.NoError(t, err)
		return contextWithAccountScopeMemo(actingOn(context.Background(), claims, ac), e)
	}
	reads := func(ctx context.Context, account string) map[string]any {
		t.Helper()
		answer, err := callAccountBuiltin(e, ctx, fmt.Sprintf("accountAccess(accountId: %q)", account))
		require.NoError(t, err)
		return answer
	}
	for user, account := range map[string]string{"client-owner": "client", "primary-owner": "self", "lead": "client"} {
		require.NotEmpty(t, reads(ownSession(t, e, user, storedRole(t, e, user)), account)["invites"], "%s, in their own session", user)
		others := badgesAt(t, e, user, "developer")
		others["a program"] = program(user)
		for how, ctx := range others {
			require.NotContains(t, reads(ctx, account), "invites", "%s, %s", user, how)
		}
	}
}
