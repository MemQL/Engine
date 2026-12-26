package memql

// WHO DECIDES ABOUT THE ORGANIZATION'S PEOPLE, ITS GROUPS AND ITS OWN RECORD. While it has an
// owner of its own, whoever helps run the instance needs a place in it for that, Admin or above,
// as in a client account. About its owner nobody decides but whoever owns the instance.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// organizationCast is an instance whose people are to have these places in the organization. On the
// instance "trusted-", "works-", "looks-" and "none-" are followed by their role, and the others are
// its owner, the organization's owner, a writer in each place, one in none, and somebody with a role
// that was made on it.
func organizationCast(t *testing.T) (e, other *MemQLEngine, places map[string]auth.AccountRole) {
	t.Helper()
	installSeededCatalog(t)
	e, other = claimedInstance(t)
	ownRole(t, e, "lead", 150)
	require.NoError(t, e.ReloadCapabilityCatalog(context.Background()))
	places = map[string]auth.AccountRole{"operator": auth.AccountOwner, "recipient": auth.AccountOwner, "staff": "", "outside": ""}
	seedPrincipal(t, e, "outside", auth.RoleWriter)
	for name, place := range map[string]auth.AccountRole{"trusted": auth.AccountAdmin, "works": auth.AccountMember, "looks": auth.AccountViewer, "none": ""} {
		seedPrincipal(t, e, name+"-developer", auth.RoleDeveloper)
		seedPrincipal(t, e, name+"-admin", auth.RoleAdmin)
		places[name+"-developer"], places[name+"-admin"] = place, place
	}
	for name, place := range map[string]auth.AccountRole{"second": auth.AccountAdmin, "member": auth.AccountMember, "viewer": auth.AccountViewer} {
		seedPrincipal(t, e, name, auth.RoleWriter)
		places[name] = place
	}
	seedPrincipal(t, e, "made", "lead")
	places["made"] = auth.AccountMember
	return e, other, places
}

// takesIn hands the organization on to "recipient", who gives everybody their place.
func takesIn(t *testing.T, e *MemQLEngine, places map[string]auth.AccountRole) {
	t.Helper()
	require.NoError(t, e.StartOwnership(context.Background(), "operator", ""))
	handOn(t, e, "organization", "operator", "recipient")
	for who, place := range places {
		if place != "" && place != auth.AccountOwner {
			givesPlace(t, e, place, who)
		}
	}
}

func managesAtAll(place auth.AccountRole) bool {
	return auth.AccountRoleRank(place) >= auth.AccountRoleRank(auth.AccountAdmin)
}

func TestWhoDecidesAboutTheOrganizationsPeople(t *testing.T) {
	e, other, places := organizationCast(t)
	asked := func(t *testing.T, decides func(caller, person, how string) bool) {
		t.Helper()
		for caller := range places {
			role := storedRole(t, e, caller)
			for _, on := range []*MemQLEngine{e, other} {
				for how, call := range map[string]context.Context{"in person": ownSession(t, on, caller, role), "for them": borrowedRequest(on, caller)} {
					for person := range places {
						if person == caller {
							continue
						}
						may, err := on.MayManageOrganizationPerson(call, person)
						require.NoError(t, err, "%s about %s, %s", caller, person, how)
						require.Equal(t, decides(caller, person, how), may, "%s about %s, %s", caller, person, how)
						may, err = on.MayManageOrganizationPerson(call, userRef(person))
						require.NoError(t, err)
						require.Equal(t, decides(caller, person, how), may, "%s about %s by the whole id, %s", caller, person, how)
					}
				}
			}
		}
	}
	asked(t, func(_, _, _ string) bool { return true }) // one person owns both

	takesIn(t, e, places)
	decides := func(caller, person, how string) bool {
		switch {
		case caller == "operator" && how == "in person":
			return true
		case person == "recipient": // whoever owns the instance decides that in person
			return false
		case places[person] == "" || !auth.IsClusterOperator(storedRole(t, e, caller)):
			return true // the rules that bind them already decide
		}
		return managesAtAll(places[caller]) && auth.AccountRoleRank(places[caller]) > auth.AccountRoleRank(places[person])
	}
	asked(t, decides)

	// Somebody who is suspended is still the organization's.
	row := storedVersionOf(t, e, conceptIdentityUser, "member")
	row["active"], row["suspendedAt"] = false, time.Now().UTC().Format(time.RFC3339)
	seedAuthorityFixture(t, e, conceptIdentityUser, "member", row)
	for caller, want := range map[string]bool{"staff": false, "none-admin": false, "trusted-admin": true, "operator": true} {
		may, err := other.MayManageOrganizationPerson(ownSession(t, other, caller, storedRole(t, e, caller)), "member")
		require.NoError(t, err)
		require.Equal(t, want, may, caller)
	}

	// Nobody is decided about who is not named. And with a badge it is the place that counts at the terminal.
	may, err := e.MayManageOrganizationPerson(ownSession(t, e, "trusted-admin", auth.RoleAdmin), " ")
	require.NoError(t, err)
	require.False(t, may)
	for person, want := range map[string]bool{"member": true, "second": true, "recipient": false} {
		may, err := e.MayManageOrganizationPerson(badgeAt(t, e, "operator", "developer"), person)
		require.NoError(t, err)
		require.Equal(t, want, may, "the Instance Owner's badge at a developer's terminal about %s", person)
	}
}

func TestWhoManagesTheOrganizationItself(t *testing.T) {
	e, other, places := organizationCast(t)
	named := func() any { return storedVersionOf(t, e, conceptAccount, "self")["name"] }
	// renames is somebody's try to give it a name that it never had, by each of the two calls that change its record.
	tries := 0
	renames := func(on *MemQLEngine, caller string) error {
		tries++
		name := fmt.Sprintf("Name %d", tries)
		_, err := on.Execute(rankActorCtx(caller, storedRole(t, e, caller)), fmt.Sprintf(`mutation updateClientAccount(accountId: "self", name: %q)`, name))
		require.Equal(t, err == nil, named() == name, "%s: %v", caller, err)
		_, domains := on.Execute(rankActorCtx(caller, storedRole(t, e, caller)), `mutation configureAccountDomains(accountId: "self", domains: ["a.example"], defaultDomain: "a.example")`)
		require.Equal(t, err == nil, domains == nil, "%s: %v", caller, domains)
		return err
	}
	// While one person owns both, whoever is an operator manages it, and a Developer's role is enough to name it.
	for caller := range places {
		role := storedRole(t, e, caller)
		require.True(t, e.MayManageClientAccount(ownSession(t, e, caller, role), "self"), caller)
		require.Equal(t, role == auth.RoleOwner || role == auth.RoleDeveloper, renames(other, caller) == nil, caller)
	}
	takesIn(t, e, places)
	for caller, place := range places {
		role := storedRole(t, e, caller)
		judged := auth.IsClusterOperator(role)
		for _, on := range []*MemQLEngine{e, other} {
			for _, account := range []string{"self", conceptAccount + ":self"} {
				require.Equal(t, !judged || managesAtAll(place), on.MayManageClientAccount(ownSession(t, on, caller, role), account), caller)
			}
		}
		err := renames(other, caller)
		require.Equal(t, role == auth.RoleOwner || role == auth.RoleDeveloper && managesAtAll(place), err == nil, "%s: %v", caller, err)
		if role == auth.RoleDeveloper && err != nil {
			require.ErrorIs(t, err, ErrOrganizationRowForbidden, caller)
		}
	}
	// Reading it stays as it is.
	res, err := e.Execute(rankActorCtx("staff", auth.RoleDeveloper), `query clientAccountById(accountId: "self")`)
	require.NoError(t, err)
	require.Len(t, MaterializeRows(res), 1)
}

// NOBODY IS TOLD THAT IT IS NOT THEIRS WHILE THAT COULD NOT BE READ, and nobody is let through.
func TestAReadThatFailsLetsNobodyDecideAboutTheOrganization(t *testing.T) {
	e, _, places := organizationCast(t)
	takesIn(t, e, places)
	e.database().AddQueryHook(&readThatFails{})
	for what, asks := range map[string]func(context.Context) (bool, error){
		"about a Member":  func(ctx context.Context) (bool, error) { return e.MayManageOrganizationPerson(ctx, "member") },
		"about its owner": func(ctx context.Context) (bool, error) { return e.MayManageOrganizationPerson(ctx, "recipient") },
		"about its groups": func(ctx context.Context) (bool, error) {
			listening, failures := auth.ContextHearingReadFailures(ctx)
			may := e.MayManageClientAccount(listening, "self")
			if may {
				return true, nil
			}
			return false, failures.Err()
		},
		"about its record": func(ctx context.Context) (bool, error) {
			_, err := e.Execute(ctx, `mutation updateClientAccount(accountId: "self", notes: "Changed")`)
			return err == nil, err
		},
	} {
		for caller, may := range map[string]bool{"trusted-developer": what != "about its owner", "none-developer": false} {
			run := func(at int64) (bool, error, int64) {
				failing := &readThatFails{}
				failing.at.Store(at)
				got, err := asks(context.WithValue(ownSession(t, e, caller, auth.RoleDeveloper), readThatFailsKey{}, failing))
				return got, err, failing.seen.Load()
			}
			got, err, reads := run(0)
			require.Equal(t, may, got, "%s, %s: %v", caller, what, err)
			unread := 0
			for at := int64(1); at <= reads; at++ {
				got, err, _ := run(at)
				if !may {
					require.False(t, got, "%s, %s, while read %d of %d fails", caller, what, at, reads)
				}
				if may && !got {
					unread++
					require.Error(t, err, "%s, %s, while read %d of %d fails", caller, what, at, reads)
					require.NotErrorIs(t, err, ErrOrganizationRowForbidden, "%s, %s, while read %d of %d fails", caller, what, at, reads)
				}
			}
			require.Equal(t, may, unread > 0, "%s, %s: %d reads", caller, what, reads)
		}
	}
}
