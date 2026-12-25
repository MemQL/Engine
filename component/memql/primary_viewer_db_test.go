package memql

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// WHO ONLY LOOKS. In an organization with an owner of its own a Viewer reads its records and
// changes none, whatever their role on the instance. What such a role holds beyond a viewer's
// counts for a Member there and not for a Viewer. What somebody was given by name, themselves or
// with a group, counts for both.

// lookersCast is an instance with an organization that "recipient" is to own, and two people for
// each role that is no operator's: "looks-" is to be a Viewer there and "works-" a Member. A user's
// role is one that every instance has. The coordinator's was made on this one, and holds something
// that no role below an operator's does, but nothing of what everybody may do in the first app.
func lookersCast(t *testing.T) (e, other *MemQLEngine) {
	t.Helper()
	mountCatalogKinds(t)
	RegisterOrganizationOwned(catalogBoard, "app:first")
	t.Cleanup(func() { UnregisterOrganizationOwned(catalogBoard) })
	installSeededCatalog(t)
	restoreGrantResolution(t)
	e, other = claimedInstance(t)
	e.InstallGrantResolution()
	writesSeeds(t, e, nil)
	ownRole(t, e, "coordinator", 150)
	for role, rights := range map[string][]auth.VerbResource{
		"viewer": {{Verb: auth.VerbRead, Resource: "app:first"}, {Verb: auth.VerbExecute, Resource: "app:first/vote"}},
		"user": {{Verb: auth.VerbRead, Resource: "app:first"}, {Verb: auth.VerbExecute, Resource: "app:first/vote"},
			{Verb: auth.VerbExecute, Resource: "app:first/publish"}, {Verb: auth.VerbRead, Resource: "app:fourth"}},
		"coordinator": {{Verb: auth.VerbRead, Resource: "app:first"}, {Verb: auth.VerbCreate, Resource: auth.ResourceData},
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}, {Verb: auth.VerbUpdate, Resource: auth.ResourceGroup}},
	} {
		for _, right := range rights {
			runServerMutation(t, systemActorContext(context.Background()), e, "createCapability", map[string]any{
				"capabilityId": role + "-" + right.Verb + "-" + strings.NewReplacer(":", "-", "/", "-").Replace(right.Resource),
				"roleSlug":     role, "verb": right.Verb, "resourceType": right.Resource,
			})
		}
	}
	require.NoError(t, e.ReloadCapabilityCatalog(context.Background()))
	for _, person := range []string{"looks", "works"} {
		seedPrincipal(t, e, person+"-user", auth.RoleWriter)
		seedPrincipal(t, e, person+"-coordinator", "coordinator")
		seedMembership(t, e, "acct-self", person+"-user", "active")
		seedMembership(t, e, "acct-self", person+"-coordinator", "active")
	}
	return e, other
}

// takesOver gives the organization an owner of its own, who makes a Viewer of whoever is to look
// and a Member of whoever is to work.
func takesOver(t *testing.T, e *MemQLEngine) {
	t.Helper()
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	handOn(t, e, "organization", "operator", "recipient")
	givesPlace(t, e, auth.AccountViewer, "looks-user", "looks-coordinator")
	givesPlace(t, e, auth.AccountMember, "works-user", "works-coordinator")
}

func givesPlace(t *testing.T, e *MemQLEngine, place auth.AccountRole, people ...string) {
	t.Helper()
	_, err := accessChange(t, e, "recipient", "viewer", "self", map[string]any{"operation": "members", "role": string(place), "userIds": people})
	require.NoError(t, err)
}

// comes takes somebody into the organization by an invitation that names their place.
func comes(t *testing.T, e *MemQLEngine, user string, place auth.AccountRole, inviter string) {
	t.Helper()
	seedPrincipal(t, e, user, auth.RoleWriter)
	seedAcceptedInvitation(t, e, "inv-"+user, "self", place, inviter, user, map[string]any{"groupIds": []string{}, "inviteeRole": "user"})
	require.NoError(t, e.AcceptAccountInvitation(context.Background(), "inv-"+user, user))
}

// comesBy takes somebody in as signing up does, which names no place.
func comesBy(t *testing.T, e *MemQLEngine, user, origin string) {
	t.Helper()
	seedPrincipal(t, e, user, auth.RoleWriter)
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-"+user, map[string]any{
		"groupId": conceptIdentityGroup + ":acct-self", "userId": userRef(user), "accountId": conceptAccount + ":self",
		"ownerUserId": "", "origin": origin, "status": "active",
	})
}

// calledAs is each way that somebody calls, or that the server calls for them.
func calledAs(t *testing.T, e *MemQLEngine, user string) map[string]func() context.Context {
	t.Helper()
	role := storedRole(t, e, user)
	return map[string]func() context.Context{
		"in a session of their own": func() context.Context { return ownSession(t, e, user, role) },
		"by a token of their own":   func() context.Context { return contextWithAccountScopeMemo(byToken(user, role), e) },
		"in work for them":          func() context.Context { return borrowedRequest(e, user) },
		"with their badge":          func() context.Context { return badgeAt(t, e, user, "developer") },
		// A role that was made on the instance stands for a Viewer's place at a terminal, whatever it holds.
		"with their badge, at a terminal for coordinators": func() context.Context { return badgeAt(t, e, user, "coordinator") },
	}
}

func TestAViewerOfAnOrganizationWithAnOwnerOfItsOwnHoldsNoMoreThanAViewersRole(t *testing.T) {
	e, other := lookersCast(t)
	type held struct{ member, viewer bool }
	rights := map[string]map[auth.VerbResource]held{
		"user": {
			{Verb: auth.VerbRead, Resource: auth.ResourceData}:            {true, true},
			{Verb: auth.VerbCreate, Resource: auth.ResourceData}:          {true, false},
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}:          {true, false},
			{Verb: auth.VerbRead, Resource: "app:first"}:                  {true, true},
			{Verb: auth.VerbRead, Resource: "app:fourth"}:                 {true, true}, // which a viewer's role does not read
			{Verb: auth.VerbExecute, Resource: "app:first/vote"}:          {true, true}, // which a viewer's role holds
			{Verb: auth.VerbExecute, Resource: "app:first/publish"}:       {true, false},
			{Verb: auth.VerbExecute, Resource: "app:first/nobody-has-it"}: {false, false},
		},
		"coordinator": {
			{Verb: auth.VerbRead, Resource: auth.ResourceData}:    {true, true},
			{Verb: auth.VerbCreate, Resource: auth.ResourceData}:  {true, false},
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}:  {true, false},
			{Verb: auth.VerbUpdate, Resource: auth.ResourceGroup}: {true, false},
			// A viewer's role holds it and theirs does not: being a Viewer gives nobody anything.
			{Verb: auth.VerbExecute, Resource: "app:first/vote"}: {false, false},
		},
	}
	asked := func(when string, separate bool) {
		t.Helper()
		for role, pairs := range rights {
			for _, person := range []string{"looks-" + role, "works-" + role} {
				for how, calls := range calledAs(t, e, person) {
					for pair, is := range pairs {
						want := is.member
						if separate && person == "looks-"+role {
							want = is.viewer
						}
						for name, on := range map[string]*MemQLEngine{"one replica": e, "the other": other} {
							ctx := context.WithValue(calls(), accountScopeMemoKey{}, &accountScopeMemo{engine: on})
							assert.Equal(t, want, on.OrganizationCapable(ctx, "self", pair.Verb, pair.Resource), "%s: %s %s, %s %s, on %s", when, person, how, pair.Verb, pair.Resource, name)
						}
					}
				}
			}
		}
	}

	asked("one person owns both", false)
	takesOver(t, e)
	asked("the organization has an owner of its own", true)

	// Work that nobody does, for a record of the organization, goes on for whoever owns the record.
	marked := auth.ContextWithUnattendedAccount(borrowedRequest(e, "looks-user"), "self")
	require.True(t, e.OrganizationCapable(marked, "self", auth.VerbCreate, auth.ResourceData))
	elsewhere := auth.ContextWithUnattendedAccount(borrowedRequest(e, "looks-user"), "client-one")
	require.False(t, e.OrganizationCapable(elsewhere, "self", auth.VerbCreate, auth.ResourceData), "work for a record of another account")

	handOn(t, e, "organization", "recipient", "operator")
	require.False(t, e.OrganizationCapable(ownSession(t, e, "looks-user", auth.RoleWriter), "self", auth.VerbCreate, auth.ResourceData), "a Viewer, whoever owns it")
}

func TestAViewerKeepsWhatTheyWereGivenByName(t *testing.T) {
	e, _ := lookersCast(t)
	takesOver(t, e)
	seedPrincipal(t, e, "guest", "viewer")
	givesPlace(t, e, auth.AccountViewer, "guest")
	// The people of a group may publish and change what is there, and one person may add to it.
	seedGroup(t, e, "publishers", "Publishers", "custom", "self")
	for _, person := range []string{"guest", "looks-user"} {
		seedMembership(t, e, "publishers", person, "active")
	}
	writeGrant(t, e, auth.SubjectKindGroup, "publishers", auth.VerbExecute, "app:first/publish", auth.GrantAllow)
	writeGrant(t, e, auth.SubjectKindGroup, "publishers", auth.VerbUpdate, auth.ResourceData, auth.GrantAllow)
	writeGrant(t, e, auth.SubjectKindUser, "looks-coordinator", auth.VerbCreate, auth.ResourceData, auth.GrantAllow)

	for person, holds := range map[string]map[auth.VerbResource]bool{
		"guest": {
			{Verb: auth.VerbExecute, Resource: "app:first/publish"}: true,
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}:    true,
			{Verb: auth.VerbCreate, Resource: auth.ResourceData}:    false,
		},
		"looks-user": {
			{Verb: auth.VerbExecute, Resource: "app:first/publish"}: true,
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}:    true,
			{Verb: auth.VerbCreate, Resource: auth.ResourceData}:    false,
		},
		"looks-coordinator": {
			{Verb: auth.VerbCreate, Resource: auth.ResourceData}:  true,
			{Verb: auth.VerbUpdate, Resource: auth.ResourceData}:  false,
			{Verb: auth.VerbUpdate, Resource: auth.ResourceGroup}: false,
		},
	} {
		for how, calls := range calledAs(t, e, person) {
			for pair, held := range holds {
				require.Equal(t, held, e.OrganizationCapable(calls(), "self", pair.Verb, pair.Resource), "%s %s, %s %s", person, how, pair.Verb, pair.Resource)
			}
		}
	}
}

// The organization's records are of two sorts. A board is one that its app keeps, and is asked
// about with the right to change data. An item says itself which accounts it is shared with. A
// sheet names an account too, and is no record of it: nobody but its writer reads it. A bin is
// one that somebody besides its writer reads.
func TestAViewerChangesNoRecordOfTheOrganization(t *testing.T) {
	e, _ := lookersCast(t)
	takesOver(t, e)
	seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	for _, person := range []string{"looks-user", "works-user"} {
		admitToAccount(t, e, "client", person, auth.AccountMember)
	}
	shared := func(account, title string) map[string]any {
		return map[string]any{"title": title, "status": "open", "accountIds": []string{account}}
	}
	seeds := func(person string) {
		t.Helper()
		seedBoardFor(t, e, "board", "recipient", "self")
		seedBoardFor(t, e, "own-board", person, "self")
		seedRowIn(t, e, catalogItem, "item", "ownerUserId", userRef("recipient"), "self", shared("self", "as it was"))
		seedRowIn(t, e, catalogItem, "own-item", "ownerUserId", userRef(person), "self", shared("self", "as it was"))
		seedRowIn(t, e, catalogItem, "elsewhere", "ownerUserId", userRef(person), "client", shared("client", "as it was"))
		seedRowIn(t, e, catalogSheet, "own-sheet", "ownerUserId", userRef(person), "self", map[string]any{"body": "as it was"})
	}
	made := 0
	// writes answers whether each of these is stored, and holds that whoever is refused for being a
	// Viewer is told so.
	writes := func(ctx func() context.Context, person string) map[string]bool {
		t.Helper()
		seeds(person)
		made++
		fresh := person + time.Now().Format("-150405.000000")
		stored := map[string]bool{}
		for what, w := range map[string]struct {
			kind, id, field string
			row             map[string]any
		}{
			"changes a board":                    {catalogBoard, "board", "title", map[string]any{"title": "changed"}},
			"changes a board they made":          {catalogBoard, "own-board", "title", map[string]any{"title": "changed"}},
			"makes a board":                      {catalogBoard, "board" + fresh, "title", map[string]any{"title": "changed", "status": "live", "accountId": "self", "ownerUserId": person}},
			"changes an item":                    {catalogItem, "item", "title", map[string]any{"title": "changed"}},
			"changes an item of their own":       {catalogItem, "own-item", "title", map[string]any{"title": "changed"}},
			"makes an item":                      {catalogItem, "item" + fresh, "title", map[string]any{"title": "changed", "status": "open", "accountIds": []string{"self"}, "ownerUserId": person}},
			"moves an item of their own into it": {catalogItem, "elsewhere", "title", map[string]any{"title": "changed", "accountIds": []string{"self"}}},
			"changes a sheet of their own":       {catalogSheet, "own-sheet", "body", map[string]any{"body": "changed"}},
			"makes a sheet of their own":         {catalogSheet, "sheet" + fresh, "body", map[string]any{"body": "changed", "accountId": "self", "ownerUserId": person}},
			"makes a bin":                        {catalogBin, "bin" + fresh, "name", map[string]any{"name": "changed", "accountId": "self"}},
		} {
			err := organizationInsert(t, e, ctx(), w.kind, w.id, w.row)
			stored[what] = storedVersionOf(t, e, w.kind, w.id)[w.field] == "changed"
			require.Equal(t, stored[what], err == nil, "%s %s: %v", person, what, err)
			if err != nil {
				require.ErrorIs(t, err, ErrClientAccountViewer, "%s %s", person, what)
			}
		}
		return stored
	}
	all := map[string]bool{"changes a board": true, "changes a board they made": true, "makes a board": true, "changes an item": true,
		"changes an item of their own": true, "makes an item": true, "moves an item of their own into it": true,
		"changes a sheet of their own": true, "makes a sheet of their own": true, "makes a bin": true}
	// A person's own stay theirs to change where they are.
	looks := map[string]bool{"changes a board": false, "changes a board they made": false, "makes a board": false, "changes an item": false,
		"changes an item of their own": true, "makes an item": false, "moves an item of their own into it": false,
		"changes a sheet of their own": true, "makes a sheet of their own": true, "makes a bin": false}

	ways := func(person string) map[string]func() context.Context {
		ways := calledAs(t, e, person)
		session := ways["in a session of their own"]
		ways["in the server's code, in their session"] = func() context.Context { return auth.ContextWithInternalOrigin(session()) }
		return ways
	}
	for how, calls := range ways("works-user") {
		require.Equal(t, all, writes(calls, "works-user"), "a Member %s", how)
	}
	for how, calls := range ways("looks-user") {
		require.Equal(t, looks, writes(calls, "looks-user"), "a Viewer %s", how)
	}
	require.Equal(t, all, writes(func() context.Context {
		return auth.ContextWithUnattendedAccount(borrowedRequest(e, "looks-user"), "self")
	}, "looks-user"), "work that nobody does")

	// What they were given by name says which of the two they may.
	may := func(changes, makes bool) map[string]bool {
		return map[string]bool{"changes a board": changes, "changes a board they made": changes, "makes a board": makes, "changes an item": changes,
			"changes an item of their own": true, "makes an item": makes, "moves an item of their own into it": makes,
			"changes a sheet of their own": true, "makes a sheet of their own": true, "makes a bin": makes}
	}
	session := ways("looks-user")["in a session of their own"]
	writeGrant(t, e, auth.SubjectKindUser, "looks-user", auth.VerbUpdate, auth.ResourceData, auth.GrantAllow)
	require.Equal(t, may(true, false), writes(session, "looks-user"), "a Viewer who may change data")
	writeGrant(t, e, auth.SubjectKindUser, "looks-user", auth.VerbCreate, auth.ResourceData, auth.GrantAllow)
	require.Equal(t, may(true, true), writes(session, "looks-user"), "a Viewer who may add to it too")
}

// Taking the two owners apart places nobody. Until the organization says more, everybody has the
// place there that their role names, and a role that was made on the instance names none.
func TestARoleMadeOnTheInstanceStandsForAViewerUntilTheOrganizationSaysMore(t *testing.T) {
	e, _ := lookersCast(t)
	changes := func(person string) (changed bool) {
		t.Helper()
		for how, calls := range calledAs(t, e, person) {
			seedRowIn(t, e, catalogItem, "item", "ownerUserId", userRef("operator"), "self", map[string]any{"title": "as it was", "status": "open", "accountIds": []string{"self"}})
			_ = organizationInsert(t, e, calls(), catalogItem, "item", map[string]any{"title": "changed"})
			changed = storedVersionOf(t, e, catalogItem, "item")["title"] == "changed"
			require.Equal(t, changed, e.OrganizationCapable(calls(), "self", auth.VerbUpdate, auth.ResourceData), "%s %s", person, how)
		}
		return changed
	}
	require.True(t, changes("works-user"))
	require.True(t, changes("works-coordinator"))
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	require.True(t, changes("works-user"))
	require.False(t, changes("works-coordinator"))
	handOn(t, e, "organization", "operator", "recipient")
	require.False(t, changes("works-coordinator"))
	givesPlace(t, e, auth.AccountMember, "works-coordinator")
	require.True(t, changes("works-coordinator"))
}

// A record that two accounts share is changed by whoever may change it in one of them.
func TestARecordOfTwoAccountsIsChangedByWhoeverMayInOne(t *testing.T) {
	e, _ := lookersCast(t)
	takesOver(t, e)
	seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	for person, in := range map[string]auth.AccountRole{"looks-user": auth.AccountMember, "looks-coordinator": auth.AccountViewer} {
		admitToAccount(t, e, "client", person, in)
		ways := calledAs(t, e, person)
		delete(ways, "with their badge, at a terminal for coordinators") // where a Member of the other counts as a Viewer too
		for how, calls := range ways {
			for title, accounts := range map[string][]string{"shared": {"self", "client"}, "the other way": {"client", "self"}, "the organization's": {"self"}} {
				seedRowIn(t, e, catalogItem, title, "ownerUserId", userRef("recipient"), "", map[string]any{"title": "as it was", "status": "open", "accountIds": accounts})
				err := organizationInsert(t, e, calls(), catalogItem, title, map[string]any{"title": "changed"})
				if in == auth.AccountMember && len(accounts) == 2 {
					require.NoError(t, err, "%s %s: %s", person, how, title)
					continue
				}
				require.ErrorIs(t, err, ErrClientAccountViewer, "%s %s: %s", person, how, title)
			}
		}
	}
}

// A session that is open keeps the role that its person signed in with, until it is noticed that
// they have another or are suspended. It keeps their place in the organization too: a Viewer goes
// on looking, however they came, and a Member goes on working.
func TestAViewerOnlyLooksForAsLongAsTheirSessionIsOpen(t *testing.T) {
	e, _ := lookersCast(t)
	takesOver(t, e)
	comes(t, e, "invited-viewer", auth.AccountViewer, "recipient")
	comes(t, e, "invited-member", auth.AccountMember, "recipient")
	comesBy(t, e, "by-a-link", "invitation")
	seedPrincipal(t, e, "by-a-link", "coordinator") // who signed in with a role that stands for a Viewer's place
	for person, signedInAs := range map[string]auth.Role{
		"looks-user": auth.RoleWriter, "invited-viewer": auth.RoleWriter, "by-a-link": "coordinator",
		"works-user": auth.RoleWriter, "invited-member": auth.RoleWriter,
	} {
		looks := person != "works-user" && person != "invited-member"
		open := func() context.Context { return ownSession(t, e, person, signedInAs) }
		holds := func(when string) {
			t.Helper()
			for _, verb := range []string{auth.VerbCreate, auth.VerbUpdate} {
				require.Equal(t, !looks, e.OrganizationCapable(open(), "self", verb, auth.ResourceData), "%s, %s: %s data", person, when, verb)
			}
		}
		handles := func() bool { return e.AccountBulkAccess(open(), "self") }
		holds("as they signed in")
		require.Equal(t, !looks, handles(), person)
		for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleDeveloper} {
			seedPrincipal(t, e, person, role)
			holds("now an operator of the instance")
			require.Equal(t, !looks, handles(), "%s, now an operator of the instance", person)
		}
		seedAuthorityFixture(t, e, conceptIdentityUser, person, map[string]any{
			"displayName": person, "primaryEmail": person + "@example.test", "role": string(signedInAs), "active": false,
		})
		holds("suspended")
		require.False(t, handles(), "%s, suspended", person)
	}
}

// While it cannot be read what somebody is in the organization, they may be a Viewer. So what only
// more than a viewer's role gives them waits, and whoever listens for it hears that a read failed.
func TestAViewerChangesNothingWhileAReadFails(t *testing.T) {
	e, _ := lookersCast(t)
	takesOver(t, e)
	seeds := func() {
		seedRowIn(t, e, catalogItem, "item", "ownerUserId", userRef("recipient"), "self", map[string]any{"title": "as it was", "status": "open", "accountIds": []string{"self"}})
		seedBoardFor(t, e, "board", "recipient", "self")
	}
	seeds()
	e.database().AddQueryHook(&readThatFails{})
	fresh := 0
	// writes tries this for them, while the read fails that failing names. A new record that names
	// no account takes the one its writer is in.
	var newest map[string]any
	writes := func(person, what string, calls func() context.Context, failing *readThatFails) (stored bool, told, unread error) {
		t.Helper()
		w := map[string]struct {
			kind, id string
			row      map[string]any
		}{
			"changes an item": {catalogItem, "item", map[string]any{"title": "changed"}},
			"changes a board": {catalogBoard, "board", map[string]any{"title": "changed"}},
			"makes an item":   {catalogItem, "", map[string]any{"title": "changed", "status": "open"}},
			"makes a board":   {catalogBoard, "", map[string]any{"title": "changed", "status": "live", "accountId": "self", "ownerUserId": person}},
		}[what]
		if w.id == "" {
			fresh++
			w.id = fmt.Sprintf("new-%d", fresh)
		}
		ctx, failures := auth.ContextWithReadFailures(context.WithValue(calls(), readThatFailsKey{}, failing))
		told = organizationInsert(t, e, ctx, w.kind, w.id, w.row)
		newest = storedVersionOf(t, e, w.kind, w.id)
		return newest["title"] == "changed", told, failures.Err()
	}
	for _, what := range []string{"changes an item", "changes a board", "makes an item", "makes a board"} {
		for how, calls := range calledAs(t, e, "looks-user") {
			counted := &readThatFails{}
			stored, told, unread := writes("looks-user", what, calls, counted)
			require.False(t, stored)
			require.ErrorIs(t, told, ErrClientAccountViewer)
			require.NoError(t, unread)
			for at := int64(1); at <= counted.seen.Load(); at++ {
				failing := &readThatFails{}
				failing.at.Store(at)
				stored, told, _ := writes("looks-user", what, calls, failing)
				require.False(t, stored, "%s %s, while read %d fails", what, how, at)
				require.Error(t, told)
			}
		}
		// Whoever is a Member is never told then that they are a Viewer. And what they make is stored
		// while only the account that they are in cannot be read, for the assignment to file.
		for how, calls := range calledAs(t, e, "works-user") {
			seeds()
			counted, waits, unfiled := &readThatFails{}, 0, 0
			stored, told, unread := writes("works-user", what, calls, counted)
			require.True(t, stored, "%s %s: %v", what, how, told)
			require.NoError(t, unread)
			for at := int64(1); at <= counted.seen.Load(); at++ {
				seeds()
				failing := &readThatFails{}
				failing.at.Store(at)
				if stored, told, unread := writes("works-user", what, calls, failing); !stored {
					waits++
					require.NotErrorIs(t, told, ErrClientAccountViewer, "%s %s, while read %d fails", what, how, at)
					require.True(t, unread != nil || errors.Is(told, context.Canceled), "%s %s, while read %d fails: %v", what, how, at, told)
				} else if newest[accountField] == nil {
					unfiled++
					require.Error(t, unread, "%s %s, while read %d fails", what, how, at)
				}
			}
			require.NotZero(t, waits)
			require.Equal(t, what == "makes an item", unfiled > 0, "%s %s", what, how)
		}
	}

	// A right waits as well.
	calls := calledAs(t, e, "works-user")["in a session of their own"]
	holds := func(failing *readThatFails) (bool, error) {
		ctx, failures := auth.ContextWithReadFailures(context.WithValue(calls(), readThatFailsKey{}, failing))
		return e.OrganizationCapable(ctx, "self", auth.VerbExecute, "app:first/publish"), failures.Err()
	}
	counted, waits := &readThatFails{}, 0 // whoever listens hears that a read failed
	held, unread := holds(counted)
	require.True(t, held)
	require.NoError(t, unread)
	for at := int64(1); at <= counted.seen.Load(); at++ {
		failing := &readThatFails{}
		failing.at.Store(at)
		if held, unread := holds(failing); !held {
			waits++
			require.Error(t, unread, "read %d", at)
		}
	}
	require.NotZero(t, waits)
}

// A node that is about to stop has no database to ask any more. To a call that is still under way
// that is a read that failed, like any other.
func TestWithNoDatabaseToAskThePrimaryAccountIsUnread(t *testing.T) {
	e := stampEngine(t)
	ctx, failures := auth.ContextWithReadFailures(borrowedRequest(e, "somebody"))
	row, err := e.primaryAccountRow(ctx)
	require.Error(t, err)
	require.Empty(t, row)
	require.Error(t, failures.Err())
}

// A place in the organization is a person's. Whoever is none is not taken for a Viewer, also not
// while nobody's place can be read. An operator of the instance is held to theirs by another rule.
// And where the organization is not set up there is no place to have.
func TestWhomTheRuleForViewersLeavesOut(t *testing.T) {
	bare, _, _ := hierarchyFixture(t)
	_, found, err := authorityRow(context.Background(), bare.database(), conceptAccount, "self")
	require.NoError(t, err)
	require.False(t, found, "the premise")
	require.False(t, bare.looksOnly(ownSession(t, bare, "member", clientOwnerRole), "self"))

	e, _ := lookersCast(t)
	takesOver(t, e)
	seedPrincipal(t, e, "looks-developer", auth.RoleDeveloper)
	givesPlace(t, e, auth.AccountViewer, "looks-developer")
	request := func() context.Context { return contextWithAccountScopeMemo(context.Background(), e) }
	key := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	unreadable := &blindTo{names: []string{"'" + conceptAccount + "'"}}
	e.database().AddQueryHook(unreadable)
	t.Cleanup(func() { unreadable.while.Store(false) })
	for _, now := range []bool{false, true} {
		unreadable.while.Store(now)
		for who, calls := range map[string]context.Context{
			"nobody":                      request(),
			"a visitor":                   auth.ContextWithAnonymousActor(request()),
			"a connector":                 auth.ContextWithConnectorActor(request(), "probe"),
			"the instance itself":         auth.ContextWithSystemActor(request(), "handles-it"),
			"whoever holds the key of it": auth.ContextWithAccess(auth.ContextWithClaims(request(), key), auth.FallbackFromClaims(key)),
			"an operator who is a Viewer": ownSession(t, e, "looks-developer", auth.RoleDeveloper),
			"work for them":               borrowedRequest(e, "looks-developer"),
		} {
			require.False(t, e.looksOnly(calls, "self"), "%s, while the account cannot be read: %v", who, now)
		}
		require.True(t, e.looksOnly(ownSession(t, e, "looks-user", auth.RoleWriter), "self"))
		require.Equal(t, now, e.looksOnly(ownSession(t, e, "works-user", auth.RoleWriter), "self"))
	}
	require.NotZero(t, unreadable.hit.Load())
	unreadable.while.Store(false)

	// In a client's account the place there counts, whatever the one in the organization is.
	seedAccountOwnedBy(t, e, "operator", auth.RoleOwner, "client", "Client")
	admitToAccount(t, e, "client", "looks-user", auth.AccountMember)
	for how, calls := range calledAs(t, e, "looks-user") {
		require.True(t, e.looksOnly(calls(), conceptAccount+":self"), how)
		require.False(t, e.looksOnly(calls(), "client"), how)
	}
	for account, holds := range map[string]bool{"self": false, "client": true} {
		calls := ownSession(t, e, "looks-user", auth.RoleWriter)
		require.Equal(t, holds, e.OrganizationCapable(calls, account, auth.VerbExecute, "app:first/publish"), account)
	}
}

// While one person owns both, whoever calls is asked about nothing but the primary account's own
// row, and that is read once for a request.
func TestWhileOnePersonOwnsBothWhoOnlyLooksIsReadFromOneRow(t *testing.T) {
	e, _ := lookersCast(t)
	e.database().AddQueryHook(&readThatFails{})
	for _, person := range []string{"works-user", "works-coordinator"} {
		counted := &readThatFails{}
		ctx := context.WithValue(ownSession(t, e, person, storedRole(t, e, person)), readThatFailsKey{}, counted)
		require.False(t, e.looksOnly(ctx, "self"))
		require.Equal(t, int64(1), counted.seen.Load(), person)
		e.accountScopeFor(ctx) // which asks the same row how they came into the organization
		before := counted.seen.Load()
		again := context.WithValue(ownSession(t, e, person, storedRole(t, e, person)), readThatFailsKey{}, counted)
		e.accountScopeFor(again)
		scope := counted.seen.Load() - before
		require.False(t, e.looksOnly(again, "self"))
		require.Equal(t, before+scope, counted.seen.Load(), "%s, whose scope is known", person)
	}
}

// Whoever becomes a Viewer has other rights than before, and an open client learns it by the
// revision of them.
func TestAChangeBetweenViewerAndMemberMovesTheRevision(t *testing.T) {
	e, other := lookersCast(t)
	takesOver(t, e)
	revision := func(user string) string {
		t.Helper()
		rev, err := other.AccessRevision(context.Background(), user, storedRole(t, e, user), 0)
		require.NoError(t, err)
		return rev
	}
	member := revision("works-user")
	require.Equal(t, member, revision("works-user"))
	givesPlace(t, e, auth.AccountViewer, "works-user")
	viewer := revision("works-user")
	require.NotEqual(t, member, viewer)
	givesPlace(t, e, auth.AccountMember, "works-user")
	require.Equal(t, member, revision("works-user"))
}

// The tools that handle an account at once ask nothing about each of its records. So in an
// organization with an owner of its own they are for whoever has more than a Viewer's place there:
// not for a Viewer, and not for an operator whom nobody there took in. A record that names no
// account counts as one of the organization's.
func TestTheRecordsOfAnOrganizationWithAnOwnerOfItsOwnAreHandledAtOnceByItsMembers(t *testing.T) {
	e, other := lookersCast(t)
	ctx := context.Background()
	_, order, err := assignmentConcepts()
	require.NoError(t, err)
	require.NoError(t, ensureAssignmentProgressRows(ctx, e.database(), order))
	seedPrincipal(t, e, "looks-developer", auth.RoleDeveloper)
	seedPrincipal(t, e, "newcomer", auth.RoleDeveloper)
	seedAccountOwnedBy(t, e, "looks-developer", auth.RoleDeveloper, "client", "Client")
	seedGroup(t, e, "acct-client", "Client", "account", "client")
	comes(t, e, "invited-member", auth.AccountMember, "operator")
	comesBy(t, e, "by-the-domain", "domain")
	badge := func(user, terminal string) func() context.Context {
		return func() context.Context { return badgeAt(t, e, user, terminal) }
	}
	session := func(user string) func() context.Context {
		return func() context.Context { return ownSession(t, e, user, storedRole(t, e, user)) }
	}
	work := func(user string) func() context.Context {
		return func() context.Context { return borrowedRequest(e, user) }
	}
	operatorClaims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	people := map[string]struct {
		asks     func() context.Context
		separate bool
	}{
		"its owner, a viewer of the instance":       {session("recipient"), true},
		"work for its owner":                        {work("recipient"), true},
		"a Developer there":                         {session("staff"), true},
		"a Developer there, with their badge":       {badge("staff", "developer"), true},
		"the same, at a terminal for viewers":       {badge("staff", "viewer"), false},
		"a Member":                                  {session("works-user"), true},
		"a Member who came by an invitation":        {session("invited-member"), true},
		"work for them":                             {work("invited-member"), true},
		"the same person, with their badge":         {badge("invited-member", "developer"), true},
		"the same, at a terminal for coordinators":  {badge("invited-member", "coordinator"), false},
		"a Member who came by the domain":           {session("by-the-domain"), true},
		"a Viewer":                                  {session("looks-user"), false},
		"work for a Viewer":                         {work("looks-user"), false},
		"a Viewer, who develops on the instance":    {session("looks-developer"), false},
		"the instance's owner, who has no place":    {session("operator"), false},
		"work for the instance's owner":             {work("operator"), false},
		"an operator who came after the separation": {session("newcomer"), false},
		"the instance itself":                       {func() context.Context { return auth.ContextWithSystemActor(ctx, "handles-it") }, true},
		"whoever holds the key of the instance": {func() context.Context {
			return contextWithAccountScopeMemo(auth.ContextWithAccess(auth.ContextWithClaims(ctx, operatorClaims), auth.FallbackFromClaims(operatorClaims)), e)
		}, true},
	}
	for who, p := range people {
		require.True(t, e.AccountBulkAccess(p.asks(), "self"), "one person owns both: %s", who)
	}

	require.NoError(t, e.SeparateOwnership(ctx, nothingToRecord))
	handOn(t, e, "organization", "operator", "recipient")
	givesPlace(t, e, auth.AccountViewer, "looks-user", "looks-developer")
	givesPlace(t, e, auth.AccountMember, "works-user")
	_, err = accessChange(t, e, "recipient", "viewer", "self", map[string]any{"operation": "members", "userIds": []string{"newcomer"}, "remove": true})
	require.NoError(t, err)
	for who, p := range people {
		require.Equal(t, p.separate, e.AccountBulkAccess(p.asks(), "self"), who)
		asks := context.WithValue(p.asks(), accountScopeMemoKey{}, &accountScopeMemo{engine: other})
		require.Equal(t, p.separate, other.AccountBulkAccess(asks, "v1:accounts:account:self"), "%s, on the other replica", who)
	}

	// They own an account beside it, and move nothing between the two.
	rows := map[string]string{"in-it": "self", "in-none": "", "beside-it": "client"}
	for id, account := range rows {
		seedRowIn(t, e, catalogItem, id, "ownerUserId", userRef("recipient"), account, map[string]any{"title": id, "status": "open"})
	}
	moves := func(by func() context.Context, id, to string) (MoveResult, error) {
		return e.MoveAccountRows(by(), e.database(), MoveRequest{Rows: []AccountRowRef{{Concept: catalogItem, ID: catalogItem + ":" + id}}, To: to, By: "whoever"})
	}
	viewer := session("looks-developer")
	for _, id := range []string{"in-it", "in-none"} {
		moved, err := moves(viewer, id, "client")
		require.NoError(t, err)
		require.Empty(t, moved.Moved, id)
		require.Equal(t, []MoveRefusal{{Concept: catalogItem, ID: catalogItem + ":" + id, Reason: moveRefusedNotFound}}, moved.Refused)
	}
	_, err = moves(viewer, "beside-it", "self")
	require.ErrorIs(t, err, ErrOrganizationRowForbidden)
	for id, account := range rows {
		require.Equal(t, account, bareAccount(storedVersionOf(t, e, catalogItem, id)["accountId"]), id)
	}

	givesPlace(t, e, auth.AccountDeveloper, "looks-developer")
	for id, to := range map[string]string{"in-it": "client", "in-none": "client", "beside-it": "self"} {
		moved, err := moves(viewer, id, to)
		require.NoError(t, err)
		require.Empty(t, moved.Refused, id)
		require.Equal(t, to, bareAccount(storedVersionOf(t, e, catalogItem, id)["accountId"]), id)
	}
	admitToAccount(t, e, "client", "invited-member", auth.AccountDeveloper)
	moved, err := moves(session("invited-member"), "beside-it", "client")
	require.NoError(t, err)
	require.Empty(t, moved.Refused)
	require.Equal(t, "client", bareAccount(storedVersionOf(t, e, catalogItem, "beside-it")["accountId"]))
}
