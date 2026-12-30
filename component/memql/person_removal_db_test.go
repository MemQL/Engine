package memql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// teamToLeave is a team with a Manager, a member of the Manager's with a role and a permission
// of their own, and the ids of two roles.
func teamToLeave(t *testing.T) (e, other *MemQLEngine, reads, publishes string) {
	t.Helper()
	e, other, _ = boundaryFixture(t)
	firstApp(t)
	placesDecide(t, e)
	reads, publishes = teamRole(t, e, "primary-owner", "Reads", "first/see"), teamRole(t, e, "primary-owner", "Publishes", "first/publish")
	changePerson(t, e, "stranger", `{place: "manager"}`)
	joins(t, e, "member", "stranger", reads)
	setTick(t, e, "member", "first/publish", true)
	seedPasskey(t, e, "primary-owner", "owners")
	return e, other, reads, publishes
}

// joins makes somebody who is stored a member with a role, whom by brought in.
func joins(t *testing.T, e *MemQLEngine, person, by, role string) {
	t.Helper()
	changePerson(t, e, person, fmt.Sprintf(`{place: "member", broughtInBy: %q}`, by))
	seedPlaceIn(t, e, person, "acct-self", "self", "active")
	giveRole(t, e, person, role, true)
}

func newMember(t *testing.T, e *MemQLEngine, person, by, role string) {
	t.Helper()
	seedPrincipal(t, e, person, "viewer")
	joins(t, e, person, by, role)
}

// removes takes somebody off with what the check said, the Manager with the Owner's passkey.
func removes(e *MemQLEngine, by, person string, keep []string) (Removal, error) {
	if team, err := e.readTeam(context.Background()); err != nil {
		return Removal{}, err
	} else if manager, there := team.theManager(); there && manager.ID == person && by == "primary-owner" {
		act := ManagerAct{Actor: by, Passkey: "owners", Remove: true, Keep: keep}
		is, err := e.CheckStepDown(context.Background(), act)
		if err != nil {
			return is, err
		}
		act.Revision = is.Revision
		return is, e.StepDown(context.Background(), act)
	}
	is, err := e.CheckRemoval(context.Background(), by, person)
	if err != nil {
		return is, err
	}
	return e.RemovePerson(context.Background(), by, RemovalRequest{Person: person, Keep: keep, Revision: is.Revision})
}

func refusedWith(t *testing.T, code string, err error, why ...any) {
	t.Helper()
	var no *RoleRefusal
	require.ErrorAs(t, err, &no, why...)
	require.Equal(t, code, no.Code, why...)
}

func seedInvitationBy(t *testing.T, e *MemQLEngine, id, by, status string, roles ...string) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityInvitation, id, map[string]any{
		"kind": "user", "status": status, "active": status == "pending", "inviterId": userRef(by), "inviteeEmail": id + "@example.test",
		"inviteeRole": "viewer", "accountRole": "viewer", "accountId": "self", "roleIds": roles, "tokenHash": "hash-" + id, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
}

func logged(t *testing.T, e *MemQLEngine, action string) (entries []map[string]any) {
	t.Helper()
	rows, err := authorityRows(context.Background(), e.database(), conceptIdentityAuditEvent)
	require.NoError(t, err)
	for _, row := range rows {
		if entry := accountRowPayload(row); entry["action"] == action {
			entries = append(entries, entry)
		}
	}
	return entries
}

// WHOEVER IS REMOVED HAS NOTHING ANY MORE, at once and on every node: no place, no role, no
// permission, no key, no session, no connection and no invitation of theirs. Their row says
// what they had.
func TestWhoeverIsRemovedHasNothingAnyMore(t *testing.T) {
	for _, by := range []string{"primary-owner", "stranger"} {
		for _, suspended := range []bool{false, true} {
			t.Run(fmt.Sprintf("by %s, suspended %t", by, suspended), func(t *testing.T) {
				e, other, reads, _ := teamToLeave(t)
				stillGood := seedAccessOf(t, e, "member")
				require.NotEmpty(t, stillGood())
				seedPlaceIn(t, e, "member", "team-in-self", "self", "active")
				seedInvitationBy(t, e, "sent", "member", "pending", reads)
				seedInvitationBy(t, e, "by-another", "primary-owner", "pending", reads)
				seedInvitationBy(t, e, "accepted", "member", "accepted", reads)
				signedInOn(t, e, "member")
				if suspended {
					changePerson(t, e, "member", `{active: false, suspendedAt: "2026-12-01T10:00:00Z", suspendedReason: "a while"}`)
				}
				RegisterGoesOn("first", func(_ context.Context, _ *sql.DB, people []string) (map[string][]GoesOn, error) {
					assert.Equal(t, []string{"member"}, people)
					return map[string][]GoesOn{"member": {{Kind: "website", ID: "w", Name: "Shop", Says: "It is built from code that is read as this person."}}}, nil
				})
				t.Cleanup(func() { UnregisterGoesOn("first") })

				check, err := e.CheckRemoval(context.Background(), by, userRef("member"))
				require.NoError(t, err)
				require.Equal(t, []GoesOn{{App: "first", Kind: "website", ID: "w", Name: "Shop", Says: "It is built from code that is read as this person."}}, check.GoesOn)
				require.Equal(t, []int{4, 2, 1, 1}, []int{check.Keys, check.Sessions, check.Connections, check.Invitations})
				require.NotEmpty(t, stillGood(), "a check changes nothing")
				done, err := e.RemovePerson(context.Background(), by, RemovalRequest{Person: "member", Revision: check.Revision})
				require.NoError(t, err)
				require.Equal(t, []int{4, 2, 1, 1}, []int{done.Keys, done.Sessions, done.Connections, done.Invitations})

				require.Empty(t, stillGood())
				for _, on := range []*MemQLEngine{e, other} {
					standing, err := on.StandingOf(context.Background(), "member")
					require.NoError(t, err)
					require.Equal(t, auth.Standing{}, standing)
				}
				row := storedUserPayload(t, e, "member")
				require.Equal(t, []any{false, nil, "", "", by, "member", []any{reads}, []any{"first/publish"}},
					[]any{row["active"], row["place"], row["suspendedAt"], row["suspendedReason"], row["removedBy"], row["removedPlace"], row["removedRoles"], row["removedPermissions"]})
				at, kept := dayOf(row["removedAt"])
				require.True(t, kept)
				require.WithinDuration(t, time.Now(), at, time.Minute)
				_, err = signInOn(t, e, "member", nil)
				require.Error(t, err)
				for id, status := range map[string]string{"sent": "dismissed", "by-another": "pending", "accepted": "accepted"} {
					require.Equal(t, status, shownRow(t, e, conceptIdentityInvitation, id)["status"], id)
				}
				for _, group := range []string{"acct-self", "team-in-self"} {
					membership, _ := membershipPayload(t, e, group, "member")
					require.Equal(t, "removed", membership["status"], group)
				}
				entries := logged(t, e, personRemoved)
				require.Len(t, entries, 1)
				require.Equal(t, []any{"member", userRef(by), "success"}, []any{entries[0]["targetId"], entries[0]["actorUserId"], entries[0]["outcome"]})
				detail := entries[0]["detail"].(map[string]any)
				require.Equal(t, []any{"member", []any{map[string]any{"roleId": reads, "name": "Reads"}}, []any{"first/publish"}}, []any{detail["place"], detail["roles"], detail["permissions"]})

				_, err = removes(e, by, "member", nil)
				refusedWith(t, "removal_done", err)
			})
		}
	}
}

func TestWhoRemovesWhom(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	newMember(t, e, "second-manager", "primary-owner", reads)
	giveRole(t, e, "second-manager", reads, false)
	changePerson(t, e, "second-manager", `{place: "manager"}`)
	newMember(t, e, "taken-out", "primary-owner", reads)
	seedPlaceIn(t, e, "taken-out", "acct-self", "self", "removed")
	versions := allRowVersions(t, e)
	for _, no := range []struct{ by, person, code string }{
		{"member", "stranger", "removal_not_yours"},
		{"member", "member", "removal_not_yours"},
		{"nobody", "member", "removal_not_yours"},
		{"stranger", "stranger", "removal_own"},
		{"primary-owner", "primary-owner", "removal_own"},
		{"stranger", "primary-owner", "removal_owner"},
		{"stranger", "second-manager", "removal_manager"},
		{"primary-owner", "second-manager", "removal_by_passkey"},
		{"stranger", "nobody", "removal_unknown_person"},
		{"primary-owner", "client-owner", "removal_not_on_team"},
		{"stranger", "taken-out", "removal_not_on_team"},
	} {
		_, err := e.CheckRemoval(context.Background(), no.by, no.person)
		refusedWith(t, no.code, err, no.by+" removes "+no.person)
		_, err = e.RemovePerson(context.Background(), no.by, RemovalRequest{Person: no.person})
		refusedWith(t, no.code, err, no.by+" removes "+no.person)
	}
	require.Equal(t, versions, allRowVersions(t, e), "nothing is stored")
	_, err := removes(e, "primary-owner", "taken-out", nil)
	require.NoError(t, err)
	require.NotEmpty(t, storedUserPayload(t, e, "taken-out")["removedAt"])
}

// What somebody confirms is what they saw.
func TestARemovalIsOfWhatWasSeen(t *testing.T) {
	e, _, _, publishes := teamToLeave(t)
	ctx := context.Background()
	things, unread := map[string][]GoesOn{}, error(nil)
	RegisterGoesOn("first", func(ctx context.Context, db *sql.DB, people []string) (map[string][]GoesOn, error) {
		// It reads in the database of the node that asks.
		var there int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE id = $1`, conceptIdentityUser+":"+people[0]).Scan(&there))
		require.Equal(t, 1, there)
		return things, unread
	})
	t.Cleanup(func() { UnregisterGoesOn("first") })
	for name, changes := range map[string]func(){
		"another role":                func() { giveRole(t, e, "member", publishes, true) },
		"another permission":          func() { setTick(t, e, "member", "first/publish", false) },
		"something more that goes on": func() { things = map[string][]GoesOn{"member": {{Kind: "website", ID: "w"}}} },
	} {
		is, err := e.CheckRemoval(ctx, "primary-owner", "member")
		require.NoError(t, err)
		changes()
		versions := allRowVersions(t, e)
		_, err = e.RemovePerson(ctx, "primary-owner", RemovalRequest{Person: "member", Revision: is.Revision})
		refusedWith(t, "roles_look_again", err, name)
		require.Equal(t, versions, allRowVersions(t, e), name)
	}
	is, err := e.CheckRemoval(ctx, "primary-owner", "member")
	require.NoError(t, err)
	unread = errors.New("the app is away")
	var try *BuiltinRefusal
	_, err = e.CheckRemoval(ctx, "primary-owner", "member")
	require.ErrorAs(t, err, &try)
	_, err = e.RemovePerson(ctx, "primary-owner", RemovalRequest{Person: "member", Revision: is.Revision})
	require.ErrorAs(t, err, &try)
	require.Equal(t, CodeAccessUnavailable, try.Code)
}

// WHOM A MANAGER BROUGHT IN goes with them, but for whom the Owner keeps. Where the Owner said
// nothing of them, they have seven days.
func TestWhomAManagerBroughtIn(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	newMember(t, e, "helper", "stranger", reads)
	newMember(t, e, "of-the-owner", "primary-owner", reads)
	is, err := e.CheckStepDown(context.Background(), ManagerAct{Actor: "primary-owner", Remove: true})
	require.NoError(t, err)
	names := func(people []LeavingPerson) (out []string) {
		for _, one := range people {
			out = append(out, one.ID)
		}
		return out
	}
	require.ElementsMatch(t, []string{"helper", "member"}, names(is.BroughtIn))
	_, err = removes(e, "primary-owner", "stranger", []string{"of-the-owner"})
	refusedWith(t, "removal_not_brought_in", err)

	_, err = removes(e, "primary-owner", "stranger", []string{userRef("helper")})
	require.NoError(t, err)
	at := func(person string) auth.Place {
		standing, err := e.StandingOf(context.Background(), person)
		require.NoError(t, err)
		return standing.Place
	}
	require.Equal(t, []auth.Place{"", "", auth.PlaceMember, auth.PlaceMember}, []auth.Place{at("stranger"), at("member"), at("helper"), at("of-the-owner")})
	require.Equal(t, []any{"primary-owner", ""}, []any{storedUserPayload(t, e, "helper")["broughtInBy"], storedUserPayload(t, e, "helper")["leavesAt"]})
	require.Equal(t, "manager", storedUserPayload(t, e, "stranger")["removedPlace"])
	require.Len(t, logged(t, e, personRemoved), 2)
	require.Len(t, logged(t, e, personKept), 1)
}

func TestWhoeverIsNotKeptGoesAfterSevenDays(t *testing.T) {
	e, other, reads, _ := teamToLeave(t)
	ctx := context.Background()
	for _, person := range []string{"helper", "kept", "becomes-manager"} {
		newMember(t, e, person, "stranger", reads)
	}
	_, err := removes(e, "primary-owner", "stranger", nil)
	require.NoError(t, err)
	_, leaving, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	require.Len(t, leaving, 4)
	for _, one := range leaving {
		require.WithinDuration(t, time.Now().Add(StaysWithoutManager), one.LeavesAt, time.Minute)
		require.Equal(t, "stranger", one.BroughtBy)
	}
	removed, err := e.RemoveWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Zero(t, removed, "nobody before their day")

	refusedWith(t, "keep_not_yours", e.KeepPeople(ctx, "helper", []string{"helper"}))
	refusedWith(t, "keep_nobody", e.KeepPeople(ctx, "primary-owner", nil))
	refusedWith(t, "keep_not_leaving", e.KeepPeople(ctx, "primary-owner", []string{"kept", "primary-owner"}))
	require.NoError(t, e.KeepPeople(ctx, "primary-owner", []string{userRef("kept"), "kept"}))
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	for _, person := range []string{"helper", "member"} {
		changePerson(t, e, person, fmt.Sprintf(`{leavesAt: %q}`, past))
	}
	changePerson(t, e, "becomes-manager", fmt.Sprintf(`{leavesAt: %q, place: "manager"}`, past))

	// Two nodes at once take off each of them once.
	counts := make(chan int, 2)
	for _, on := range []*MemQLEngine{e, other} {
		go func() {
			removed, err := on.RemoveWhoeverIsDue(ctx)
			assert.NoError(t, err)
			counts <- removed
		}()
	}
	require.Equal(t, 2, <-counts+<-counts)
	for person, place := range map[string]auth.Place{"helper": "", "member": "", "kept": auth.PlaceMember, "becomes-manager": auth.PlaceManager} {
		standing, err := e.StandingOf(ctx, person)
		require.NoError(t, err)
		require.Equal(t, place, standing.Place, person)
	}
	entries := slices.DeleteFunc(logged(t, e, personRemoved), func(entry map[string]any) bool { return entry["actorUserId"] != "" })
	require.Len(t, entries, 2)
	require.Equal(t, "engine", entries[0]["detail"].(map[string]any)["actor"])
}

// WHOEVER IS BROUGHT BACK is a member with the roles that are named then. What they had before
// is shown, and gives nothing.
func TestSomebodyIsBroughtBack(t *testing.T) {
	e, _, reads, publishes := teamToLeave(t)
	ctx := context.Background()
	stillGood := seedAccessOf(t, e, "member")
	_, err := removes(e, "stranger", "member", nil)
	require.NoError(t, err)
	was := func(person string) RemovedPerson {
		t.Helper()
		removed, _, err := e.PeopleOffTheTeam(ctx)
		require.NoError(t, err)
		at := slices.IndexFunc(removed, func(one RemovedPerson) bool { return one.ID == person })
		require.GreaterOrEqual(t, at, 0, "%v", removed)
		return removed[at]
	}
	is := was("member")
	require.Equal(t, []any{"member@example.test", auth.PlaceMember, "stranger", false, []string{reads}, []string{"first/publish"}},
		[]any{is.Address, is.Place, is.RemovedBy, is.Left, roleIDs(is.Roles), is.Permissions})
	require.Equal(t, is.RemovedAt.Add(RemovedDataStays), is.Erased)

	back := func(by string, roles ...string) error {
		_, err := e.BringBack(ctx, by, userRef("member"), roles, was("member").Revision)
		return err
	}
	versions := allRowVersions(t, e)
	refusedWith(t, "return_not_yours", back("developer-a", reads))
	refusedWith(t, "role_missing", back("stranger"))
	refusedWith(t, "role_unknown", back("stranger", "not-here"))
	_, err = e.BringBack(ctx, "stranger", "member", []string{reads}, "another")
	refusedWith(t, "roles_look_again", err)
	_, err = e.BringBack(ctx, "stranger", "helper", []string{reads}, "")
	refusedWith(t, "return_unknown_person", err)
	_, err = e.BringBack(ctx, "primary-owner", "stranger", []string{reads}, "")
	refusedWith(t, "return_not_removed", err)
	require.Equal(t, versions, allRowVersions(t, e))

	require.NoError(t, back("stranger", publishes))
	now, err := e.PersonsTicks(ctx, "member")
	require.NoError(t, err)
	require.Equal(t, []any{auth.PlaceMember, []string{publishes}, 0}, []any{now.Standing.Place, roleIDs(now.Roles), len(now.Ticks)})
	require.Empty(t, stillGood(), "nothing of then works again")
	row := storedUserPayload(t, e, "member")
	require.Equal(t, []any{true, "member", "", "", nil, nil, nil, "stranger", "any"},
		[]any{row["active"], row["place"], row["removedAt"], row["removedBy"], row["removedPlace"], row["removedRoles"], row["removedPermissions"], row["broughtInBy"], row["signInPolicy"]})
	require.Len(t, logged(t, e, personBroughtBack), 1)
	_, err = e.BringBack(ctx, "stranger", "member", []string{reads}, "")
	refusedWith(t, "return_not_removed", err)
}

// WHOM THE OWNER REMOVED the Owner alone brings back, also whoever went with a Manager and
// after the instance was handed on.
func TestWhomTheOwnerRemovedTheOwnerBringsBack(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	ctx := context.Background()
	_, err := removes(e, "primary-owner", "stranger", []string{})
	require.NoError(t, err)
	changePerson(t, e, "client-owner", `{place: "manager"}`)
	seedPlaceIn(t, e, "client-owner", "acct-self", "self", "active")
	for _, person := range []string{"stranger", "member"} {
		back := func(by string) error {
			removed, _, err := e.PeopleOffTheTeam(ctx)
			require.NoError(t, err)
			is := removed[slices.IndexFunc(removed, func(one RemovedPerson) bool { return one.ID == person })]
			require.True(t, is.OwnerBringsBack, person)
			_, err = e.BringBack(ctx, by, person, []string{reads}, is.Revision)
			return err
		}
		refusedWith(t, "return_owner_alone", back("client-owner"))
		require.NoError(t, back("primary-owner"))
		require.Nil(t, storedUserPayload(t, e, person)["removedByPlace"])
	}
}

// A role of then that is deleted by now is not shown any more.
func TestOnlyRolesThatThereAreAreShownOfThen(t *testing.T) {
	e, _, _, publishes := teamToLeave(t)
	giveRole(t, e, "member", publishes, true)
	_, err := removes(e, "stranger", "member", nil)
	require.NoError(t, err)
	setRole(t, e, publishes, "Publishes", false, "first/publish")
	removed, _, err := e.PeopleOffTheTeam(context.Background())
	require.NoError(t, err)
	require.Len(t, removed[0].Roles, 1)
	require.Equal(t, "Reads", removed[0].Roles[0].Name)
}

// WHOEVER WAS TAKEN OUT BEFORE THEIR DAY WAS KEPT can be brought back, and nothing of what they
// had works then. No day is counted for them until the Owner says so.
func TestWhoeverWasTakenOutBeforeIsBroughtBack(t *testing.T) {
	e, _, reads, publishes := teamToLeave(t)
	ctx := context.Background()
	stillGood := seedAccessOf(t, e, "member")
	seedPlaceIn(t, e, "member", "acct-self", "self", "removed")
	require.NotEmpty(t, stillGood())
	removed, _, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	require.Len(t, removed, 1)
	require.Equal(t, []any{"member", true, true}, []any{removed[0].ID, removed[0].RemovedAt.IsZero(), removed[0].Erased.IsZero()})
	_, err = e.BringBack(ctx, "stranger", "member", []string{publishes}, removed[0].Revision)
	require.NoError(t, err)
	require.Empty(t, stillGood())
	now, err := e.PersonsTicks(ctx, "member")
	require.NoError(t, err)
	require.Equal(t, []any{[]string{publishes}, 0}, []any{roleIDs(now.Roles), len(now.Ticks)})
	_ = reads
}

// Nothing is stored of a removal or a return that fails on the way.
func TestARemovalIsStoredWholeOrNotAtAll(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	ctx := context.Background()
	seedAccessOf(t, e, "member")
	seedInvitationBy(t, e, "sent", "member", "pending", reads)
	database := func(statement string) {
		t.Helper()
		_, err := e.database().ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	database("CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the store failed''; END'")
	fails := func(does func() error, kinds ...string) {
		t.Helper()
		for _, kind := range kinds {
			database(`CREATE TRIGGER fails BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.concept = '` + kind + `') EXECUTE FUNCTION fails()`)
			versions := allRowVersions(t, e)
			err := does()
			require.ErrorContains(t, err, "the store failed", kind)
			require.Equal(t, versions, allRowVersions(t, e), kind)
			database(`DROP TRIGGER fails ON "MemoryNodes"`)
		}
	}
	fails(func() error { _, err := removes(e, "stranger", "member", nil); return err },
		conceptIdentityIdentity, conceptIdentityAuthSession, conceptRbacTick, conceptPersonsRole, conceptIdentityInvitation,
		conceptIdentityGroupMembership, conceptIdentityUser, conceptIdentityAuditEvent, conceptAccount)
	_, err := removes(e, "stranger", "member", nil)
	require.NoError(t, err)
	fails(func() error {
		removed, _, err := e.PeopleOffTheTeam(ctx)
		require.NoError(t, err)
		_, err = e.BringBack(ctx, "stranger", "member", []string{reads}, removed[0].Revision)
		return err
	}, conceptIdentityUser, conceptIdentityGroupMembership, conceptPersonsRole, conceptIdentityAuditEvent, conceptAccount)
}

// WHAT LETS SOMEBODY IN AT THE MOMENT OF THEIR REMOVAL is there for the removal to end, or is
// not stored.
func TestASignInAtTheMomentOfARemoval(t *testing.T) {
	for _, first := range []string{"the sign-in", "the removal"} {
		t.Run(first+" comes first", func(t *testing.T) {
			e, _, _, _ := teamToLeave(t)
			db := e.database()
			row, _, err := authorityRow(context.Background(), db, conceptIdentityUser, "member")
			require.NoError(t, err)
			does := map[string]func() error{
				"the removal": func() error { _, err := removes(e, "stranger", "member", nil); return err },
				"the sign-in": func() error {
					held := ContextWithRowVersionFence(groupSeedCtx(), conceptIdentityUser, "member", row.CreatedAt)
					_, err := e.Execute(held, `mutation createAuthSession(sessionId: "at-that-moment", subject: "member", userId: "member", tokenHash: "h", refreshTokenHash: "r", source: "oidc_cookie", identityId: "", clientLabel: "", expiresAt: "`+
						time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)+`", clientId: "")`)
					return err
				},
			}
			ended := map[string]chan error{}
			release := holdsVersions(t, db, conceptIdentityUser, "member")
			start := func(what string) {
				ended[what] = make(chan error, 1)
				go func() { ended[what] <- does[what]() }()
				waitUntilQueued(t, db, len(ended), conceptIdentityUser+":member")
			}
			start(first)
			for what := range does {
				if what != first {
					start(what)
				}
			}
			release()
			require.NoError(t, <-ended["the removal"])
			err = <-ended["the sign-in"]
			if first == "the removal" {
				require.True(t, IsRowVersionChanged(err), "%v", err)
				require.Nil(t, storedVersionOf(t, e, conceptIdentityAuthSession, "at-that-moment"))
				return
			}
			require.NoError(t, err)
			require.NotEmpty(t, storedVersionOf(t, e, conceptIdentityAuthSession, "at-that-moment")["revokedAt"])
		})
	}
}

// An invitation of somebody who is removed lets nobody in, also where it is accepted at that
// moment: then whoever accepts is a member, or is told that it is over.
func TestAnInvitationAcceptedAtTheMomentOfARemoval(t *testing.T) {
	e, other, reads, _ := teamToLeave(t)
	ctx := context.Background()
	changePerson(t, e, "stranger", `{place: "member"}`)
	for i := range 6 {
		manager, invited := fmt.Sprintf("manager-%d", i), fmt.Sprintf("invited-%d", i)
		seedPrincipal(t, e, manager, "viewer")
		changePerson(t, e, manager, `{place: "manager"}`)
		seedPlaceIn(t, e, manager, "acct-self", "self", "active")
		seedInvitationBy(t, e, invited, manager, "pending", reads)
		accepted := make(chan error, 1)
		go func() {
			accepted <- other.LetIn(ctx, Arrival{UserID: invited, DisplayName: invited, Email: invited + "@example.test", Invitation: invited})
		}()
		_, err := removes(e, "primary-owner", manager, []string{})
		var no *RoleRefusal
		if errors.As(err, &no) { // they came in between the check and the save
			require.Equal(t, "roles_look_again", no.Code)
			_, err = removes(e, "primary-owner", manager, []string{})
		}
		require.NoError(t, err)
		letIn := <-accepted
		standing, err := e.StandingOf(ctx, invited)
		require.NoError(t, err)
		if letIn != nil {
			require.ErrorIs(t, letIn, ErrInvitationNotRedeemable)
		}
		require.Equal(t, auth.PlaceNone, standing.Place, "they went with the Manager, or never came")
	}
}

// THE ADDRESS OF SOMEBODY WHO WAS REMOVED IS THEIRS until their data is erased: nobody new gets
// it, and whoever tries is told that the person can be brought back.
func TestTheAddressOfSomebodyRemovedIsHeld(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	ctx := context.Background()
	_, err := removes(e, "stranger", "member", nil)
	require.NoError(t, err)
	seedAuthorityFixture(t, e, conceptIdentityInvitation, "again", map[string]any{
		"kind": "user", "status": "pending", "active": true, "inviterId": userRef("primary-owner"), "inviteeEmail": "Member@example.test",
		"inviteeRole": "viewer", "accountRole": "viewer", "accountId": "self", "roleIds": []string{reads}, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	require.ErrorIs(t, e.LetIn(ctx, Arrival{UserID: "again", DisplayName: "Again", Email: "member@example.test", Invitation: "again"}), ErrPersonRemoved)
	_, err = e.Execute(request(e, signedInOn(t, e, "stranger")), fmt.Sprintf(`mutation createUser(userId: "again", displayName: "N", primaryEmail: "member@example.test", roleIds: [%q])`, reads))
	var refusal *BuiltinRefusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, CodePersonRemoved, refusal.Code)
}

// The Owner keeps somebody at the moment in which their days are over: they stay.
func TestSomebodyIsKeptWhileThePassRuns(t *testing.T) {
	e, other, _, _ := teamToLeave(t)
	ctx := context.Background()
	_, err := removes(e, "primary-owner", "stranger", nil)
	require.NoError(t, err)
	changePerson(t, e, "member", `{leavesAt: "2001-01-01T00:00:00Z"}`)
	release := holdsVersions(t, e.database(), conceptIdentityUser, "member")
	type done struct {
		removed int
		err     error
	}
	ended := make(chan done, 1)
	go func() {
		removed, err := other.RemoveWhoeverIsDue(ctx)
		ended <- done{removed, err}
	}()
	waitUntilQueued(t, e.database(), 1, conceptIdentityUser+":member")
	kept := e.KeepPeople(ctx, "primary-owner", []string{"member"})
	release()
	pass := <-ended
	require.NoError(t, errors.Join(kept, pass.err))
	require.Zero(t, pass.removed)
	standing, err := e.StandingOf(ctx, "member")
	require.NoError(t, err)
	require.Equal(t, auth.PlaceMember, standing.Place)
}

// An action of somebody that runs while they are removed changes nothing about people any more,
// also in the request that it began with, and their open sign-in is asked again on every node.
func TestAnActionOfSomebodyWhoIsRemovedStops(t *testing.T) {
	e, other, reads, _ := teamToLeave(t)
	ctx := context.Background()
	signIn := signedInOn(t, e, "stranger")
	running := request(e, signIn)
	adds := func(on *MemQLEngine, ctx context.Context, person string) error {
		_, err := on.Execute(ctx, fmt.Sprintf(`mutation createUser(userId: %q, displayName: "N", primaryEmail: "%s@example.test", roleIds: [%q])`, person, person, reads))
		return err
	}
	require.NoError(t, adds(e, running, "before"))
	_, err := removes(e, "primary-owner", "stranger", []string{"member", "before"})
	require.NoError(t, err)
	require.Error(t, adds(e, running, "in-the-same-request"))
	require.Error(t, adds(e, request(e, signIn), "in-the-next"))
	require.Error(t, adds(other, request(other, signIn), "on-another-node"))
	_, err = removes(e, "stranger", "member", nil)
	refusedWith(t, "removal_not_yours", err)
	require.Error(t, e.KeepPeople(ctx, "stranger", []string{"member"}))
	for _, person := range []string{"in-the-same-request", "in-the-next", "on-another-node"} {
		require.Nil(t, storedVersionOf(t, e, conceptIdentityUser, person), person)
	}
}
