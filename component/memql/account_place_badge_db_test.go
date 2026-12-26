package memql

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// WHAT A PLACE IN AN ACCOUNT OPENS AT A SHARED TERMINAL. Whoever holds their badge to one acts
// with the lower of two. On the instance these are their own role and the terminal's, and in an
// account their own place and the one that the terminal's role stands for. So it is in what is
// shown of its records, and in what may be done with them, with its people and with all of it at
// once. Owning an account, the primary one too, counts like a place in it, and so does standing
// over the primary one by owning the instance. The same person's own session has the whole of their place, and so has what the
// server does for them.

// The records of two apps: a board is one of app:fourth, which of the built-in roles only the
// owner's and a developer's have, and a note is one of app:first, which all of them have
// (installAppsCatalog). A pointer is a person's own, in no account, and leads to a board.
const (
	placeRecordsDomain = "placerecords"
	placeNote          = "v1:placerecords:note"
	placePointer       = "v1:placerecords:pointer"
)

const placeRecordsConcepts = `use catalog.concepts.{ board }
use identity.concepts.{ user }

/// What an account's people write down and share.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, shared, stated)
concept note {
  ownerUserId string
  title       string
  status      string
  accountId   string

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}

/// A person's own row, which leads to a board.
@rowAuthz(owner="ownerUserId")
concept pointer {
  ownerUserId string!
  boardId     string!

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", field="boardId", target=board, direction="outgoing")
}
`

const placeRecordsQueries = `use placerecords.concepts.{ note, pointer }

/// Every note the caller's tier admits, in title order.
@actor
query note notesAll {
  filter  row => row.status != "archived"
  sort    "title", "asc"
}

/// The caller's pointers, each with the board it leads to.
@actor
query pointer ownPointers {
  filter  row => row.ownerUserId == actor.userId
  sort    "row.createdAt", "desc"
}
`

// placeRecordLists is the list of each kind of record.
var placeRecordLists = map[string]string{catalogBoard: `query boardsAll()`, placeNote: `query notesAll()`}

// mountPlaceRecords mounts those kinds, and gives the boards and the notes to their apps. Call it
// before booting an engine.
func mountPlaceRecords(t *testing.T) {
	t.Helper()
	mountBoundaryReads(t)
	mountFixtureDomain(t, placeRecordsDomain, fstest.MapFS{
		"concepts.memql": {Data: []byte(placeRecordsConcepts)},
		"queries.memql":  {Data: []byte(placeRecordsQueries)},
	})
	for kind, app := range map[string]string{catalogBoard: "app:fourth", placeNote: "app:first"} {
		RegisterOrganizationOwned(kind, app)
		t.Cleanup(func() { UnregisterOrganizationOwned(kind) })
	}
}

// recordsBy stores a board and a note in an account for whoever is named, both under the id that
// it returns.
func recordsBy(t *testing.T, e *MemQLEngine, account, maker string) string {
	t.Helper()
	id := account + "-by-" + maker
	for kind := range placeRecordLists {
		seedRowIn(t, e, kind, id, "ownerUserId", userRef(maker), account, map[string]any{"title": id, "status": "live"})
	}
	return id
}

// recordChanges is whether a change of a record is stored. Whoever may not make it is told, and
// the record stays as it was.
func recordChanges(t *testing.T, e *MemQLEngine, ctx context.Context, kind, id string) bool {
	t.Helper()
	title := fmt.Sprintf("changed %d", time.Now().UnixNano())
	err := organizationInsert(t, e, ctx, kind, id, map[string]any{"title": title})
	changed := storedVersionOf(t, e, kind, id)["title"] == title
	require.Equal(t, changed, err == nil, "%v", err)
	return changed
}

// placesCast is badgeCast with the records of the two apps, both on the client account's list.
// "lifted" is a writer whom the account made its Admin, and "holder" a developer who owns an
// account of their own, "held", whose Developer is "fellow".
func placesCast(t *testing.T) *MemQLEngine {
	t.Helper()
	mountPlaceRecords(t)
	e := badgeCast(t)
	installAppsCatalog(t)
	_, err := accessChange(t, e, "primary-owner", auth.RoleOwner, "client", map[string]any{"operation": "apps", "apps": []string{"app:first", "app:second", "app:fourth"}})
	require.NoError(t, err)
	seedPrincipal(t, e, "lifted", auth.RoleWriter)
	placeStaff(t, e, "client", "lifted", auth.AccountAdmin)
	seedPrincipal(t, e, "holder", auth.RoleDeveloper)
	seedAccountOwnedBy(t, e, "holder", auth.RoleDeveloper, "held", "Held")
	seedGroup(t, e, "acct-held", "Held", "account", "held")
	seedPrincipal(t, e, "fellow", clientOwnerRole)
	placeStaff(t, e, "held", "fellow", auth.AccountDeveloper)
	return e
}

// EACH BADGE IS SHOWN AN ACCOUNT'S RECORDS, AND CHANGES THEM, AS SOMEBODY WHO HAS THE ROLE IT ACTS
// WITH, and in the account its wearer's place as far as the terminal's role goes: in a list, in a
// read of the whole kind, by its id, live, and by a write.
func TestABadgeOpensAnAccountsRecordsAsFarAsTheTerminalsRoleGoes(t *testing.T) {
	e := placesCast(t)
	id := recordsBy(t, e, "client", "member")
	const nothing, shown, changed = "neither shown nor changed", "shown", "shown and changed"
	for _, tc := range []struct {
		who, at     string // at no terminal: in their own session
		board, note string
	}{
		{"placed-viewer", "", nothing, shown},
		{"placed-writer", "", nothing, changed},
		{"placed-admin", "", nothing, changed},
		{"placed-developer", "", changed, changed},
		{"client-owner", "", changed, changed},
		{"lifted", "", changed, changed},
		{"primary-owner", "", changed, changed},

		{"client-owner", "viewer", nothing, shown},
		{"client-owner", "writer", nothing, changed},
		{"client-owner", "admin", changed, changed},
		{"client-owner", "developer", changed, changed},
		{"lifted", "viewer", nothing, shown},
		{"lifted", "writer", nothing, changed},
		{"lifted", "admin", changed, changed},
		{"placed-admin", "viewer", nothing, shown},
		{"placed-admin", "writer", nothing, changed},
		{"placed-admin", "admin", nothing, changed},
		{"placed-developer", "viewer", nothing, shown},
		{"placed-developer", "writer", nothing, changed},
		{"placed-developer", "admin", nothing, changed},
		{"placed-developer", "developer", changed, changed},
		{"primary-owner", "viewer", nothing, shown},
		{"primary-owner", "reader", nothing, shown},
		{"primary-owner", "writer", nothing, changed},
		{"primary-owner", "user", nothing, changed},
		{"primary-owner", "admin", nothing, changed},
		{"primary-owner", "developer", changed, changed},
	} {
		// Each question is a request of its own, and what is live a stream of its own.
		session := func() context.Context {
			if tc.at == "" {
				return ownSessionContext(t, context.Background(), tc.who, storedRole(t, e, tc.who))
			}
			return badgeOn(t, context.Background(), tc.who, storedRole(t, e, tc.who), tc.at)
		}
		for kind, want := range map[string]string{catalogBoard: tc.board, placeNote: tc.note} {
			name := fmt.Sprintf("%s, at %q, a record of %s", tc.who, tc.at, organizationApp(kind))
			stored, found, err := authorityRow(context.Background(), e.database(), kind, id)
			require.NoError(t, err)
			require.True(t, found)
			access, _ := auth.AccessFromContext(session())
			for way, sees := range map[string]bool{
				"in the list":           rootsVisibleTo(t, e, session(), placeRecordLists[kind])[id],
				"in the whole kind":     rootsVisibleTo(t, e, session(), rawRead(kind))[id],
				"by the gate of a read": gateAdmitsStored(t, e, session(), kind, id),
				"live":                  AdmitSubscriptionRow(e.SubscriptionRankContext(session()), access, kind, stored.ID, stored.Payload) == SubscriptionAdmit,
			} {
				require.Equal(t, want != nothing, sees, "%s, %s", name, way)
			}
			require.Equal(t, want == changed, recordChanges(t, e, session(), kind, id), "%s, changed", name)
		}
	}
	// By every way a badge arrives, the same.
	for who, opens := range map[string]struct {
		at    string
		board bool
	}{"primary-owner": {"writer", false}, "client-owner": {"Admin", true}} {
		for way, ctx := range badgesAt(t, e, who, opens.at) {
			require.Equal(t, opens.board, gateAdmitsStored(t, e, ctx, catalogBoard, id), "%s, %s", who, way)
			require.Equal(t, opens.board, recordChanges(t, e, ctx, catalogBoard, id), "%s, %s", who, way)
			require.True(t, recordChanges(t, e, ctx, placeNote, id), "%s, %s", who, way)
		}
	}
}

// WHAT THE ACCOUNT NAMED FOR SOMEBODY AND WHAT WAS GRANTED TO THEM is theirs at a terminal too.
// Whether they change the records that it opens goes by the place that counts for them there.
func TestWhatWasGivenToSomebodyIsTheirsAtATerminalToo(t *testing.T) {
	e := placesCast(t)
	restoreGrantResolution(t)
	e.InstallGrantResolution()
	id := recordsBy(t, e, "client", "member")
	places := map[string]auth.AccountRole{"named": auth.AccountMember, "named-admin": auth.AccountAdmin, "granted": auth.AccountMember}
	for who, place := range places {
		seedPrincipal(t, e, who, auth.RoleWriter)
		placeStaff(t, e, "client", who, place)
		if who == "granted" {
			writeGrant(t, e, auth.SubjectKindUser, who, auth.VerbRead, "app:fourth", auth.GrantAllow)
			continue
		}
		row := storedVersionOf(t, e, conceptIdentityGroupMembership, "acct-client-"+who)
		row["allowedApps"] = []string{"app:fourth"}
		seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-client-"+who, row)
	}
	for who := range places {
		for name, tc := range map[string]struct {
			ctx     func() context.Context
			changes bool
		}{
			"in their own session":   {func() context.Context { return ownSession(t, e, who, auth.RoleWriter) }, true},
			"at a writer's terminal": {func() context.Context { return badgeAt(t, e, who, "writer") }, true},
			"at a viewer's terminal": {func() context.Context { return badgeAt(t, e, who, "viewer") }, false},
		} {
			require.True(t, rootsVisibleTo(t, e, tc.ctx(), placeRecordLists[catalogBoard])[id], "%s, %s", who, name)
			require.True(t, gateAdmitsStored(t, e, tc.ctx(), catalogBoard, id), "%s, %s", who, name)
			require.Equal(t, tc.changes, recordChanges(t, e, tc.ctx(), catalogBoard, id), "%s, %s", who, name)
		}
	}
	// What the account named for its Admin is less than an Admin has of it, and is what counts
	// where their place counts for less.
	require.True(t, e.OrganizationCapable(ownSession(t, e, "named-admin", auth.RoleWriter), "client", auth.VerbRead, "app:second"))
	require.False(t, e.OrganizationCapable(badgeAt(t, e, "named-admin", "writer"), "client", auth.VerbRead, "app:second"))
}

// ALL OF A PLACE COUNTS FOR WHOEVER COMES WITHOUT A BADGE, whatever role is on the call: in their own
// session, by a token of a program or of an assistant of theirs, in a role test, on another node, and
// in what the server does in their name. Each of the two has a place above what their role stands for,
// and is asked for what it opens: the account's Admin has all of its apps, and its Developer handles all
// of it at once.
func TestAllOfAPlaceCountsForWhoeverComesWithoutABadge(t *testing.T) {
	e := placesCast(t)
	seedPrincipal(t, e, "raised", auth.RoleAdmin)
	placeStaff(t, e, "client", "raised", auth.AccountDeveloper)
	for who, opens := range map[string]func(ctx context.Context) bool{
		"lifted": func(ctx context.Context) bool {
			return e.OrganizationCapable(ctx, "client", auth.VerbRead, "app:fourth")
		},
		"raised": func(ctx context.Context) bool { return e.AccountBulkAccess(ctx, "client") },
	} {
		role, now := storedRole(t, e, who), time.Now()
		resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": string(role)}, nil
		}), nil)
		callers := map[string]context.Context{"work in their name": auth.ContextWithUserActor(context.Background(), who)}
		for _, class := range []string{auth.ForwardedClassUser, auth.ForwardedClassPat, auth.ForwardedClassServiceAccount, auth.ForwardedClassAppSession, auth.ForwardedClassAssistant, auth.RoleTestClass} {
			claims := map[string]any{"sub": userRef(who), "class": class, "role": string(role), "role_test_session": "a-test"}
			ac, err := resolver.LoadFromClaims(context.Background(), claims)
			require.NoError(t, err)
			callers[class+", on the stream"] = actingOn(context.Background(), claims, ac)
			callers[class+", by its token alone"] = actingOn(context.Background(), claims, auth.FallbackFromClaims(claims))
		}
		ac, _ := auth.AccessFromContext(callers["user, on the stream"])
		passedOn, err := auth.ForwardedAuthorityForUser(ac, auth.ForwardedClassUser, "", time.Time{}, now)
		require.NoError(t, err)
		verified, err := auth.VerifyForwardedAuthority(passedOn, now)
		require.NoError(t, err)
		callers["on another node"] = auth.BindForwardedContext(context.Background(), passedOn.Principal().Claims, verified, passedOn)
		callers["work that goes on as they began it"], err = auth.ContextWithPersistedOwner(context.Background(), userRef(who),
			map[string]any{"roleCeiling": string(role), "credentialClass": auth.ForwardedClassUser}, resolver)
		require.NoError(t, err)

		for name, ctx := range callers {
			require.True(t, opens(contextWithAccountScopeMemo(ctx, e)), "%s, %s", who, name)
		}
		require.False(t, opens(badgeAt(t, e, who, string(role))), "%s, with a badge", who)
	}
}

// placeQuestions is every question that the caller's own place in an account answers, each as what
// is said yes to. One that is added here is asked for every role, every place and every terminal
// (TestABadgeActsWithTheLowerOfTwo).
var placeQuestions = map[string]struct {
	// ofStaff: the client boundary asks it of primary staff alone, and a badge's wearer is that by
	// their own role, whatever the terminal lends.
	ofStaff bool
	yesTo   func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string
}{
	"what they may do in it": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) (may []string) {
		for _, right := range slices.Concat(roleTestPairs, []auth.VerbResource{
			{Verb: auth.VerbRead, Resource: "app:users"}, {Verb: auth.VerbUpdate, Resource: "app:users"},
			{Verb: auth.VerbRead, Resource: "app:accounts"}, {Verb: auth.VerbUpdate, Resource: "app:accounts"},
			{Verb: auth.VerbRead, Resource: auth.ResourceGroup}, {Verb: auth.VerbDelete, Resource: auth.ResourceData},
		}) {
			if e.OrganizationCapable(ctx, account, right.Verb, right.Resource) {
				may = append(may, right.Verb+" "+right.Resource)
			}
		}
		return may
	}},
	"which of its records they are shown": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) (shown []string) {
		for kind, list := range placeRecordLists {
			for id := range rootsVisibleTo(t, e, ctx, list) {
				if maker, its := strings.CutPrefix(id, account+"-by-"); its {
					shown = append(shown, organizationApp(kind)+" "+strings.TrimPrefix(maker, account+"-"))
				}
			}
		}
		return shown
	}},
	"which of its records they change": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) (changed []string) {
		for kind := range placeRecordLists {
			if recordChanges(t, e, ctx, kind, account+"-by-"+account+"-member") {
				changed = append(changed, organizationApp(kind))
			}
		}
		return changed
	}},
	"which records of their own they store in it": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) (stored []string) {
		for kind := range placeRecordLists {
			id := fmt.Sprintf("new-%d", time.Now().UnixNano())
			err := organizationInsert(t, e, ctx, kind, id, map[string]any{"title": id, "accountId": account})
			row, found, unread := authorityRow(context.Background(), e.database(), kind, id)
			require.NoError(t, unread)
			require.Equal(t, found, err == nil, "%v", err)
			if found { // it goes again, or each list gets longer with every question
				stored = append(stored, organizationApp(kind))
				_, err = e.database().NewDelete().Model(&row).Where("id = ?", row.ID).Exec(context.Background())
				require.NoError(t, err)
			}
		}
		return stored
	}},
	"whether its content is theirs": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		return yesIf(e.MayAccessAccountContent(ctx, account), "yes")
	}},
	"whether all of it is": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		return yesIf(e.AccountBulkAccess(ctx, account), "yes")
	}},
	"whether its own row is": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		return slices.Concat(yesIf(accountInRowAdmits(ctx, account, false), "read"), yesIf(accountInRowAdmits(ctx, account, true), "write"))
	}},
	"what it tells them": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		roster, told := shownOf(t, e, ctx, account).(map[string]any)
		if !told {
			return nil
		}
		is := []string{"as " + stringFromAny(roster["actorRole"])}
		for _, flag := range []string{"inAccount", "canManageMembers", "seesPeople", "canTransfer", "canReplaceOwner", "clusterOwner", "assignsApps"} {
			is = append(is, yesIf(roster[flag] == true, flag)...)
		}
		return is
	}},
	"what it refuses them with": {yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		words, refused := shownOf(t, e, ctx, account).(string)
		return yesIf(refused, words)
	}},
	"what role a write goes by": {ofStaff: true, yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		role := e.allowedRoleIn(ctx, account)
		return yesIf(role != "", string(role))
	}},
	"whether that role writes": {ofStaff: true, yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		return yesIf(e.contentRoleWrites(ctx, account), "yes")
	}},
	"whether they decide about its people": {ofStaff: true, yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) []string {
		return yesIf(e.MayManageClientAccount(ctx, account), "yes")
	}},
	"for whom of its people they act": {ofStaff: true, yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, account string) (whom []string) {
		for _, place := range placesGiven {
			may, err := e.MayManageClientPerson(ctx, account+"-"+string(place))
			require.NoError(t, err)
			whom = append(whom, yesIf(may, string(place))...)
		}
		return whom
	}},
	"for whom of the organization's people they act": {ofStaff: true, yesTo: func(t *testing.T, e *MemQLEngine, ctx context.Context, _ string) (whom []string) {
		for _, place := range placesGiven {
			may, err := e.MayManageOrganizationPerson(ctx, "self-"+string(place))
			require.NoError(t, err)
			whom = append(whom, yesIf(may, string(place))...)
		}
		return whom
	}},
}

// accountsOf is every account that whoever asks is in. What counts of a place at a terminal takes
// nobody out of one (callerAccountRoles). So a badge and its wearer are in the same accounts, with
// roles that belong to no account of their own, and a request keeps one answer for the two
// (accountScopeFromContext).
func accountsOf(e *MemQLEngine, ctx context.Context) []string {
	return slices.Sorted(maps.Keys(e.accountScopeFor(ctx).accounts))
}

// placesGiven is every place that somebody is given in an account.
var placesGiven = []auth.AccountRole{auth.AccountViewer, auth.AccountMember, auth.AccountAdmin, auth.AccountDeveloper}

func yesIf(held bool, to string) []string {
	if held {
		return []string{to}
	}
	return nil
}

// answersTo is the answer to each of those questions, of staff or of anybody.
func answersTo(t *testing.T, e *MemQLEngine, ctx context.Context, account string, ofStaff bool) map[string][]string {
	t.Helper()
	answers := map[string][]string{}
	for question, q := range placeQuestions {
		if q.ofStaff == ofStaff {
			answers[question] = slices.Sorted(slices.Values(q.yesTo(t, e, ctx, account)))
		}
	}
	return answers
}

// peopleOf gives an account somebody in each place, "<account>-<place>", whose role is the lowest,
// and records of theirs and of a developer of the instance who is not in it, "dev".
func peopleOf(t *testing.T, e *MemQLEngine, account string) {
	t.Helper()
	for _, place := range placesGiven {
		person := account + "-" + string(place)
		seedPrincipal(t, e, person, clientOwnerRole)
		placeStaff(t, e, account, person, place)
		recordsBy(t, e, account, person)
	}
	recordsBy(t, e, account, "dev")
}

// FOR EVERY ROLE, EVERY PLACE AND EVERY TERMINAL a badge is answered as the measure: a person in
// their own session whose role is the lower of the wearer's and the terminal's, and whose place in
// the account is the lower of the wearer's and the one that the terminal's role stands for. Of a
// question that is asked of primary staff alone, the measure has the wearer's own role. The roles
// are the built-in ones and "auditor", which the instance made for itself: it stands above an
// administrator's, and for a Viewer's place all the same.
//
// One thing is stricter. Whoever is a Developer of the account is not shown what its other
// Developers made, and a terminal that lends a lower role does not show it either.
func TestABadgeActsWithTheLowerOfTwo(t *testing.T) {
	mountPlaceRecords(t)
	installSeededCatalog(t)
	e := boundaryCast(t)
	catalog, _ := seededCatalog(t)
	const itsOwn = "auditor"
	catalog.ranks[itsOwn], catalog.canonical[itsOwn], catalog.names[itsOwn], catalog.active[itsOwn] = 250, itsOwn, "Auditor", true
	catalog.grants[itsOwn] = maps.Clone(catalog.grants["admin"])
	for _, app := range []string{"app:first", "app:second"} {
		catalog.grants[itsOwn][auth.VerbResource{Verb: auth.VerbRead, Resource: app}] = true
	}
	auth.SetCapabilityCatalog(appsCatalog{catalog})
	standsFor := maps.Clone(placeOfRole)
	standsFor["user"], standsFor[itsOwn] = auth.AccountMember, auth.AccountViewer

	// An account for each role, with somebody of that role in every place there is. "nowhere" is no
	// place, and neither is "unapproved" for primary staff: nobody in the account gave it.
	places := map[string]auth.AccountRole{"nowhere": "", "unapproved": auth.AccountAdmin, "owner": auth.AccountOwner}
	for _, place := range placesGiven {
		places[string(place)] = place
	}
	for _, role := range catalog.Slugs() {
		account := "of-" + role
		for place := range places {
			seedPrincipal(t, e, role+"-"+place, auth.Role(role))
		}
		seedAuthorityFixture(t, e, conceptAccount, account, map[string]any{
			"name": account, "status": "active", "domainStatus": "unverified", "ownerUserId": userRef(role + "-owner"),
			"allowedApps": []string{"app:first", "app:second", "app:fourth", "app:users", "app:accounts"},
		})
		seedGroup(t, e, "acct-"+account, account, "account", account)
		for place, is := range places {
			who := role + "-" + place
			switch place {
			case "nowhere":
			case "owner":
				seedMembership(t, e, "acct-"+account, who, "active")
			case "unapproved":
				seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-"+account+"-"+who, map[string]any{
					"groupId": conceptIdentityGroup + ":acct-" + account, "userId": userRef(who), "accountId": conceptAccount + ":" + account,
					"origin": "added", "status": "active", "organizationRole": string(is), "addedBy": "somebody-else",
				})
			default:
				placeStaff(t, e, account, who, is)
			}
		}
		peopleOf(t, e, account)
	}
	// The primary account, where a place is a person's role on the instance: primary staff are in
	// it by that, and anybody else by a membership.
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	for _, role := range catalog.Slugs() {
		seedPrincipal(t, e, role+"-in-self", auth.Role(role))
		seedMembership(t, e, "acct-self", role+"-in-self", "active")
	}
	peopleOf(t, e, "self")

	measured := map[string]map[string][]string{}
	measure := func(role, place, account string, ofStaff bool) map[string][]string {
		key := fmt.Sprint(role, place, account, ofStaff)
		if measured[key] == nil {
			measured[key] = answersTo(t, e, ownSession(t, e, role+"-"+place, auth.Role(role)), account, ofStaff)
		}
		return measured[key]
	}
	var differ []string
	saidYes := map[string]bool{}
	compare := func(badge string, want, is map[string][]string) {
		for question, answer := range is {
			saidYes[question] = saidYes[question] || len(answer) > 0
			if !slices.Equal(want[question], answer) {
				differ = append(differ, fmt.Sprintf("%s: %s: %v, and the measure %v", badge, question, answer, want[question]))
			}
		}
	}
	for _, wearer := range catalog.Slugs() {
		staff := auth.IsClusterOperator(auth.Role(wearer))
		for _, terminal := range catalog.Slugs() {
			if !auth.UsableBadgeCeiling(auth.Role(terminal)) {
				continue
			}
			role := catalog.CanonicalSlug(string(auth.RoleAtMost(auth.Role(wearer), auth.Role(terminal))))
			lent := standsFor[auth.Role(terminal)]
			require.NotEmpty(t, lent, terminal)
			for place, is := range places {
				if place == "unapproved" && staff {
					is = ""
				}
				like := "nowhere"
				if is != "" {
					like = string(lent)
					if auth.AccountRoleRank(is) < auth.AccountRoleRank(lent) {
						like = string(is)
					}
				}
				want := maps.Clone(measure(role, like, "of-"+role, false))
				if is == auth.AccountDeveloper && like != string(is) {
					const shown = "which of its records they are shown"
					want[shown] = slices.DeleteFunc(slices.Clone(want[shown]), func(record string) bool { return strings.HasSuffix(record, " developer") })
				}
				name := fmt.Sprintf("%s-%s's badge at %s", wearer, place, terminal)
				badge := badgeAt(t, e, wearer+"-"+place, terminal)
				if of, theirs := accountsOf(e, badge), accountsOf(e, ownSession(t, e, wearer+"-"+place, auth.Role(wearer))); !slices.Equal(theirs, of) {
					differ = append(differ, fmt.Sprintf("%s: is in %v, and its wearer in %v", name, of, theirs))
				}
				compare(name, want, answersTo(t, e, badge, "of-"+wearer, false))
				compare(name, measure(wearer, like, "of-"+wearer, true), answersTo(t, e, badge, "of-"+wearer, true))
			}
			for _, place := range []string{"in-self", "nowhere"} {
				like := place
				if staff {
					like = "in-self"
				}
				want := maps.Clone(measure(role, like, "self", false))
				if auth.AccountRoleRank(standsFor[auth.Role(role)]) > auth.AccountRoleRank(lent) {
					// Their role is their place there, and the terminal's stands for a lower one.
					for _, question := range []string{"what it tells them", "what it refuses them with"} {
						want[question] = measure(terminal, "in-self", "self", false)[question]
					}
				}
				name := fmt.Sprintf("%s-%s's badge at %s, of the primary account", wearer, place, terminal)
				badge := badgeAt(t, e, wearer+"-"+place, terminal)
				compare(name, want, answersTo(t, e, badge, "self", false))
				compare(name, measure(wearer, like, "self", true), answersTo(t, e, badge, "self", true))
			}
		}
	}
	require.Empty(t, differ)
	for question := range placeQuestions {
		require.True(t, saidYes[question], "%s: no badge is ever told yes, so nothing is compared", question)
	}
}

// OWNING THE PRIMARY ACCOUNT COUNTS LIKE A PLACE IN IT, whether its owner owns the instance too or
// not. While its ownership is not separate, somebody's place in it is their role, and with a badge
// that is the lower of the two. Once it is separate, its owner has at a terminal the place that the
// terminal's role stands for, and a lower one that somebody gave them takes nothing from it. The
// measure is somebody in their own session who has that role and whom the account gave that place.
func TestOwningThePrimaryAccountCountsLikeAPlaceInIt(t *testing.T) {
	for name, tc := range map[string]struct {
		separate bool
		handOn   string    // what the first owner of both hands on
		wearer   string    // who owns the primary account then
		role     auth.Role // which role they are given on the instance after that
		given    bool      // somebody else made them its Viewer
	}{
		"one owner of both": {wearer: "operator"},
		"an owner of the instance and of its account, each by itself": {separate: true, wearer: "operator"},
		"the same, whom somebody made its Viewer":                     {separate: true, wearer: "operator", given: true},
		"whoever was handed the account":                              {separate: true, handOn: "organization", wearer: "recipient"},
		"the same, a writer on the instance":                          {separate: true, handOn: "organization", wearer: "recipient", role: auth.RoleWriter},
		"whoever kept the account and handed the instance on":         {separate: true, handOn: "instance", wearer: "operator"},
	} {
		t.Run(name, func(t *testing.T) {
			mountPlaceRecords(t)
			installSeededCatalog(t)
			e, _ := claimedInstance(t)
			installAppsCatalog(t)
			if tc.separate {
				require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
			}
			if tc.handOn != "" {
				handOn(t, e, tc.handOn, "operator", "recipient")
			}
			if tc.role != "" {
				seedPrincipal(t, e, tc.wearer, tc.role)
			}
			peopleOf(t, e, "self")
			of := func(role auth.Role, place auth.AccountRole) string { return fmt.Sprintf("a-%s-as-%s", role, place) }
			for _, role := range []auth.Role{"viewer", "writer", "admin", "developer", "owner"} {
				for _, place := range placesGiven {
					seedPrincipal(t, e, of(role, place), role)
					placeStaff(t, e, "self", of(role, place), place)
				}
			}
			if tc.given {
				row := storedVersionOf(t, e, conceptIdentityGroupMembership, "acct-self-"+tc.wearer)
				row["organizationRole"], row["addedBy"], row["clientApprovedBy"] = "viewer", userRef("staff"), userRef("staff")
				seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-self-"+tc.wearer, row)
			}
			role := storedRole(t, e, tc.wearer)
			own := answersTo(t, e, ownSession(t, e, tc.wearer, role), "self", false)
			require.Contains(t, own["which of its records they change"], "app:first", "they change its records in their own session")
			require.Contains(t, own["what it tells them"], "as owner")
			for terminal, lent := range lentRoles {
				acts, place := auth.RoleAtMost(role, lent), placeOfRole[lent]
				badge := func() context.Context { return badgeAt(t, e, tc.wearer, terminal) }
				is := answersTo(t, e, badge(), "self", false)
				require.Equal(t, answersTo(t, e, ownSession(t, e, of(acts, place), acts), "self", false), is,
					"at a terminal of the role %q: not what %s is answered", terminal, of(acts, place))
				if auth.IsClusterOperator(role) {
					staff := role
					if tc.separate && role == auth.RoleOwner {
						staff = auth.RoleDeveloper // owning the instance counts there in one's own session, and not with a badge
					}
					require.Equal(t, answersTo(t, e, ownSession(t, e, of(staff, place), staff), "self", true), answersTo(t, e, badge(), "self", true),
						"at a terminal of the role %q: not what %s is answered", terminal, of(staff, place))
				}
				require.Equal(t, accountsOf(e, ownSession(t, e, tc.wearer, role)), accountsOf(e, badge()), "in which accounts they are")
				// Written out, so that nothing they agree on can hide. In the primary account the role
				// says who writes, for everybody who is not its owner in their own session.
				require.NotEmpty(t, is["which of its records they are shown"], terminal)
				writes := yesIf(acts != "viewer", "app:first") // which every role has of the two apps
				require.Subset(t, is["which of its records they change"], writes, terminal)
				require.Subset(t, is["which records of their own they store in it"], writes, terminal)
				require.Equal(t, len(writes) > 0, len(is["which records of their own they store in it"]) > 0, terminal)
				if place == auth.AccountAdmin || place == auth.AccountDeveloper && (tc.separate || acts == lent) {
					require.Contains(t, is["what it tells them"], "as "+string(place), terminal)
				}
			}
			require.Equal(t, own, answersTo(t, e, ownSession(t, e, tc.wearer, role), "self", false), "their own session is answered the same after all of their badges")
		})
	}
}

// A FILE IS ITS UPLOADER'S, AND NO APP'S. Somebody who is no operator of the instance stores one of
// their own in any account that they are in, as its Viewer too. So the primary account's owner does it
// at every terminal. An operator does it where their place lets them change data, and at a viewer's
// terminal it counts for a Viewer's, which does not. Whoever owns the instance is no Viewer there in
// their own session, whatever the account made them.
func TestThePrimaryAccountsOwnerStoresAFileOfTheirOwn(t *testing.T) {
	installSeededCatalog(t)
	e, _ := claimedInstance(t)
	require.NoError(t, e.SeparateOwnership(context.Background(), nothingToRecord))
	handOn(t, e, "organization", "operator", "recipient")
	stores := func(ctx context.Context, who string) bool {
		t.Helper()
		const file = "v1:common:attachment"
		id := fmt.Sprintf("file-%d", time.Now().UnixNano())
		err := organizationInsert(t, e, ctx, file, id, map[string]any{
			"fileName": id, "blobUrl": "spaces/" + id, "mimeType": "text/plain", "status": "ready", "uploadedBy": userRef(who), "accountId": "self"})
		row, found, unread := authorityRow(context.Background(), e.database(), file, id)
		require.NoError(t, unread)
		if !found {
			require.ErrorIs(t, err, ErrClientAccountViewer)
			return false
		}
		require.NoError(t, err)
		require.Equal(t, "self", bareAccount(accountRowPayload(row)["accountId"]))
		return true
	}
	for role, operator := range map[auth.Role]bool{"owner": true, "admin": true, "developer": true, "writer": false, "viewer": false} {
		reader := "a-" + string(role)
		seedPrincipal(t, e, reader, role)
		placeStaff(t, e, "self", reader, auth.AccountViewer)
		require.Equal(t, !operator || role == auth.RoleOwner, stores(ownSession(t, e, reader, role), reader), "%s, whom the account made its Viewer, in their own session", role)

		time.Sleep(2 * time.Millisecond)
		seedPrincipal(t, e, "recipient", role)
		require.True(t, stores(ownSession(t, e, "recipient", role), "recipient"), "%s who owns the account, in their own session", role)
		for terminal, lent := range lentRoles {
			require.Equal(t, !operator || lent != "viewer", stores(badgeAt(t, e, "recipient", terminal), "recipient"),
				"%s who owns the account, at a terminal of the role %q", role, terminal)
		}
	}
}

// THE WEARER'S OWN ROLE DOES NOT LIMIT THEIR PLACE, as it does not in their own session. The role
// on a badge's call was read when its stream opened. Whoever has a lower one since has the same
// place there as before, and so has their next badge.
func TestAPlaceCountsWhateverRoleItsWearerHas(t *testing.T) {
	e := placesCast(t)
	id := recordsBy(t, e, "client", "member")
	for who, kind := range map[string]string{"placed-developer": catalogBoard, "lifted": placeNote} {
		role := storedRole(t, e, who)
		stream := badgeOn(t, context.Background(), who, role, string(role))
		for _, now := range []auth.Role{role, clientOwnerRole} {
			time.Sleep(2 * time.Millisecond)
			seedPrincipal(t, e, who, now)
			for name, ctx := range map[string]context.Context{
				"on the stream":          contextWithAccountScopeMemo(stream, e),
				"their next badge":       badgeAt(t, e, who, string(role)),
				"in their own session":   ownSession(t, e, who, now),
				"at a viewer's terminal": badgeAt(t, e, who, "viewer"),
			} {
				require.Equal(t, name != "at a viewer's terminal", recordChanges(t, e, ctx, kind, id), "%s, whose role is %s, %s", who, now, name)
			}
		}
	}
}

// NOTHING THAT IS KEPT FOR ONE OF THEM ANSWERS ANOTHER. Somebody's own session, their badge at a
// terminal of their own role and their badge at one of a higher role are one person with one role,
// and what they are shown differs. So each has an answer of its own in the cache, also of a read
// whose own kind says nothing of an account and which only leads to a record of one.
func TestABadgeAndItsWearersOwnSessionAreNeverAnsweredForEachOther(t *testing.T) {
	e := placesCast(t)
	for _, tc := range []struct {
		who, record string
		shown       map[string]bool // at a terminal of which role, "" in their own session
	}{
		{"lifted", recordsBy(t, e, "client", "member"), map[string]bool{"": true, "writer": false, "admin": true}},
		{"client-owner", recordsBy(t, e, "client", "member"), map[string]bool{"": true, "writer": false, "developer": true}},
		// Whoever owns the account is shown what its Developers made, in their own session alone.
		{"holder", recordsBy(t, e, "held", "fellow"), map[string]bool{"": true, "developer": false}},
	} {
		role := storedRole(t, e, tc.who)
		seedRowIn(t, e, placePointer, tc.who+"-points", "ownerUserId", userRef(tc.who), "", map[string]any{"boardId": catalogBoard + ":" + tc.record})
		asks := func(at string) context.Context {
			if at == "" {
				return ownSession(t, e, tc.who, role)
			}
			return badgeAt(t, e, tc.who, at)
		}
		for first := range tc.shown {
			for second := range tc.shown {
				if first == second {
					continue
				}
				require.Equal(t, actorCacheKeyComponent(asks(first)), actorCacheKeyComponent(asks(second)), "one person with one role")
				for _, question := range []string{
					placeRecordLists[catalogBoard], fmt.Sprintf(`query boardById(boardId: %q)`, tc.record), rawRead(catalogBoard), `query ownPointers()`,
				} {
					for _, kind := range []string{catalogBoard, placePointer} {
						e.cache.evictConcept(kind)
					}
					for _, at := range []string{first, second, first, second} {
						shown := idsVisibleTo(t, e, asks(at), question)[tc.record]
						require.Equal(t, tc.shown[at], shown, "%s, %s, at %q, after an answer at %q and %q", tc.who, question, at, first, second)
						e.cache.cache.Wait() // an answer is taken in beside the call
					}
					hits := e.cache.Stats().Hits
					for _, at := range []string{first, second} {
						idsVisibleTo(t, e, asks(at), question)
					}
					require.Equal(t, hits+2, e.cache.Stats().Hits, "%s: the answers are kept, or nothing is tried here", question)
				}
			}
		}
	}
}

// So it is within one request, whichever comes first. The badge asks by what counts of its wearer's
// place at its terminal. What the server does there for the wearer goes by all of their place, also
// where it goes on with what they began in their own session. In which accounts they are is one
// answer for all of these (accountsOf).
func TestOneRequestAnswersABadgeAndWorkForItsWearerEachByItsOwn(t *testing.T) {
	e := placesCast(t)
	for _, tc := range []struct{ who, at, account string }{
		{"lifted", "writer", "client"}, {"holder", "developer", "held"}, {"client-owner", "developer", "client"},
	} {
		role := storedRole(t, e, tc.who)
		request := func() context.Context { return contextWithAccountScopeMemo(context.Background(), e) }
		badge := func(ctx context.Context) context.Context { return badgeOn(t, ctx, tc.who, role, tc.at) }
		asked := func(ctx context.Context) string {
			peers, known := e.developerPeerOwners(ctx)
			return fmt.Sprint(e.OrganizationCapable(ctx, tc.account, auth.VerbRead, "app:fourth"), e.OrganizationCapable(ctx, tc.account, auth.VerbUpdate, auth.ResourceData),
				e.AccountBulkAccess(ctx, tc.account), slices.Sorted(maps.Keys(peers)), known, slices.Sorted(maps.Keys(e.ownedAccountScope(ctx).accounts)))
		}
		for name, other := range map[string]func(ctx context.Context) context.Context{
			"work in their name":                        func(ctx context.Context) context.Context { return auth.ContextWithUserActor(ctx, tc.who) },
			"work that they began in their own session": func(ctx context.Context) context.Context { return ownSessionContext(t, ctx, tc.who, role) },
			"their badge at a viewer's terminal":        func(ctx context.Context) context.Context { return badgeOn(t, ctx, tc.who, role, "viewer") },
		} {
			withBadge, asOther := asked(badge(request())), asked(other(request()))
			require.NotEqual(t, withBadge, asOther, "%s, %s", tc.who, name)
			require.Equal(t, accountsOf(e, other(request())), accountsOf(e, badge(request())), "%s, %s: in which accounts they are", tc.who, name)
			one := request()
			require.Equal(t, []string{withBadge, asOther}, []string{asked(badge(one)), asked(other(one))}, "%s: the badge, then %s", tc.who, name)
			one = request()
			require.Equal(t, []string{asOther, withBadge}, []string{asked(other(one)), asked(badge(one))}, "%s: %s, then the badge", tc.who, name)
		}
	}
}
