package app

import (
	"context"
	"io/fs"
	"regexp"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/MemQL/Engine/integrations/groups"
)

// THE SAME QUESTIONS WHERE THE ORGANIZATION HAS AN OWNER OF ITS OWN.
//
// An instance and its organization can have an owner each (component/identity/FIRST_OWNER.md).
// Then a role on the instance gives nobody but its owner a place in the organization, whose
// people are those that it took in. So each test that asks a node who reads, who writes and what
// a call does asks a second node, on which that is so. Both are held to the same rules, which
// say what is different there.

// Whom the instance and its organization belong to: one person, or one each.
const (
	ownedByOne = false
	ownedByTwo = true
)

// ofTheOrganization begins what somebody is called here who has a place in it.
const ofTheOrganization = "organization's "

// Who has a place in the organization, as the lists have them. Its owner only looks at the
// instance, and its developer, its admin and its member have the same role there. Of the two who
// only look at the organization one is a member of the instance, and one a developer.
const (
	itsOwner    = ofTheOrganization + "owner"
	itsStaff    = ofTheOrganization + "developer, " + ofTheOrganization + "admin"
	itsManagers = itsOwner + ", " + itsStaff
	itsMember   = ofTheOrganization + "member"
	itsLooker   = ofTheOrganization + "viewer who is a developer"
	itsViewers  = ofTheOrganization + "viewer, " + itsLooker
)

// answersWithTwoOwners are the lines of answersOnly that say something else where the
// organization has an owner of its own.
var answersWithTwoOwners = []aLine{
	{"owner, " + itsManagers, "its people, its groups and who is invited are for whoever looks after the organization",
		updates(theInstances, "archiveGroup", "createGroup", "groupApps", "groupMembers", "members", "revokeInvitation", "updateGroup")},
	{"owner, " + itsStaff, "it asks for a right over groups besides, which a viewer of the instance does not have", []string{"identity.groupPeople"}},
	{"owner, " + itsManagers + ", " + managers, "whoever manages the account that it is about", []string{
		"identity.groupArchive", "identity.groupCreate", "identity.groupMemberAdd", "identity.groupUpdate", "identity.personInvitationCallOff",
	}},
	{"owner, developer, " + itsManagers + ", " + itsLooker + ", " + managers, "whoever manages the account that it is about, and a developer about the apps of a client", []string{"accounts.accountAccess"}},
	{"owner, " + itsStaff + ", " + managers, "whoever manages the account that it is about; one into the organization gives a role on the instance as well, and nobody who only looks at that gives any", []string{
		"identity.personInvite", "identity.personInviteCheck",
	}},
	{"owner, " + itsManagers + ", " + itsMember + ", " + managers + ", client's member", "whoever is in the group that it is about, or looks after it", []string{"identity.groupMemberRemove"}},
	{staff + ", " + itsManagers + ", " + itsMember + ", " + itsViewers + ", " + managers + ", client's member", "whoever is in an account acts in it, and whoever looks after the instance in the instance's own", []string{"accounts.accountSwitch"}},
	{staff + ", " + itsManagers + ", " + itsMember + ", " + itsViewers, "whoever is in the group that they leave, and whoever looks after the instance came into the account's own with that role", updates(theInstances, "leave")},
	{"owner, organization's developer", "they handle the rows of the organization all at once", []string{
		"accounts.accountConflictLeaveOut", "accounts.accountInventory", "accounts.accountRows", "accounts.accountRowsMove",
	}},
}

// refusesWithTwoOwners is what a call says there besides refusesItself: to whoever has no role in
// the organization that is high enough, and to anybody who asks it like that. A new group has to
// be some account's, and the rows of a kind that no account has are not listed by account.
var refusesWithTwoOwners = regexp.MustCompile(`this needs a role in the organization that is higher than a viewer's|` +
	`account_invitation_role_refused|you cannot change data in the existing organization|a Viewer does not change its data|` +
	`select the organization this group belongs to|is not a kind whose rows belong to accounts`)

// readsByRole says whether somebody reads by their role on the instance alone what it is that this
// group was given: an admin and whoever is above one, of a group of the organization. The managers
// of a client's account read it of a group of theirs, and no admin besides.
func (c *calling) readsByRole(p *rulePerson, group string) bool {
	return c.apart && c.what == "rbac.effectiveAccessForSubject" && c.rank(p, "admin") &&
		slices.ContainsFunc(c.rows[groupKind], func(row *madeRow) bool { return row.id == group && isTheOrganizations(row.fields) })
}

func TestARecordIsReadByWhomItsKindNamesWithTwoOwners(t *testing.T) {
	aRecordIsReadByWhomItsKindNames(t, newRecordRulesOf(t, ownedByTwo))
}

func TestARecordIsWrittenByWhomItsKindNamesWithTwoOwners(t *testing.T) {
	aRecordIsWrittenByWhomItsKindNames(t, newRecordRulesOf(t, ownedByTwo))
}

func TestWhatElseAClientCallsKeepsToTheRulesWithTwoOwners(t *testing.T) {
	whatElseAClientCallsKeepsToTheRules(t, ownedByTwo)
}

func TestAPageCountsTheRowsItsReaderIsShownWithTwoOwners(t *testing.T) {
	aPageCountsTheRowsItsReaderIsShown(t, ownedByTwo)
}

func TestAPageIsFilledPastTheRowsOfOthersWithTwoOwners(t *testing.T) {
	aPageIsFilledPastTheRowsOfOthers(t, ownedByTwo)
}

func TestAnEarlierVersionIsReadByWhomItsKindNamesThenAndNowWithTwoOwners(t *testing.T) {
	anEarlierVersionIsReadByWhomItsKindNamesThenAndNow(t, ownedByTwo)
}

func TestAQueryAskedForAnEarlierTimeKeepsToItsKindWithTwoOwners(t *testing.T) {
	aQueryAskedForAnEarlierTimeKeepsToItsKind(t, ownedByTwo)
}

func TestWhatWasHeldOfAPersonIsTheirsWhileTheyAreThereWithTwoOwners(t *testing.T) {
	whatWasHeldOfAPersonIsTheirsWhileTheyAreThere(t, ownedByTwo)
}

func TestAChangeIsToldToWhomItsKindNamesWithTwoOwners(t *testing.T) {
	aChangeIsToldToWhomItsKindNames(t, ownedByTwo)
}

// takesOrders mounts a kind of record as an app declares one: the people of an account share its
// rows, and it has a mutation for a new row and one for a change to anybody's. This repository
// has no kind of its own like that which a client writes.
func takesOrders(t *testing.T) {
	t.Helper()
	if _, err := fs.Stat(memqldsl.Tree(), "orders"); err == nil {
		return // a test that adds something for every kind has mounted it already
	}
	memqldsl.RegisterTree("orders", fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql": {Data: []byte(`
/// What was ordered, for the people of the account that it was ordered from.
@displayCard(primary="text", status="status")
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account)
concept order {
  ownerUserId  string!  @description("Who wrote it down.")
  accountId    string   @description("The account that it belongs to.")
  status       enum("new", "sent")!  @description("How far it is.")
  text         string!  @description("What was ordered.")
}
`)},
		"mutations.memql": {Data: []byte(`
use orders.concepts.{ order }

/// Writes an order down.
@actor
mutation order placeOrder {
  args {
    orderId  string!
    text     string!
  }
  insert {
    accept { text }
    stamp {
      id:           args.orderId
      ownerUserId:  actor.userId
      status:       "new"
    }
  }
}

/// Says how far an order is, whoever wrote it down.
mutation order markOrder {
  args {
    orderId  string!
    status   enum("new", "sent")!
  }
  update {
    accept { status }
    stamp { id: args.orderId }
  }
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree("orders") })
}

// handsOver gives the organization an owner of its own, as the ownership page does, who takes
// others in, and gives these people. So everybody who asks without a place in it stands beside
// somebody of the same role who has one, and beside two who only look at it. Whoever helps to run
// the instance has the membership that came with that role, as on any instance, and it gives them
// nothing.
func (r *recordRules) handsOver(t *testing.T) []*rulePerson {
	t.Helper()
	ctx, engine := context.Background(), r.app.engine
	server := auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(ctx, "test"))
	// The node writes about the same people and the same account while it starts, and whoever
	// comes between is told to ask again.
	goesThrough := func(what string, does func() error) {
		t.Helper()
		until(t, func() string {
			if err := does(); err != nil {
				return what + ": " + err.Error()
			}
			return ""
		})
	}
	asTheServer := func(builtin string, args map[string]any) {
		t.Helper()
		goesThrough(builtin, func() error {
			_, err := engine.Execute(server, rendered("builtin", builtin, args))
			return err
		})
	}
	waitForStartupRow(t, ctx, r.db, groupKind, groups.AccountGroupID(primaryAccount))
	// These people have come since the instance began, so whoever is in no account acts in none.
	_, err := r.db.ExecContext(ctx, `UPDATE account_required_state SET listed_at = now()`)
	require.NoError(t, err)
	asTheServer("identity.configureSelfAccount", map[string]any{"name": "The organization", "ownerUserId": r.owner.user})

	from, to := memqlengine.BareShortId(r.owner.user), r.person(t, "viewer")
	address, _ := r.stored(t, personKind)[to]["primaryEmail"].(string)
	goesThrough("the handover", func() error { return engine.StartOwnership(ctx, from, "") })
	for _, step := range []memqlengine.OwnershipRequest{
		{Actor: from, Action: "invite", Scope: "organization", Email: address, Subject: memqlengine.BareShortId(to), Digest: "a proof"},
		{Actor: to, Action: "accept", Digest: "a proof"},
	} {
		goesThrough(step.Action, func() error {
			_, err := engine.Ownership(ctx, step)
			return err
		})
	}
	r.in[primaryAccount] = map[string]auth.AccountRole{to: auth.AccountOwner}
	owner := r.connect(t, "viewer", to)
	owner.as = itsOwner

	people := []*rulePerson{owner}
	for _, one := range []struct {
		role  string
		place auth.AccountRole
	}{
		{"developer", auth.AccountDeveloper}, {"admin", auth.AccountAdmin}, {"user", auth.AccountMember},
		{"user", auth.AccountViewer}, {"developer", auth.AccountViewer},
	} {
		user := r.person(t, one.role)
		if one.role != "user" {
			asTheServer("identity.groupEnsureOperatorMembership", map[string]any{"userId": user})
		}
		until(t, func() string {
			return owner.changesPlaces(t, map[string]any{"operation": "members", "role": string(one.place)}, memqlengine.BareShortId(user)).refused
		})
		r.in[primaryAccount][user] = one.place
		p := r.connect(t, one.role, user) // whoever is put into an account acts in it from the next sign-in on
		p.as = ofTheOrganization + string(one.place)
		if one.place == auth.AccountViewer && one.role == "developer" {
			p.as = itsLooker
		}
		people = append(people, p)
	}
	for _, p := range append(r.everyone(), r.others...) {
		if auth.IsClusterOperator(auth.Role(p.role)) {
			asTheServer("identity.groupEnsureOperatorMembership", map[string]any{"userId": p.user})
		}
	}
	return people
}

// asking are those who ask everything: a person of each role, and where the organization has an
// owner of its own whoever has a place in it as well. The others who ask have another name of a role.
func (r *recordRules) asking() []*rulePerson {
	if r.apart {
		return r.askers
	}
	return r.everyone()
}

// itsKinds are the kinds that a test asks about which asks of many rows and many pages: every kind,
// and where the organization has an owner of its own those whose rows an account has, and the
// accounts. Who reads a row of any other is the same there, which
// TestARecordIsReadByWhomItsKindNamesWithTwoOwners asks of every kind.
func (r *recordRules) itsKinds() []*concept.Concept {
	return slices.DeleteFunc(slices.Clone(r.kinds), func(c *concept.Concept) bool {
		return r.apart && c.Name != clientAccount && (!c.AccountScoped() || c.RowAuthz.Tier == langparser.RowAuthzPublic)
	})
}

// anotherAsks says whether somebody else of the same role asks the same about a kind: as whoever
// has another name of a role, and where the organization has an owner of its own as whoever has a
// place in it, of a kind whose rows no account has.
func (r *recordRules) anotherAsks(p *rulePerson, c *concept.Concept) bool {
	return slices.Index(r.askers, p) >= len(r.everyone()) && !(r.apart && slices.Contains(r.itsKinds(), c))
}

// closed says whether the organization keeps a row of its own from somebody although the row's
// kind, or a query that answers them, would show it to them: where it has an owner of its own, from
// whoever has no place in it. A group and a place in one are the organization's whomever they name.
// Any other row that names somebody they are shown, wherever it stands, and nothing else of the
// organization's comes to whoever helps to run the instance by that role.
func (r *recordRules) closed(p *rulePerson, row *madeRow) bool {
	says := row.kind.RowAuthz
	if account, _ := row.at("accountId").(string); !r.apart || memqlengine.BareShortId(account) != primaryAccount ||
		!row.kind.AccountScoped() || says.Tier == langparser.RowAuthzPublic || r.place(p.user, primaryAccount) > 0 {
		return false
	}
	if r.rankOf(p.user) >= r.ranks["admin"] {
		return says.Account != "" || row.whose != p.user
	}
	return row.kind.Name == groupKind || row.kind.Name == membershipKind
}
