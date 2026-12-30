package memql

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// person_removal.go -- how somebody is taken off the team.
//
// The Owner takes off a member, and so does a Manager. A Manager is taken off by the Owner with
// a passkey (StepDown in manager.go), and by leaving. Everything by which they
// are the person ends in that moment and for good: sign-ins, connections, tokens, badges, the
// invitations they sent, their roles, their ticks and their place. A suspension only sleeps;
// this does not, so nothing of it works again for whoever is brought back (person_return.go).
// The person's row stays, with the day, who did it and the roles of then.
//
// The directory's link (createOidcIdentity) is not among what ends, because none is ever stored:
// v1:identity:identity has no variant `oidc` of credentials. Whoever adds that has the link end
// here and in bringBack. It is not one of accessOfPeople, since the sign-in that shows an
// address makes it.
//
// WHOM A MANAGER BROUGHT IN is on the team by their word. When the Owner takes the Manager off
// they say who of them stays, and the others go with the Manager. Where nobody said it yet,
// because the Manager left, they have StaysWithoutManager for the Owner to keep them.
//
// Every change is judged under the lock of all authority by what is stored then.

const (
	// StaysWithoutManager is how long somebody stays whose Manager left, unless the Owner
	// keeps them.
	StaysWithoutManager = 7 * 24 * time.Hour
	// RemovedDataStays is how long the data of somebody who was removed stays.
	RemovedDataStays = 30 * 24 * time.Hour
)

// The entries that these changes leave in the log.
const (
	personRemoved     = "person_removed"
	personLeft        = "person_left"
	personKept        = "person_kept"
	personBroughtBack = "person_brought_back"
)

// LeavingPerson is somebody who would go, with what goes on through them.
type LeavingPerson struct {
	TickedPerson
	GoesOn []GoesOn
}

// Removal is what taking somebody off the team comes to.
type Removal struct {
	LeavingPerson
	// What ends of theirs, as it is counted at that moment.
	Keys, Sessions, Connections, Invitations int
	Passkeys                                 int // among the keys, but only in a check

	BroughtIn []LeavingPerson // by a Manager, by name
	Kept      []string        // of those, whom the Owner keeps
	Settings  []HoldsAddress  // with an address of theirs, which stay as they are when their data is erased
	Revision  string
}

// RemovalRequest is a removal that somebody confirmed.
type RemovalRequest struct {
	Person string
	// Keep is whom the Owner keeps of the people that a Manager brought in. Nil says nothing
	// of them, and they have StaysWithoutManager.
	Keep     []string
	Revision string
}

// CheckRemoval is what RemovePerson would come to now. Nothing is written.
func (e *MemQLEngine) CheckRemoval(ctx context.Context, asker, userID string) (Removal, error) {
	return e.checkRemoval(ctx, func(team *wholeTeam) (TickedPerson, *RoleRefusal) {
		person := team.person(userID)
		return person, team.refusedRemoval(team.person(asker), person)
	})
}

func (e *MemQLEngine) checkRemoval(ctx context.Context, judge func(*wholeTeam) (TickedPerson, *RoleRefusal)) (Removal, error) {
	if !auth.PlacesDecide() {
		return Removal{}, ErrNoPermissionsHere
	}
	unread := func(err error) error {
		return unreadRefusal(ctx, CodeAccessUnavailable, "what goes on after this person", err)
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return Removal{}, unread(err)
	}
	person, no := judge(team)
	if no != nil {
		return Removal{}, no
	}
	is := team.removalOf(person)
	things, err := e.whatGoesOn(ctx, is.people())
	if err != nil {
		return Removal{}, unread(err)
	}
	is.goesOn(things)
	db := e.authorityReader(ctx)
	for _, access := range accessOfPeople {
		rows, err := access.goodRows(ctx, db, person.ID, nil)
		if err != nil {
			return Removal{}, unread(err)
		}
		for _, row := range rows {
			is.counts(access.concept, accountRowPayload(row))
		}
	}
	addresses, err := theirAddresses(ctx, db, []string{person.ID, conceptIdentityUser + ":" + person.ID})
	if err != nil {
		return Removal{}, unread(err)
	}
	if is.Settings, err = settingsHolding(ctx, db, addresses); err != nil {
		return Removal{}, unread(err)
	}
	ofApps, err := settingsOfApps(ctx, e.database(), addresses)
	if err != nil {
		return Removal{}, unread(err)
	}
	is.Settings = append(is.Settings, ofApps...)
	invitations, err := authorityRows(ctx, db, conceptIdentityInvitation)
	if err != nil {
		return Removal{}, unread(err)
	}
	is.Invitations = len(openInvitationsOf(invitations, person.ID))
	return is, nil
}

// RemovePerson takes somebody off the team, in one transaction. saver is who WhoChangesTheTeam
// says. It answers a RoleRefusal where that is not done for a
// reason that a person is told.
func (e *MemQLEngine) RemovePerson(caller context.Context, saver string, request RemovalRequest) (Removal, error) {
	return e.removePerson(caller, saver, request, false)
}

// LeaveTeam is RemovePerson of oneself. The caller has seen the person's passkey for it.
func (e *MemQLEngine) LeaveTeam(caller context.Context, person, revision string) (Removal, error) {
	return e.removePerson(caller, person, RemovalRequest{Person: person, Revision: revision}, true)
}

// CheckLeaving is what LeaveTeam would come to now. Nothing is written.
func (e *MemQLEngine) CheckLeaving(ctx context.Context, person string) (Removal, error) {
	return e.checkRemoval(ctx, func(team *wholeTeam) (TickedPerson, *RoleRefusal) {
		is := team.person(person)
		return is, refusedLeaving(is)
	})
}

func (e *MemQLEngine) removePerson(caller context.Context, saver string, request RemovalRequest, leaves bool) (Removal, error) {
	// What the apps say is read before the lock is taken, so that no app is waited for under it.
	judge := func(team *wholeTeam) (TickedPerson, *RoleRefusal) {
		person := team.person(request.Person)
		if leaves {
			return person, refusedLeaving(person)
		}
		return person, team.refusedRemoval(team.person(saver), person)
	}
	seen, err := e.checkRemoval(caller, judge)
	var early *RoleRefusal
	if _, through := auth.AssistantSession(caller); err != nil && !(through && errors.As(err, &early)) {
		return Removal{}, err // through a connection the approval is asked first, below
	}
	var done Removal
	err = e.saveAbout(caller, saver, seen.people(), func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		person, no := judge(team)
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, ApprovalOfRemoval(person.Name, person.ID))
		switch {
		case err != nil || refused != nil:
			return nil, refused, err
		case no != nil:
			return nil, no, nil
		case early != nil:
			return nil, early, nil
		}
		is := team.removalOf(person)
		is.goesOn(seen.things())
		if is.Revision != request.Revision {
			return nil, refusedToLookAgain(), nil
		}
		if no := is.keeps(request.Keep); no != nil {
			return nil, no, nil
		}
		s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
		if err != nil {
			return nil, nil, err
		}
		by := team.person(saver)
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, by.ID, accountAuthorityMutation{}, "personRemove")
		how := personRemoved
		if leaves {
			how = personLeft
		}
		if err := w.takeOffTheTeam(ctx, team, &is, how); err != nil {
			return nil, nil, err
		}
		gone, err := w.withoutTheirManager(ctx, team, &is, request.Keep)
		if err != nil {
			return nil, nil, err
		}
		if err := w.markAccess(ctx); err != nil {
			return nil, nil, err
		}
		if err := e.areOffTheTeam(ctx, append(gone, person.ID)); err != nil {
			return nil, nil, err
		}
		done = is
		return w.written, nil, nil
	})
	if err != nil {
		return Removal{}, err
	}
	done.Revision, done.Settings = "", seen.Settings
	return done, nil
}

// keeps puts in whom the Owner keeps, who have to be among those whom the Manager brought in.
func (r *Removal) keeps(people []string) *RoleRefusal {
	for _, kept := range people {
		if !slices.ContainsFunc(r.BroughtIn, func(one LeavingPerson) bool { return one.ID == BareShortId(kept) }) {
			return roleRefused("removal_not_brought_in", "One of the people to keep was not brought in by this person.")
		}
		r.Kept = append(r.Kept, BareShortId(kept))
	}
	return nil
}

// withoutTheirManager does for whom a Manager brought in what keep says (RemovalRequest), and
// answers who is off the team by that.
func (w *accountAccessWriter) withoutTheirManager(ctx context.Context, team *wholeTeam, is *Removal, keep []string) (gone []string, err error) {
	for _, one := range is.BroughtIn {
		switch {
		case slices.Contains(is.Kept, one.ID):
			err = w.keepOnTheTeam(ctx, one.ID)
		case keep != nil:
			gone, err = append(gone, one.ID), w.takeOffTheTeam(ctx, team, &Removal{LeavingPerson: one}, personRemoved)
		default:
			err = w.staysForNow(ctx, one.ID)
		}
		if err != nil {
			return nil, err
		}
	}
	return gone, nil
}

// refusedRemoval is why somebody may not take this person off the team, or nil. Whoever was
// taken out before their day was kept is taken off once more, by the Owner alone: their data
// is erased from that day on, and not before the Owner said so.
func (t *wholeTeam) refusedRemoval(by, person TickedPerson) *RoleRefusal {
	place := by.Standing.Place
	row := accountRowPayload(t.rows[person.ID].user)
	switch {
	case place != auth.PlaceOwner && place != auth.PlaceManager:
		return roleRefused("removal_not_yours", "Only the Owner and Managers remove somebody from the team.")
	case !person.Known || stringFromAny(row["erasedAt"]) != "":
		return roleRefused("removal_unknown_person", "This person is not here.")
	case person.ID == by.ID:
		return roleRefused("removal_own", "Nobody removes themselves here. You can leave the team instead.")
	case person.Place == auth.PlaceOwner:
		return roleRefused("removal_owner", "The Owner can't be removed. The organization is handed on first.")
	case stringFromAny(row["removedAt"]) != "":
		return roleRefused("removal_done", "This person was removed already.")
	case t.rows[person.ID].belongs == auth.BelongsElsewhere && person.Place == auth.PlaceNone:
		return roleRefused("removal_not_on_team", "This person belongs to a client and is not on the team.")
	case person.Place == auth.PlaceNone || person.shutOut():
		if place != auth.PlaceOwner {
			return roleRefused("removal_not_on_team", "This person is not on the team any more. The Owner decides when their data is erased.")
		}
	case person.Place == auth.PlaceManager && place != auth.PlaceOwner:
		return roleRefused("removal_manager", "Only the Owner removes a Manager.")
	case person.Place == auth.PlaceManager:
		return roleRefused("removal_by_passkey", "A Manager is removed where the Owner names one, with a passkey.") // StepDown
	}
	return nil
}

func refusedLeaving(person TickedPerson) *RoleRefusal {
	switch person.Standing.Place {
	case auth.PlaceOwner:
		return roleRefused("leaving_owner", "The Owner can't leave. Hand the organization on first.")
	case auth.PlaceNone:
		return roleRefused("leaving_not_on_team", "You are not on the team.")
	}
	return nil
}

// removalOf is what a removal of the person comes to, but for what the apps say.
func (t *wholeTeam) removalOf(person TickedPerson) Removal {
	is := Removal{LeavingPerson: LeavingPerson{TickedPerson: person}}
	if person.Place == auth.PlaceManager {
		for _, one := range t.byName() {
			by := BareShortId(stringFromAny(accountRowPayload(t.rows[one.ID].user)["broughtInBy"]))
			if by == person.ID && one.ID != person.ID && one.Place == auth.PlaceMember && !one.shutOut() {
				is.BroughtIn = append(is.BroughtIn, LeavingPerson{TickedPerson: one})
			}
		}
	}
	is.goesOn(nil)
	return is
}

func (r *Removal) people() []string {
	people := []string{r.ID}
	for _, one := range r.BroughtIn {
		people = append(people, one.ID)
	}
	return people
}

// goesOn puts in what the apps say, and makes the revision of all that whoever confirms is
// shown but for what is counted, which changes by itself.
func (r *Removal) goesOn(things map[string][]GoesOn) {
	facts := []any{"removal"}
	put := func(one *LeavingPerson) {
		one.GoesOn = things[one.ID]
		facts = append(facts, one.ID, one.Name, one.Place, one.Suspended, one.Ticks, roleIDs(one.Roles), one.Unknown, append([]GoesOn{}, one.GoesOn...))
	}
	put(&r.LeavingPerson)
	for i := range r.BroughtIn {
		put(&r.BroughtIn[i])
	}
	r.Revision = digestOfJSON(facts...)
}

func (r *Removal) things() map[string][]GoesOn {
	things := map[string][]GoesOn{r.ID: r.GoesOn}
	for _, one := range r.BroughtIn {
		things[one.ID] = one.GoesOn
	}
	return things
}

func (r *Removal) counts(concept string, row map[string]any) {
	switch {
	case concept == conceptIdentityIdentity:
		r.Keys++
		if row["identityType"] == "passkey" {
			r.Passkeys++
		}
	case concept == conceptIdentityAuthSession && stringFromAny(row["source"]) == "assistant":
		r.Connections++
	case concept == conceptIdentityAuthSession:
		r.Sessions++
	}
}

func openInvitationsOf(rows []memorynodes.MemoryNode, person string) []memorynodes.MemoryNode {
	return slices.DeleteFunc(slices.Clone(rows), func(row memorynodes.MemoryNode) bool {
		p := accountRowPayload(row)
		return p["status"] != "pending" || p["active"] != true || BareShortId(stringFromAny(p["inviterId"])) != person
	})
}

// takeOffTheTeam ends all that somebody has and stores that they are gone, with one entry in
// the log. It puts into is what it counted.
func (w *accountAccessWriter) takeOffTheTeam(ctx context.Context, team *wholeTeam, is *Removal, how string) (err error) {
	person := is.ID
	var day time.Time
	if err := w.tx.QueryRowContext(ctx, "SELECT now()").Scan(&day); err != nil {
		return err
	}
	now := day.UTC().Format(time.RFC3339Nano)
	if is.Keys, is.Sessions, is.Connections, err = w.endAllAccess(ctx, person, now); err != nil {
		return err
	}
	had := team.rows[person]
	if err := errors.Join(w.end(ctx, conceptRbacTick, had.ticks, w.actor), w.end(ctx, conceptPersonsRole, had.roles, w.actor)); err != nil {
		return err
	}
	if is.Invitations, err = w.endInvitationsOf(ctx, person); err != nil {
		return err
	}
	// One that hands the organization on, from them or to them.
	if _, err := w.cancelOwnerInvitations(ctx, func(sent ownerInvitation) bool { return sent.Issuer == person || BareShortId(sent.Subject) == person }); err != nil {
		return err
	}
	if err := w.leaveTheOrganization(ctx, person); err != nil {
		return err
	}
	p := accountRowPayload(w.s.users[person])
	epoch, _ := intWithOkFromAny(p["revocationEpoch"])
	delete(p, "place")
	p["active"], p["revocationEpoch"], p["signInPolicy"] = false, epoch+1, "any"
	p["suspendedAt"], p["suspendedReason"], p["deletionScheduledAt"], p["leavesAt"] = "", "", "", ""
	p["removedAt"], p["removedBy"] = now, w.actor
	delete(p, "removedByPlace")
	if by := team.person(w.actor); by.ID != person && (by.Place == auth.PlaceOwner || by.Place == auth.PlaceManager) {
		p["removedByPlace"] = string(by.Place)
	}
	p["removedRoles"], p["removedPermissions"] = append(roleIDs(is.Roles), is.Unknown...), namesOf(is.Ticks)
	if delete(p, "removedPlace"); is.Place == auth.PlaceManager || is.Place == auth.PlaceMember {
		p["removedPlace"] = string(is.Place)
	}
	if err := w.appendRow(ctx, conceptIdentityUser, person, p); err != nil {
		return err
	}
	roles := make([]any, len(is.Roles))
	for i, role := range is.Roles {
		roles[i] = roleForTheLog(role)
	}
	brought := []string{}
	for _, one := range is.BroughtIn {
		brought = append(brought, one.ID)
	}
	return w.record(ctx, how, "user", person, map[string]any{
		"userId": person, "place": string(is.Place), "roles": roles, "permissions": namesOf(is.Ticks),
		"signInKeys": is.Keys, "sessions": is.Sessions, "connections": is.Connections, "invitations": is.Invitations,
		"broughtIn": brought, "kept": namesOf(is.Kept), "actorPlace": string(team.person(w.actor).Place),
	})
}

// endInvitationsOf ends the open invitations that somebody sent, and answers how many.
func (w *accountAccessWriter) endInvitationsOf(ctx context.Context, person string) (int, error) {
	open := openInvitationsOf(valuesOf(w.s.invitations), person)
	for _, row := range open {
		p := accountRowPayload(row)
		p["active"], p["status"], p["respondedAt"] = false, "dismissed", time.Now().UTC().Format(time.RFC3339Nano)
		if err := w.appendRow(ctx, conceptIdentityInvitation, row.ID, p); err != nil {
			return 0, err
		}
	}
	return len(open), nil
}

// leaveTheOrganization ends every membership of the organization that somebody has. Those of a
// client's account stay. Whoever had none is stored as taken out as well.
func (w *accountAccessWriter) leaveTheOrganization(ctx context.Context, person string) error {
	own := "acct-" + primaryAccountBareId()
	ends := []string{}
	for _, row := range w.s.members {
		p := accountRowPayload(row)
		group := BareShortId(stringFromAny(p["groupId"]))
		account := bareAccountId(stringFromAny(p["accountId"]))
		if account == "" {
			account = bareAccountId(stringFromAny(accountRowPayload(w.s.groups[group])["accountId"]))
		}
		if BareShortId(stringFromAny(p["userId"])) == person && p["status"] == "active" && (group == own || account == primaryAccountBareId()) {
			ends = append(ends, group)
		}
	}
	if _, there := w.s.members[own+"-"+person]; !there {
		ends = append(ends, own)
	}
	slices.Sort(ends) // the rows are in a map
	for _, group := range ends {
		if err := w.writeMember(ctx, group, person, "", true, nil, "added"); err != nil {
			return err
		}
	}
	return nil
}

// keepOnTheTeam makes somebody whom a Manager brought in the Owner's, who says so.
func (w *accountAccessWriter) keepOnTheTeam(ctx context.Context, person string) error {
	p := accountRowPayload(w.s.users[person])
	before := BareShortId(stringFromAny(p["broughtInBy"]))
	p["broughtInBy"], p["leavesAt"] = w.actor, ""
	if err := w.appendRow(ctx, conceptIdentityUser, person, p); err != nil {
		return err
	}
	return w.record(ctx, personKept, "user", person, map[string]any{"userId": person, "broughtInBy": before})
}

// staysForNow gives somebody whose Manager is gone the days for the Owner to keep them.
func (w *accountAccessWriter) staysForNow(ctx context.Context, person string) error {
	var until time.Time
	if err := w.tx.QueryRowContext(ctx, "SELECT now() + ? * interval '1 second'", int64(StaysWithoutManager/time.Second)).Scan(&until); err != nil {
		return err
	}
	p := accountRowPayload(w.s.users[person])
	p["leavesAt"] = until.UTC().Format(time.RFC3339Nano)
	return w.appendRow(ctx, conceptIdentityUser, person, p)
}

// markAccess is for whoever has the people of the organization on their screen: what they saw
// is no longer what there is.
func (w *accountAccessWriter) markAccess(ctx context.Context) error {
	account := accountRowPayload(w.s.account)
	account["accessRevision"] = id.NewShortId()
	return w.appendRow(ctx, conceptAccount, primaryAccountBareId(), account)
}

// areOffTheTeam reads what is stored now, and is an error where one of them still has something.
func (e *MemQLEngine) areOffTheTeam(ctx context.Context, people []string) error {
	after, err := e.readTeam(ctx)
	if err != nil {
		return err
	}
	for _, person := range people {
		is, rows := after.person(person), after.rows[person]
		has := slices.ContainsFunc(slices.Concat(rows.roles, rows.ticks), func(row memorynodes.MemoryNode) bool { return accountRowPayload(row)["active"] == true })
		if is.Place != auth.PlaceNone || is.Standing.Place != auth.PlaceNone || has || stringFromAny(accountRowPayload(rows.user)["removedAt"]) == "" {
			return errNotWhatWasToBeSaved
		}
	}
	return nil
}

func valuesOf(rows map[string]memorynodes.MemoryNode) []memorynodes.MemoryNode {
	out := make([]memorynodes.MemoryNode, 0, len(rows))
	for _, row := range rows {
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b memorynodes.MemoryNode) int { return slices.Compare([]string{a.ID}, []string{b.ID}) })
	return out
}

// KeepPeople keeps people on the team whose Manager left: the Owner says so, and they are the
// Owner's from then on.
func (e *MemQLEngine) KeepPeople(caller context.Context, saver string, people []string) error {
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	return e.saveUnderAuthority(caller, saver, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		says := []string{}
		for _, one := range people {
			person := team.person(one)
			says = append(says, ApprovalOfKeeping(person.Name, person.ID)...)
		}
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, says)
		if err != nil || refused != nil {
			return nil, refused, err
		}
		by := team.person(saver)
		if by.Standing.Place != auth.PlaceOwner {
			return nil, roleRefused("keep_not_yours", "Only the Owner decides who stays after a Manager is gone."), nil
		}
		if len(people) == 0 {
			return nil, roleRefused("keep_nobody", "Say who stays."), nil
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{}}, by.ID, accountAuthorityMutation{}, "personKeep")
		w.s.users[by.ID] = team.rows[by.ID].user
		seen := map[string]bool{}
		for _, one := range people {
			person := team.person(one)
			if seen[person.ID] {
				continue
			}
			seen[person.ID] = true
			w.s.users[person.ID] = team.rows[person.ID].user
			if person.Place != auth.PlaceMember || person.shutOut() || stringFromAny(accountRowPayload(w.s.users[person.ID])["leavesAt"]) == "" {
				return nil, roleRefused("keep_not_leaving", "One of these people is not about to go, so there is nothing to decide."), nil
			}
			if err := w.keepOnTheTeam(ctx, person.ID); err != nil {
				return nil, nil, err
			}
		}
		return w.written, nil, nil
	})
}

// RemoveWhoeverIsDue takes off everybody whose Manager left and whom the Owner did not keep in
// time, each in a transaction of their own. It answers how many. What it could not do it does
// the next time.
func (e *MemQLEngine) RemoveWhoeverIsDue(caller context.Context) (removed int, err error) {
	if !auth.PlacesDecide() {
		return 0, nil
	}
	people, err := e.dueByTheDatabase(caller, `coalesce(payload->>'leavesAt', '')`, 0)
	if err != nil {
		return 0, err
	}
	for _, person := range people {
		did := false
		if one := e.saveAbout(caller, "", []string{person}, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
			did = false
			team, err := e.readTeam(ctx)
			if err != nil {
				return nil, nil, err
			}
			still, err := e.dueByTheDatabase(ctx, `coalesce(payload->>'leavesAt', '')`, 0)
			is := team.person(person)
			if err != nil || !slices.Contains(still, person) || is.Place != auth.PlaceMember || is.shutOut() {
				return nil, nil, err
			}
			s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
			if err != nil {
				return nil, nil, err
			}
			ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{}, "personLeaves")
			if err := errors.Join(w.takeOffTheTeam(ctx, team, &Removal{LeavingPerson: LeavingPerson{TickedPerson: is}}, personRemoved), w.markAccess(ctx), e.areOffTheTeam(ctx, []string{person})); err != nil {
				return nil, nil, err
			}
			did = true
			return w.written, nil, nil
		}); one != nil {
			err = errors.Join(err, one)
		} else if did {
			removed++
		}
	}
	return removed, err
}

// dueByTheDatabase is the bare ids of the people whose row has a day in this field that was at
// least so long ago, by the clock of the database. What is no day is due to nobody.
func (e *MemQLEngine) dueByTheDatabase(ctx context.Context, field string, ago time.Duration) ([]string, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	var ids []string
	err := db.NewRaw(`SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = ? ORDER BY id, "createdAt" DESC) people
		WHERE CASE WHEN `+field+` ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' THEN (`+field+`)::timestamptz <= now() - ? * interval '1 second' ELSE false END
		ORDER BY id`, conceptIdentityUser, int64(ago/time.Second)).Scan(ctx, &ids)
	for i, one := range ids {
		ids[i] = bareSpelling(one)
	}
	return ids, err
}
