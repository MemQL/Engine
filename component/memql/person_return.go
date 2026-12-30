package memql

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// person_return.go -- who was taken off the team, and how somebody of them is brought back.
//
// They come back as who they were, by their row, and as nothing else: a member with the roles
// that whoever brings them back names, as for somebody new. The roles and the permissions of
// then are shown for that and give nothing by themselves. Of what let them in before nothing
// works again. They sign in with a letter to their address, as the first time.
//
// This is for everybody whom a removal took off (person_removal.go) until their data is
// erased, and for whoever was taken out before their day was kept.

// RemovedPerson is somebody who is off the team, for the Owner and Managers.
type RemovedPerson struct {
	ID, Name, Address string
	Place             auth.Place // of then, "" where it was not kept
	RemovedAt         time.Time  // zero where it was not kept
	RemovedBy         string     // the name of whoever did it; their own where they left
	Left              bool       // they did it themselves
	OwnerBringsBack   bool       // the Owner removed them, so no Manager brings them back
	Roles             []TeamRole // of then, those that there still are
	Permissions       []string   // that were ticked for them alone then
	BeingErased       bool       // the pass has begun with them, and nobody brings them back
	Overdue           string     // why their data is there hours after that day, for a person to read
	Erased            time.Time  // when their data is erased; zero for nobody has said so
	Revision          string     // for BringBack
}

// WhoeverLeaves is somebody whose Manager is gone and whom the Owner has not kept yet.
type WhoeverLeaves struct {
	TickedPerson
	LeavesAt  time.Time
	BroughtBy string // the name of the Manager
}

// PeopleOffTheTeam is everybody who can be brought back or whose data is being erased, and
// everybody who is about to go. Whose data is erased is not among them, nor whoever belongs to a client alone.
func (e *MemQLEngine) PeopleOffTheTeam(ctx context.Context) (removed []RemovedPerson, leaving []WhoeverLeaves, err error) {
	if !auth.PlacesDecide() {
		return nil, nil, ErrNoPermissionsHere
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return nil, nil, unreadRefusal(ctx, CodeAccessUnavailable, "who was on the team", err)
	}
	for _, person := range team.byName() {
		row := accountRowPayload(team.rows[person.ID].user)
		if team.canComeBack(person) || beingErased(row) {
			is := team.removedPerson(person)
			if is.Overdue, err = e.whyOverdue(ctx, team, person); err != nil {
				return nil, nil, unreadRefusal(ctx, CodeAccessUnavailable, "whose data is erased", err)
			}
			removed = append(removed, is)
		} else if at, set := dayOf(row["leavesAt"]); set && person.Place == auth.PlaceMember && !person.shutOut() {
			leaving = append(leaving, WhoeverLeaves{TickedPerson: person, LeavesAt: at, BroughtBy: team.person(stringFromAny(row["broughtInBy"])).Name})
		}
	}
	slices.SortStableFunc(removed, func(a, b RemovedPerson) int { return b.RemovedAt.Compare(a.RemovedAt) })
	return removed, leaving, nil
}

// beingErased reports whether somebody is marked and the last step is not through.
func beingErased(row map[string]any) bool {
	return stringFromAny(row["erasedAt"]) != "" && stringFromAny(row["removedAt"]) != ""
}

func dayOf(value any) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, stringFromAny(value))
	return at, err == nil && !at.IsZero()
}

// canComeBack reports whether somebody is off the team and still has the data to come back.
func (t *wholeTeam) canComeBack(person TickedPerson) bool {
	rows := t.rows[person.ID]
	row := accountRowPayload(rows.user)
	if strings.TrimSpace(stringFromAny(row["primaryEmail"])) == "" || stringFromAny(row["erasedAt"]) != "" || person.Place == auth.PlaceOwner {
		return false
	}
	return stringFromAny(row["removedAt"]) != "" || rows.belongs == auth.BelongsNoMore
}

// removedByTheOwner goes by the place of then. Where that was not kept it is whether whoever did
// it is the Owner now.
func (t *wholeTeam) removedByTheOwner(person TickedPerson) bool {
	row := accountRowPayload(t.rows[person.ID].user)
	if place := stringFromAny(row["removedByPlace"]); place != "" {
		return place == string(auth.PlaceOwner)
	}
	by := BareShortId(stringFromAny(row["removedBy"]))
	return by != "" && by != person.ID && t.person(by).Place == auth.PlaceOwner
}

func (t *wholeTeam) removedPerson(person TickedPerson) RemovedPerson {
	row := accountRowPayload(t.rows[person.ID].user)
	is := RemovedPerson{ID: person.ID, Name: person.Name, Address: strings.TrimSpace(stringFromAny(row["primaryEmail"])),
		Place: auth.Place(stringFromAny(row["removedPlace"])), Permissions: accessStrings(row["removedPermissions"]), BeingErased: beingErased(row)}
	if at, kept := dayOf(row["removedAt"]); kept {
		by := BareShortId(stringFromAny(row["removedBy"]))
		is.RemovedAt, is.Erased, is.Left, is.RemovedBy = at, at.Add(RemovedDataStays), by == person.ID, t.person(by).Name
	}
	is.OwnerBringsBack = t.removedByTheOwner(person)
	of := accessStrings(row["removedRoles"])
	is.Roles = slices.DeleteFunc(inOrder(t.roles), func(role TeamRole) bool { return !slices.Contains(of, role.ID) })
	is.Revision = digestOfJSON("return", person.ID, is.Name, is.Address, row["removedAt"], inOrder(t.roles))
	return is
}

// BringBack lets somebody who was removed onto the team again, as a member with these roles, in
// one transaction. saver is who WhoChangesTheTeam says. It
// answers a RoleRefusal where that is not done for a reason that a person is told.
func (e *MemQLEngine) BringBack(caller context.Context, saver, userID string, roles []string, revision string) (TickedPerson, error) {
	if !auth.PlacesDecide() {
		return TickedPerson{}, ErrNoPermissionsHere
	}
	var back TickedPerson
	err := e.saveAbout(caller, saver, []string{bareSpelling(strings.TrimSpace(userID))}, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		by, person := team.person(saver), team.person(userID)
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, ApprovalOfReturn(person.Name, person.ID))
		if err != nil || refused != nil {
			return nil, refused, err
		}
		if no := team.refusedReturn(by, person); no != nil {
			return nil, no, nil
		}
		brings, no := team.judgeInvited(by, roles)
		switch {
		case no != nil:
			return nil, no, nil
		case team.removedPerson(person).Revision != revision:
			return nil, refusedToLookAgain(), nil
		}
		s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
		if err != nil {
			return nil, nil, err
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, by.ID, accountAuthorityMutation{}, "personBringBack")
		if err := w.bringBack(ctx, team, by, person, brings); err != nil {
			return nil, nil, err
		}
		now, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		if back = now.person(person.ID); len(back.Ticks)+len(back.Unknown) > 0 || back.Standing.Place != auth.PlaceMember {
			return nil, nil, errNotWhatWasToBeSaved
		}
		return w.written, nil, nil
	})
	if err != nil {
		return TickedPerson{}, err
	}
	return back, nil
}

func (t *wholeTeam) refusedReturn(by, person TickedPerson) *RoleRefusal {
	if place := by.Standing.Place; place != auth.PlaceOwner && place != auth.PlaceManager {
		return roleRefused("return_not_yours", "Only the Owner and Managers bring somebody back.")
	}
	switch {
	case !person.Known:
		return roleRefused("return_unknown_person", "This person is not here.")
	case !t.canComeBack(person):
		if stringFromAny(accountRowPayload(t.rows[person.ID].user)["erasedAt"]) != "" {
			return roleRefused("return_erased", "This person's data is erased, so they can't be brought back. Invite them as somebody new.")
		}
		return roleRefused("return_not_removed", "This person was not removed, so there is nobody to bring back.")
	case by.Standing.Place != auth.PlaceOwner && t.removedByTheOwner(person):
		return roleRefused("return_owner_alone", "The Owner removed this person, so only the Owner brings them back.")
	}
	address := accountRowPayload(t.rows[person.ID].user)["primaryEmail"]
	for _, other := range t.rows {
		if row := accountRowPayload(other.user); bareSpelling(other.user.ID) != person.ID && row["active"] == true &&
			strings.EqualFold(strings.TrimSpace(stringFromAny(row["primaryEmail"])), strings.TrimSpace(stringFromAny(address))) {
			return roleRefused("return_address_in_use", "Somebody else on the team has this person's address by now.")
		}
	}
	return nil
}

func (w *accountAccessWriter) bringBack(ctx context.Context, team *wholeTeam, by, person TickedPerson, roles []TeamRole) error {
	// Of whoever was taken out before a removal ended all this, some may still be there.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, _, _, err := w.endAllAccess(ctx, person.ID, now); err != nil {
		return err
	}
	had := team.rows[person.ID]
	if err := errors.Join(w.end(ctx, conceptRbacTick, had.ticks, w.actor), w.end(ctx, conceptPersonsRole, had.roles, w.actor)); err != nil {
		return err
	}
	p := accountRowPayload(w.s.users[person.ID])
	removedAt := stringFromAny(p["removedAt"])
	epoch, _ := intWithOkFromAny(p["revocationEpoch"])
	for _, field := range []string{"place", "removedByPlace", "removedPlace", "removedRoles", "removedPermissions"} {
		delete(p, field)
	}
	for _, field := range []string{"removedAt", "removedBy", "leavesAt", "suspendedAt", "suspendedReason", "deletionScheduledAt"} {
		p[field] = ""
	}
	p["active"], p["role"], p["broughtInBy"], p["signInPolicy"], p["revocationEpoch"] = true, auth.ArrivalRole(""), by.ID, "any", epoch+1
	if err := w.appendRow(ctx, conceptIdentityUser, person.ID, p); err != nil {
		return err
	}
	if err := w.writeMember(ctx, "acct-"+primaryAccountBareId(), person.ID, auth.AccountViewer, false, nil, "added"); err != nil {
		return err
	}
	if err := w.letHave(ctx, by.Place, person.ID, roles); err != nil {
		return err
	}
	if err := w.record(ctx, personBroughtBack, "user", person.ID, map[string]any{
		"userId": person.ID, "removedAt": removedAt, "actorPlace": string(by.Place), "roles": len(roles),
	}); err != nil {
		return err
	}
	return w.markAccess(ctx)
}
