package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// handing_on.go -- what a hand-over makes of the others, where places decide.
//
// The Owner who hands on ticks who is their own team when they send the invitation. Whoever
// accepts says what becomes of the former Owner: the Manager, a member with roles, or not on the
// team any more. Where there is a Manager already they say the same of them, so that one of the
// two is the Manager afterwards, or nobody. Without these answers nothing is handed on. What each
// of them chose is in what their passkey signs (component/identity/http, ownership.go).
//
// The team that was ticked is brought in by the former Owner from then on if they are the
// Manager. Everybody else whom they brought in is the new Owner's: they stay with the instance.
// All of it is written in the transaction that changes the Owner (changeOwners in ownership.go).

// Becomes is what somebody is after a hand-over.
type Becomes string

const (
	BecomesManager Becomes = "manager"
	BecomesMember  Becomes = "member"
	BecomesNobody  Becomes = "gone" // off the team
)

func (b Becomes) place() auth.Place {
	return map[Becomes]auth.Place{BecomesManager: auth.PlaceManager, BecomesMember: auth.PlaceMember}[b]
}

// AfterHandOver is what becomes of somebody who had a place above a member's.
type AfterHandOver struct {
	Is    Becomes
	Roles []string // of a member, one at least
	Keep  []string // of a Manager who stops: whom the new Owner keeps (RemovalRequest)
}

// HandOverAnswer is what whoever accepts chose, by what they saw.
type HandOverAnswer struct {
	Revision        string
	Former, Manager AfterHandOver
}

// HandOver is what there is to choose for whoever accepts.
type HandOver struct {
	Former    TickedPerson
	Manager   TickedPerson        // the zero value where nobody is asked about: there is none, or it is whoever accepts
	Team      []TickedPerson      // whom the former Owner ticked as their own
	BroughtIn []TickedPerson      // by the Manager
	Roles     []TeamRole          // that there are
	GoesOn    map[string][]GoesOn // of an app through the former Owner, the Manager and whom that one brought in, by id
	Revision  string

	stops Removal // of the Manager
}

// handOverPlan is an answer that was judged.
type handOverPlan struct {
	is                          HandOver
	says                        HandOverAnswer
	formersRoles, managersRoles []TeamRole
}

// CheckHandOver is what whoever has the key of the invitation is asked. With an answer it says
// as well whether that one would do. Nothing is written.
func (e *MemQLEngine) CheckHandOver(ctx context.Context, digest string, answer *HandOverAnswer) (HandOver, error) {
	if !auth.PlacesDecide() {
		return HandOver{}, errOwnership
	}
	db := e.authorityReader(ctx)
	if db == nil {
		return HandOver{}, errNoAccountDatabase
	}
	s, err := loadAccountAccess(ctx, db, primaryAccountBareId())
	if err != nil {
		return HandOver{}, err
	}
	var state ownerSettings
	var stored []byte
	err = db.QueryRowContext(ctx, "SELECT state FROM identity_ownership WHERE account_id=?", s.ownershipRow()).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return HandOver{}, errOwnership
	}
	if err == nil {
		err = json.Unmarshal(stored, &state)
	}
	if err != nil {
		return HandOver{}, err
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return HandOver{}, err
	}
	if sent := state.Pending; !sent.Whole || digest == "" || digest != sent.Digest || !sent.standsAs(team, "instance") {
		return HandOver{}, errOwnership
	}
	is := team.handsOver(state)
	things, err := e.whatGoesOn(ctx, is.people())
	if err != nil {
		return HandOver{}, unreadRefusal(ctx, CodeAccessUnavailable, "what goes on after these people", err)
	}
	is.goesOn(things)
	if answer != nil {
		if _, no := team.judgeHandOver(is, answer); no != nil {
			return HandOver{}, no
		}
	}
	return is, nil
}

// handsOver is what there is to choose about the invitation that is open.
func (t *wholeTeam) handsOver(state ownerSettings) HandOver {
	to := BareShortId(state.Pending.Subject)
	is := HandOver{Former: t.person(state.Pending.Issuer), Roles: inOrder(t.roles)}
	facts := []any{"hand-over", state.Revision, is.Former.Name, t.revisionOf(is.Former)}
	if manager, there := t.theManager(); there && manager.ID != to {
		is.Manager, is.stops = manager, t.removalOf(manager)
		is.stops.BroughtIn = slices.DeleteFunc(is.stops.BroughtIn, func(one LeavingPerson) bool { return one.ID == to })
		for _, one := range is.stops.BroughtIn {
			is.BroughtIn = append(is.BroughtIn, one.TickedPerson)
		}
		facts = append(facts, manager.ID, manager.Name, t.revisionOf(manager))
	}
	for _, person := range t.byName() {
		if slices.Contains(state.Pending.Team, person.ID) && person.ID != to && person.isMember() {
			is.Team = append(is.Team, person)
		}
	}
	for _, people := range [][]TickedPerson{is.Team, is.BroughtIn} {
		named := []string{}
		for _, one := range people {
			named = append(named, one.ID, one.Name)
		}
		facts = append(facts, named)
	}
	is.Revision = digestOfJSON(facts...)
	return is
}

// goesOn puts in what the apps say, which whoever accepts is shown as well.
func (h *HandOver) goesOn(things map[string][]GoesOn) {
	h.GoesOn = map[string][]GoesOn{}
	for _, person := range h.people() {
		if len(things[person]) > 0 {
			h.GoesOn[person] = things[person]
		}
	}
	h.Revision = digestOfJSON(h.Revision, h.GoesOn)
}

// isMember reports whether somebody is on the team as a member, also while they are suspended.
func (p TickedPerson) isMember() bool { return p.Place == auth.PlaceMember && !p.shutOut() }

// people is everybody whose access such a hand-over can end.
func (h HandOver) people() []string {
	if h.Former.ID == "" {
		return nil
	}
	people := []string{h.Former.ID}
	if h.Manager.ID != "" {
		people = append(people, h.stops.people()...)
	}
	return people
}

// judgeHandOver is the answer as it would be done, or why not.
func (t *wholeTeam) judgeHandOver(is HandOver, answer *HandOverAnswer) (*handOverPlan, *RoleRefusal) {
	known := []Becomes{BecomesManager, BecomesMember, BecomesNobody}
	switch {
	case answer == nil || !slices.Contains(known, answer.Former.Is):
		return nil, roleRefused("handover_answer_missing", "Say whether the former Owner is the Manager, a member or not on the team from then on.")
	case answer.Revision != is.Revision:
		return nil, refusedToLookAgain()
	case is.Manager.ID != "" && !slices.Contains(known, answer.Manager.Is):
		return nil, roleRefused("handover_manager_missing", "There is a Manager. Say whether they are it from then on, a member or not on the team.")
	case is.Manager.ID != "" && answer.Former.Is == BecomesManager && answer.Manager.Is == BecomesManager:
		return nil, refusedSecondManager()
	case answer.Manager.Is == BecomesMember && is.Manager.Suspended:
		return nil, roleRefused("manager_suspended", "The Manager is suspended. They stay the Manager, or are removed.")
	}
	plan := &handOverPlan{is: is, says: *answer}
	owner := TickedPerson{Place: auth.PlaceOwner, Standing: auth.Standing{Place: auth.PlaceOwner}}
	var no *RoleRefusal
	if answer.Former.Is == BecomesMember {
		plan.formersRoles, no = t.judgeInvited(owner, answer.Former.Roles)
	}
	if no == nil && is.Manager.ID != "" && answer.Manager.Is != BecomesManager {
		if answer.Manager.Is == BecomesMember {
			plan.managersRoles, no = t.judgeInvited(owner, answer.Manager.Roles)
		}
		if no == nil {
			no = plan.is.stops.keeps(answer.Manager.Keep)
		}
	}
	if no != nil {
		return nil, no
	}
	return plan, nil
}

// ownTeam is whom the Owner ticks as their own team: members, and not whoever gets the invitation.
func (t *wholeTeam) ownTeam(ticked []string, email string) (own []string, no *RoleRefusal) {
	for _, one := range ticked {
		person := t.person(one)
		if !person.isMember() || strings.EqualFold(strings.TrimSpace(stringFromAny(accountRowPayload(t.rows[person.ID].user)["primaryEmail"])), email) {
			return nil, roleRefused("handover_own_team", "One of the people whom you ticked is not a member, or is who you hand on to.")
		}
		own = append(own, person.ID)
	}
	slices.Sort(own)
	return slices.Compact(own), nil
}

// settlesTheOthers writes what whoever accepted chose. The new Owner is stored as that by now, and
// the former one is a member with nothing. It puts into detail what it did.
func (w *accountAccessWriter) settlesTheOthers(ctx context.Context, owner string, plan *handOverPlan, detail map[string]any) error {
	team, err := w.e.readTeam(ctx)
	if err != nil {
		return err
	}
	former, gone := team.person(plan.is.Former.ID), []string{}
	if manager := plan.is.Manager; manager.ID != "" && plan.says.Manager.Is != BecomesManager {
		if gone, err = w.stopsTheManager(ctx, team, plan); err != nil {
			return err
		}
	}
	switch plan.says.Former.Is {
	case BecomesManager:
		row := accountRowPayload(w.s.users[former.ID])
		row["place"], row["broughtInBy"], row["leavesAt"] = string(auth.PlaceManager), owner, ""
		if err = w.appendRow(ctx, conceptIdentityUser, former.ID, row); err == nil {
			err = w.record(ctx, managerNamed, "user", former.ID, map[string]any{"userId": former.ID, "namedBy": owner, "new": false})
		}
	case BecomesMember:
		row := accountRowPayload(w.s.users[former.ID])
		row["broughtInBy"], row["leavesAt"] = owner, ""
		if err = w.appendRow(ctx, conceptIdentityUser, former.ID, row); err == nil {
			err = w.letHave(ctx, auth.PlaceOwner, former.ID, plan.formersRoles)
		}
	default:
		gone, err = append(gone, former.ID), w.takeOffTheTeam(ctx, team, &Removal{LeavingPerson: LeavingPerson{TickedPerson: former}}, personRemoved)
	}
	if err != nil {
		return err
	}
	// What the former Owner sent lets people in for the instance, so it is the new Owner's too.
	for _, row := range openInvitationsOf(valuesOf(w.s.invitations), former.ID) {
		p := accountRowPayload(row)
		p["inviterId"], p["inviterName"] = conceptIdentityUser+":"+owner, stringFromAny(accountRowPayload(w.s.users[owner])["displayName"])
		if err := w.appendRow(ctx, conceptIdentityInvitation, row.ID, p); err != nil {
			return err
		}
	}
	theirs := []string{}
	for _, person := range team.byName() {
		if person.ID == owner || person.ID == former.ID || person.Place == auth.PlaceNone || person.shutOut() || slices.Contains(gone, person.ID) {
			continue
		}
		row, by := accountRowPayload(w.s.users[person.ID]), owner
		if plan.says.Former.Is == BecomesManager && slices.ContainsFunc(plan.is.Team, func(one TickedPerson) bool { return one.ID == person.ID }) {
			by, theirs = former.ID, append(theirs, person.ID)
			row["leavesAt"] = "" // also of a Manager who stops: the new one has them
		} else if person.BroughtIn != former.ID {
			continue
		}
		row["broughtInBy"] = by
		if err := w.appendRow(ctx, conceptIdentityUser, person.ID, row); err != nil {
			return err
		}
	}
	detail["former"], detail["team"] = string(plan.says.Former.Is), theirs
	if plan.is.Manager.ID != "" {
		detail["manager"], detail["previousManager"] = string(plan.says.Manager.Is), plan.is.Manager.ID
	}
	return errors.Join(w.e.areOffTheTeam(ctx, gone), w.isHandedOn(ctx, owner, plan))
}

// stopsTheManager has the Manager be a member or go, with whom they brought in, as StepDown does.
func (w *accountAccessWriter) stopsTheManager(ctx context.Context, team *wholeTeam, plan *handOverPlan) (gone []string, err error) {
	manager, is, after := team.person(plan.is.Manager.ID), plan.is.stops, plan.says.Manager
	if after.Is == BecomesMember {
		err = w.makeMember(ctx, team, manager, plan.managersRoles)
	} else {
		gone, err = append(gone, manager.ID), w.takeOffTheTeam(ctx, team, &is, personRemoved)
	}
	if err != nil {
		return nil, err
	}
	went, err := w.withoutTheirManager(ctx, team, &is, after.Keep)
	if err != nil {
		return nil, err
	}
	brought := []string{}
	for _, one := range is.BroughtIn {
		brought = append(brought, one.ID)
	}
	return append(gone, went...), w.record(ctx, managerStopped, "user", manager.ID, map[string]any{
		"userId": manager.ID, "roles": roleIDs(plan.managersRoles), "broughtIn": brought, "kept": namesOf(is.Kept), "removed": after.Is == BecomesNobody})
}

// isHandedOn reads what is stored now, and is an error unless there is this one Owner, and the
// Manager who was chosen or nobody.
func (w *accountAccessWriter) isHandedOn(ctx context.Context, owner string, plan *handOverPlan) error {
	after, err := w.e.readTeam(ctx)
	if err != nil {
		return err
	}
	manager := ""
	if plan.says.Former.Is == BecomesManager {
		manager = plan.is.Former.ID
	} else if plan.is.Manager.ID != "" && plan.says.Manager.Is == BecomesManager {
		manager = plan.is.Manager.ID
	}
	for _, one := range after.byName() {
		if !one.shutOut() && ((one.Place == auth.PlaceOwner) != (one.ID == owner) || (one.Place == auth.PlaceManager) != (one.ID == manager)) {
			return errNotWhatWasToBeSaved
		}
	}
	if after.person(plan.is.Former.ID).Place != plan.says.Former.Is.place() {
		return errNotWhatWasToBeSaved
	}
	return nil
}
