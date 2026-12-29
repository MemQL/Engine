package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// manager.go -- how somebody becomes the Manager, and stops being it.
//
// The Owner offers the place to one person at a time, somebody of the team or somebody new, by a
// letter with a key that works for a day. They take it with that key. Both touch a passkey for
// it (component/identity/http, manager.go), and it is looked at again here whether it is good
// still. There is one Manager: while there is one, nobody is offered the place.
//
// A place comes with nothing of the one before. Whoever becomes the Manager loses their roles
// and all that was ticked for them, the money too, and so does a Manager who stops. The Owner
// may open the money anew. A Manager who stops is a member with the roles that the Owner names
// then, or is taken off the team (person_removal.go), or leaves. Whom they brought in goes
// after seven days unless the Owner keeps them.
//
// Each change is one transaction under the lock of all authority.

// managerOfferRow is the row of identity_ownership that keeps the open offer.
const managerOfferRow = "manager"

const (
	// ManagerOfferLasts is for how long the key of an offer works.
	ManagerOfferLasts = 24 * time.Hour
	managerOfferPause = time.Minute // between two letters
)

// The entries that these changes leave in the log.
const (
	managerInvited      = "manager_invited"
	managerInviteEnded  = "manager_invitation_ended"
	managerNamed        = "manager_named"
	managerStopped      = "manager_stopped"
	managerWaysInReason = "manager_accept"
)

// ManagerAct is one step of these, by somebody whose passkey the caller has seen for it. Digest
// is one of the key in the letter, never the key.
type ManagerAct struct {
	Actor, Session, Passkey string
	Email                   string   // to whom the place is offered
	NewID                   string   // of whoever is offered it and is not here yet
	Digest                  string   // of the key
	Newcomer                *Arrival // the actor, where taking the place is their way in
	Roles, Keep             []string // of a Manager who stops: theirs from then on, and whom the Owner keeps (RemovalRequest)
	Remove                  bool     // or they are taken off the team
	Revision                string   // of what the actor saw
}

// ManagerOffer is the offer to one person. All of the roles and the permissions of Person end
// when they take it.
type ManagerOffer struct {
	Person   TickedPerson // the id alone of somebody new
	Email    string
	New      bool
	Revision string
}

// ManagerNow is who the Manager is, or who is offered it and until when.
type ManagerNow struct {
	Manager TickedPerson // the zero value for nobody
	Offered string
	Until   time.Time
}

func refusedManagerToOthers() *RoleRefusal {
	return roleRefused("manager_not_yours", "Only the Owner decides who is the Manager.")
}

func refusedOfferOver() *RoleRefusal {
	return roleRefused("manager_offer_over", "This invitation is over. Ask the Owner for another one.")
}

// theManager is whoever has that place, also while they are suspended.
func (t *wholeTeam) theManager() (TickedPerson, bool) {
	for _, person := range t.byName() {
		if person.Place == auth.PlaceManager && !person.shutOut() {
			return person, true
		}
	}
	return TickedPerson{}, false
}

// byAddress is whoever has an address, before anybody who had it and is gone.
func (t *wholeTeam) byAddress(address string) (person TickedPerson, found bool) {
	for _, one := range t.byName() {
		if !strings.EqualFold(strings.TrimSpace(stringFromAny(accountRowPayload(t.rows[one.ID].user)["primaryEmail"])), address) {
			continue
		}
		if person, found = one, true; one.Standing.Place != auth.PlaceNone {
			break
		}
	}
	return person, found
}

// refusedAsManager is why nobody makes this person the Manager now, or nil.
func (t *wholeTeam) refusedAsManager(person TickedPerson) error {
	switch row := accountRowPayload(t.rows[person.ID].user); {
	case person.Suspended:
		return roleRefused("manager_suspended", "This person is suspended. End the suspension first.")
	case person.Standing.Place == auth.PlaceOwner:
		return roleRefused("manager_own", "The Owner can't be the Manager as well.")
	case person.Standing.Place == auth.PlaceNone:
		return roleRefused("manager_not_on_team", "This person is not on the team. If they were removed, bring them back first.")
	case addressNotShown(row):
		return ErrAddressNotShown
	}
	if _, there := t.theManager(); there {
		return refusedSecondManager()
	}
	return nil
}

func refusedSecondManager() *RoleRefusal {
	return roleRefused("manager_there", "There is a Manager already, and there is only one.")
}

// managerOffer reads the state of the offer. The zero value has none.
func managerOffer(ctx context.Context, db bun.IDB) (state ownerSettings, err error) {
	var stored []byte
	err = db.QueryRowContext(ctx, "SELECT state FROM identity_ownership WHERE account_id = ?", managerOfferRow).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err == nil {
		err = json.Unmarshal(stored, &state)
	}
	return state, err
}

func (w *accountAccessWriter) storeManagerOffer(ctx context.Context, state ownerSettings) error {
	state.Revision = id.NewShortId()
	stored, err := json.Marshal(state)
	if err == nil {
		_, err = w.tx.ExecContext(ctx, "INSERT INTO identity_ownership (account_id, state) VALUES (?, ?::jsonb) ON CONFLICT (account_id) DO UPDATE SET state = excluded.state", managerOfferRow, string(stored))
	}
	return err
}

// stands reports whether an offer can be taken: its day is not over, and who made it is the
// Owner still.
func (i ownerInvitation) stands(team *wholeTeam) bool { return i.standsAs(team, managerOfferRow) }

func (i ownerInvitation) standsAs(team *wholeTeam, scope string) bool {
	return i.Scope == scope && time.Now().Before(i.Expires) && team.person(i.Issuer).Standing.Place == auth.PlaceOwner
}

// ManagerNow answers the Owner.
func (e *MemQLEngine) ManagerNow(ctx context.Context, asker string) (now ManagerNow, err error) {
	team, state, err := e.readForManager(ctx)
	if err != nil {
		return now, err
	}
	if team.person(asker).Standing.Place != auth.PlaceOwner {
		return now, refusedManagerToOthers()
	}
	now.Manager, _ = team.theManager()
	if state.Pending.stands(team) {
		now.Offered, now.Until = state.Pending.Email, state.Pending.Expires
	}
	return now, nil
}

func (e *MemQLEngine) readForManager(ctx context.Context) (team *wholeTeam, state ownerSettings, err error) {
	if !auth.PlacesDecide() {
		return nil, state, ErrNoPermissionsHere
	}
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, state, errNoDatabaseForCatalog
	}
	if team, err = e.readTeam(ctx); err == nil {
		state, err = managerOffer(ctx, db)
	}
	if err != nil {
		err = unreadRefusal(ctx, CodeAccessUnavailable, "who is the Manager", err)
	}
	return team, state, err
}

// CheckOfferManager is what OfferManager would do now. Nothing is written.
func (e *MemQLEngine) CheckOfferManager(ctx context.Context, act ManagerAct) (ManagerOffer, error) {
	team, state, err := e.readForManager(ctx)
	if err != nil {
		return ManagerOffer{}, err
	}
	return team.judgeOffer(state, act)
}

func (t *wholeTeam) judgeOffer(state ownerSettings, act ManagerAct) (ManagerOffer, error) {
	is := ManagerOffer{Email: strings.ToLower(strings.TrimSpace(act.Email))}
	switch {
	case t.person(act.Actor).Standing.Place != auth.PlaceOwner:
		return is, refusedManagerToOthers()
	case is.Email == "":
		return is, roleRefused("manager_address_missing", "Say to which address the invitation goes.")
	case state.Pending.stands(t):
		return is, roleRefused("manager_offer_open", "Somebody is invited to be the Manager already. Take that back first.")
	case time.Now().Before(state.LastSent.Add(managerOfferPause)):
		return is, roleRefused("manager_offer_too_soon", "There was an invitation a moment ago. Wait a minute.")
	}
	if _, there := t.theManager(); there {
		return is, refusedSecondManager()
	}
	person, here := t.byAddress(is.Email)
	if is.Person, is.New = person, !here; here {
		if err := t.refusedAsManager(person); err != nil {
			return is, err
		}
	}
	is.Revision = t.offerRevision(is, "")
	return is, nil
}

// offerRevision moves with what ends for the person, and with the offer that they take.
func (t *wholeTeam) offerRevision(is ManagerOffer, offer string) string {
	return digestOfJSON("manager", offer, is.Email, is.New, t.revisionOf(is.Person))
}

// changesManager runs change under the lock of all authority, for an act of somebody whose
// passkey is good still. people are those whose sign-ins the change ends.
func (e *MemQLEngine) changesManager(caller context.Context, act ManagerAct, people []string, change func(ctx context.Context, w *accountAccessWriter, team *wholeTeam, state ownerSettings) (refused, err error)) error {
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	actor := BareShortId(act.Actor)
	return e.saveAbout(caller, actor, people, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		if act.Session != "" {
			session, found, err := readSessionAccount(ctx, tx, act.Session)
			if err != nil {
				return nil, nil, err
			}
			if found && (BareShortId(session.UserID) != actor || session.AccountID != primaryAccountBareId()) {
				return nil, refusedManagerToOthers(), nil
			}
		}
		s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
		if err != nil {
			return nil, nil, err
		}
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		state, err := managerOffer(ctx, tx)
		if err != nil {
			return nil, nil, err
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, actor, accountAuthorityMutation{}, "manager")
		refused, err = change(ctx, w, team, state)
		return w.written, refused, err
	})
}

// touched is whoTouched for an act that nobody does without a passkey. no is the refusal.
func (w *accountAccessWriter) touched(ctx context.Context, passkey string) (no, err error) {
	if passkey == "" {
		return ErrSignInEnded, nil
	}
	err = w.whoTouched(ctx, passkey)
	if refusal := (*BuiltinRefusal)(nil); errors.As(err, &refusal) {
		return refusal, nil
	}
	return nil, err
}

// OfferManager stores that the place is offered to somebody, by the key whose digest it gets.
// The caller sends the letter then, and takes the offer back when it did not go.
func (e *MemQLEngine) OfferManager(caller context.Context, act ManagerAct) error {
	return e.changesManager(caller, act, nil, func(ctx context.Context, w *accountAccessWriter, team *wholeTeam, state ownerSettings) (refused, err error) {
		is, no := team.judgeOffer(state, act)
		switch {
		case no != nil:
			return no, nil
		case is.Revision != act.Revision:
			return refusedToLookAgain(), nil
		case act.Digest == "" || is.New && act.NewID == "":
			return refusedOfferOver(), nil
		}
		if no, err := w.touched(ctx, act.Passkey); no != nil || err != nil {
			return no, err
		}
		subject := is.Person.ID
		if is.New {
			subject = BareShortId(act.NewID)
		}
		now := time.Now().UTC()
		state.LastSent = now
		state.Pending = ownerInvitation{Scope: managerOfferRow, Issuer: w.actor, Email: is.Email, Subject: subject, Digest: act.Digest,
			Passkey: BareShortId(act.Passkey), Expires: now.Add(ManagerOfferLasts)}
		if err := w.storeManagerOffer(ctx, state); err != nil {
			return nil, err
		}
		return nil, w.record(ctx, managerInvited, "user", subject, map[string]any{"userId": subject, "new": is.New})
	})
}

// EndManagerOffer takes the offer back. With a digest it is that one alone, whose letter did not
// go: then the next one need not wait.
func (e *MemQLEngine) EndManagerOffer(caller context.Context, act ManagerAct) error {
	return e.changesManager(caller, act, nil, func(ctx context.Context, w *accountAccessWriter, team *wholeTeam, state ownerSettings) (refused, err error) {
		switch {
		case team.person(w.actor).Standing.Place != auth.PlaceOwner:
			return refusedManagerToOthers(), nil
		case !state.Pending.stands(team) || act.Digest != "" && act.Digest != state.Pending.Digest:
			return roleRefused("manager_offer_none", "Nobody is invited to be the Manager."), nil
		}
		subject := state.Pending.Subject
		state.Pending = ownerInvitation{}
		if act.Digest != "" {
			state.LastSent = time.Time{}
		}
		if err := w.storeManagerOffer(ctx, state); err != nil {
			return nil, err
		}
		return nil, w.record(ctx, managerInviteEnded, "user", subject, map[string]any{"userId": subject, "sent": act.Digest == ""})
	})
}

// CheckBecomingManager is what whoever has the key takes with it. Nothing is written.
func (e *MemQLEngine) CheckBecomingManager(ctx context.Context, digest string) (ManagerOffer, error) {
	team, state, err := e.readForManager(ctx)
	if err != nil {
		return ManagerOffer{}, err
	}
	return team.judgeTaking(state, digest)
}

func (t *wholeTeam) judgeTaking(state ownerSettings, digest string) (ManagerOffer, error) {
	offer := state.Pending
	if digest == "" || digest != offer.Digest || !offer.stands(t) {
		return ManagerOffer{}, refusedOfferOver()
	}
	is := ManagerOffer{Person: t.person(offer.Subject), Email: offer.Email}
	is.New = !is.Person.Known
	if is.New {
		if _, there := t.theManager(); there {
			return ManagerOffer{}, refusedSecondManager()
		}
		if err := t.refusedAddress(is.Email); err != nil {
			return ManagerOffer{}, roleRefused("manager_address_in_use", "Somebody has this address here by now. The Owner can invite them once more.")
		}
	} else if !strings.EqualFold(strings.TrimSpace(stringFromAny(accountRowPayload(t.rows[is.Person.ID].user)["primaryEmail"])), is.Email) {
		return ManagerOffer{}, refusedOfferOver()
	} else if err := t.refusedAsManager(is.Person); err != nil {
		return ManagerOffer{}, err
	}
	is.Revision = t.offerRevision(is, state.Revision)
	return is, nil
}

// BecomeManager has whoever holds the key take the place.
func (e *MemQLEngine) BecomeManager(caller context.Context, act ManagerAct) error {
	return e.changesManager(caller, act, []string{BareShortId(act.Actor)}, func(ctx context.Context, w *accountAccessWriter, team *wholeTeam, state ownerSettings) (refused, err error) {
		is, no := team.judgeTaking(state, act.Digest)
		who := act.Newcomer
		switch {
		case no != nil:
			return no, nil
		case is.Person.ID != w.actor || is.New != (who != nil),
			who != nil && (BareShortId(who.UserID) != w.actor || !strings.EqualFold(who.Email, is.Email) || who.Invitation != "" || who.ByLink || who.FirstOwner):
			return refusedOfferOver(), nil
		case is.Revision != act.Revision:
			return refusedToLookAgain(), nil
		}
		if no, err := w.touched(ctx, act.Passkey); no != nil || err != nil {
			return no, err
		}
		person := accountRowPayload(w.s.users[w.actor])
		if is.New {
			w.newcomer = w.actor
			person = who.row(auth.Role(auth.ArrivalRole("")))
		}
		from := state.Pending.Issuer
		person["place"], person["broughtInBy"], person["leavesAt"] = string(auth.PlaceManager), from, ""
		if err := w.appendRow(ctx, conceptIdentityUser, w.actor, person); err != nil {
			return nil, err
		}
		if team.rows[w.actor].belongs != auth.BelongsHere {
			if err := w.writeMember(ctx, "acct-"+primaryAccountBareId(), w.actor, auth.AccountViewer, false, nil, membershipOriginInvitation); err != nil {
				return nil, err
			}
		}
		state.Pending, state.LastSent = ownerInvitation{}, time.Time{}
		if err := errors.Join(
			w.endRolesAndTicks(ctx, is.Person, team.rows[w.actor], auth.PlaceManager),
			w.endWaysInOthersMade(ctx, w.actor, person, managerWaysInReason, time.Now().UTC()),
			w.storeManagerOffer(ctx, state),
			writeIdentityLetter(ctx, w.tx, LetterManagerNamed, w.actor, storedTime(time.Now()), from, time.Now().UTC()),
			w.record(ctx, managerNamed, "user", w.actor, map[string]any{"userId": w.actor, "namedBy": from, "new": is.New}),
			w.markAccess(ctx),
		); err != nil {
			return nil, err
		}
		return nil, w.isTheManager(ctx, w.actor)
	})
}

// isTheManager reads what is stored now, and is an error unless this person and nobody else is
// the Manager, with no role and nothing ticked.
func (w *accountAccessWriter) isTheManager(ctx context.Context, person string) error {
	after, err := w.e.readTeam(ctx)
	if err != nil {
		return err
	}
	for _, one := range after.byName() {
		if (one.Place == auth.PlaceManager && !one.shutOut()) != (one.ID == person) {
			return errNotWhatWasToBeSaved
		}
	}
	has := func(row memorynodes.MemoryNode) bool { return accountRowPayload(row)["active"] == true }
	if rows := after.rows[person]; after.person(person).Standing.Place != auth.PlaceManager || slices.ContainsFunc(slices.Concat(rows.roles, rows.ticks), has) {
		return errNotWhatWasToBeSaved
	}
	return nil
}

// judgeStepDown is the Manager, for the Owner who has them stop. revision moves with their
// place and with every role that there is.
func (t *wholeTeam) judgeStepDown(asker string, remove bool) (person TickedPerson, revision string, no *RoleRefusal) {
	person, there := t.theManager()
	switch {
	case t.person(asker).Standing.Place != auth.PlaceOwner:
		return person, "", refusedManagerToOthers()
	case !there:
		return person, "", roleRefused("manager_none", "There is no Manager.")
	case person.Suspended && !remove:
		return person, "", roleRefused("manager_suspended", "This person is suspended. End the suspension first, or remove them.")
	}
	return person, t.revisionOf(person), nil
}

// CheckStepDown is who the Manager is, and who goes with their place, to become a member or with
// remove to go themselves. With the revision of that, it says as well whether what the Owner
// chose would do. Nothing is written.
func (e *MemQLEngine) CheckStepDown(ctx context.Context, act ManagerAct) (Removal, error) {
	var revision string
	var chosen *RoleRefusal
	is, err := e.checkRemoval(ctx, func(team *wholeTeam) (person TickedPerson, no *RoleRefusal) {
		if person, revision, no = team.judgeStepDown(act.Actor, act.Remove); no == nil && act.Revision != "" {
			is := team.removalOf(person)
			_, chosen = team.judgeAfterwards(&is, act)
		}
		return person, no
	})
	if err != nil {
		return is, err
	}
	is.Revision = digestOfJSON("steps-down", is.Revision, revision)
	switch {
	case act.Revision != "" && act.Revision != is.Revision:
		return Removal{}, refusedToLookAgain()
	case chosen != nil:
		return Removal{}, chosen
	}
	return is, nil
}

// judgeAfterwards is the roles that the Manager has afterwards, and puts into is whom the Owner
// keeps. Or it is why that would not do.
func (t *wholeTeam) judgeAfterwards(is *Removal, act ManagerAct) (roles []TeamRole, no *RoleRefusal) {
	if !act.Remove {
		if roles, no = t.judgeInvited(t.person(act.Actor), act.Roles); no != nil {
			return nil, no
		}
	}
	return roles, is.keeps(act.Keep)
}

// StepDown makes the Manager a member with the roles that the Owner names, or takes them off the
// team.
func (e *MemQLEngine) StepDown(caller context.Context, act ManagerAct) error {
	// What the apps say is read before the lock is taken, as for a removal.
	seen, err := e.CheckStepDown(caller, act)
	if err != nil {
		return err
	}
	return e.changesManager(caller, act, seen.people(), func(ctx context.Context, w *accountAccessWriter, team *wholeTeam, _ ownerSettings) (refused, err error) {
		person, revision, no := team.judgeStepDown(w.actor, act.Remove)
		if no != nil {
			return no, nil
		}
		is := team.removalOf(person)
		is.goesOn(seen.things())
		if digestOfJSON("steps-down", is.Revision, revision) != act.Revision {
			return refusedToLookAgain(), nil
		}
		roles, no := team.judgeAfterwards(&is, act)
		if no != nil {
			return no, nil
		}
		if no, err := w.touched(ctx, act.Passkey); no != nil || err != nil {
			return no, err
		}
		leaves := []string{}
		if act.Remove {
			leaves, err = append(leaves, person.ID), w.takeOffTheTeam(ctx, team, &is, personRemoved)
		} else {
			err = w.makeMember(ctx, team, person, roles)
		}
		if err != nil {
			return nil, err
		}
		gone, err := w.withoutTheirManager(ctx, team, &is, act.Keep)
		if err != nil {
			return nil, err
		}
		brought := []string{}
		for _, one := range is.BroughtIn {
			brought = append(brought, one.ID)
		}
		if err := errors.Join(
			w.record(ctx, managerStopped, "user", person.ID, map[string]any{"userId": person.ID, "roles": roleIDs(roles), "broughtIn": brought, "kept": namesOf(is.Kept), "removed": act.Remove}),
			w.markAccess(ctx),
		); err != nil {
			return nil, err
		}
		return nil, e.areOffTheTeam(ctx, append(leaves, gone...))
	})
}

// makeMember has the Manager be a member with these roles and nothing else.
func (w *accountAccessWriter) makeMember(ctx context.Context, team *wholeTeam, person TickedPerson, roles []TeamRole) error {
	row := accountRowPayload(w.s.users[person.ID])
	row["place"], row["leavesAt"] = string(auth.PlaceMember), ""
	if err := w.appendRow(ctx, conceptIdentityUser, person.ID, row); err != nil {
		return err
	}
	if _, err := w.endInvitationsOf(ctx, person.ID); err != nil {
		return err
	}
	by := team.person(w.actor).Place
	if err := w.endRolesAndTicks(ctx, person, team.rows[person.ID], by); err != nil {
		return err
	}
	return w.letHave(ctx, by, person.ID, roles)
}
