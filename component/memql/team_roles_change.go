package memql

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// team_roles_change.go -- how roles are made, changed and given.
//
// The Owner and Managers do that, each in their own session, and nobody for themselves. A
// Manager puts into a role, and gives with one, only what they have. No role holds money,
// whoever saves it. A member keeps at least one role through every one of these changes, and
// the Owner and Managers have none.
//
// A change is judged under the lock of all authority by what is stored then. What somebody
// confirmed comes with a revision of what they saw, and is refused when that is another by now.

// What a RoleChange does.
const (
	RoleSaved   = "save"
	RoleReset   = "reset"
	RoleDeleted = "delete"
)

// roleSaves is the operation that makes each change.
var roleSaves = map[string]string{RoleSaved: "roleSave", RoleReset: "roleReset", RoleDeleted: "roleDelete"}

// longestRoleName is how many letters the name of a role has at most.
const longestRoleName = 60

// RoleRefusal is why a change of roles is not made: a code for a client, a message for a
// person, which calls a permission by the words of its app, and the permissions it is about.
type RoleRefusal struct {
	Code, Message string
	About         []string
	People        []RoleEffect // whom it concerns, where it is about people
}

func (r *RoleRefusal) Error() string { return r.Code + ": " + r.Message }

func roleRefused(code, message string, about ...string) *RoleRefusal {
	return &RoleRefusal{Code: code, Message: message, About: about}
}

func refusedAsUnknownRole() *RoleRefusal {
	return roleRefused("role_unknown", "This role is not here any more.")
}

func refusedToLookAgain() *RoleRefusal {
	return roleRefused("roles_look_again", "Something about this has changed in the meantime. Look again, and then save.")
}

// RoleChange is one change of one role.
type RoleChange struct {
	Does        string   // RoleSaved, RoleReset or RoleDeleted
	Role        string   // its bare id, "" for a new one
	Name        string   // of a role that is saved
	Permissions []string // the same, all of them
	Drops       []string // what no app here declares and the role is to lose all the same
	Replacement string   // the role for whoever has only the one that is deleted
	Revision    string   // the outcome's that somebody confirmed. A new role does without one
}

// RoleEffect is what one person gains and loses by a change, as permissions that they hold.
// Ends is the money among it that was ticked for them, which ends with what it needs: it does
// not come back when somebody gives them that again.
type RoleEffect struct {
	ID, Name           string
	Gains, Loses, Ends []string
}

// RoleOutcome is what a change comes to.
type RoleOutcome struct {
	Role        TeamRole     // after the change, or the one that is deleted
	Before      TeamRole     // the zero value for a new role
	Same        []TeamRole   // those with exactly the same permissions
	People      []RoleEffect // who gains or loses something, by name
	OnlyThis    []RoleEffect // who has no role but the deleted one, by name
	Stayed      []string     // what no app here declares, and the save did not name
	Invitations int          // open invitations that bring the role
	InvitedOnly int          // and those that bring no other one than the deleted
	Revision    string

	replacement TeamRole
	holders     []RoleEffect // everybody who has it, with who is shut out
	invitations []memorynodes.MemoryNode
}

// NeedsReplacement reports whether somebody would be left without a role.
func (o RoleOutcome) NeedsReplacement() bool {
	return o.replacement.ID == "" && len(o.OnlyThis)+o.InvitedOnly > 0
}

// RoleInUse is a role with who has it, for the Owner and Managers.
type RoleInUse struct {
	TeamRole
	People []TickedPerson // by name, also who is suspended
	Same   []TeamRole     // others with exactly the same permissions
}

// TeamRoles is every role that there is, by name, and every member who has none that counts
// here, because the program no longer brings the one that they had.
func (e *MemQLEngine) TeamRoles(ctx context.Context) (all []RoleInUse, without []TickedPerson, err error) {
	team, err := e.readTeam(ctx)
	if err != nil {
		return nil, nil, unreadRefusal(ctx, CodeAccessUnavailable, "the roles", err)
	}
	for _, role := range inOrder(team.roles) {
		one := RoleInUse{TeamRole: role, Same: team.sameAs(role)}
		for _, person := range team.byName() {
			if person.hasRole(role.ID) && !person.shutOut() {
				one.People = append(one.People, person)
			}
		}
		all = append(all, one)
	}
	for _, person := range team.byName() {
		if person.Place == auth.PlaceMember && len(person.Roles) == 0 && !person.shutOut() {
			without = append(without, person)
		}
	}
	return all, without, nil
}

// PersonsRoles is PersonsTicks with the revision that a change of their roles has to come with.
func (e *MemQLEngine) PersonsRoles(ctx context.Context, userID string) (person TickedPerson, revision string, err error) {
	team, err := e.readTeam(ctx)
	if err != nil {
		return TickedPerson{}, "", unreadRefusal(ctx, CodeAccessUnavailable, "what this person may do", err)
	}
	person = team.person(userID)
	return person, team.revisionOf(person), nil
}

// CheckRoles is what a change would come to if asker made it now, which is what ChangeRoles
// then does with its revision. Nothing is written.
func (e *MemQLEngine) CheckRoles(ctx context.Context, asker string, change RoleChange) (RoleOutcome, error) {
	if !auth.PlacesDecide() {
		return RoleOutcome{}, ErrNoPermissionsHere
	}
	unread := func(err error) error { return unreadRefusal(ctx, CodeAccessUnavailable, "the roles", err) }
	team, err := e.readTeam(ctx)
	if err != nil {
		return RoleOutcome{}, unread(err)
	}
	invitations, err := e.openInvitations(ctx)
	if err != nil {
		return RoleOutcome{}, unread(err)
	}
	outcome, refused := team.judge(team.person(asker), change, invitations)
	if refused != nil {
		return RoleOutcome{}, refused
	}
	return outcome, nil
}

// ChangeRoles saves, resets or deletes a role, in one transaction under the lock of all
// authority. saver is who WhoChangesTheTeam says. It answers a
// RoleRefusal where the change is not made for a reason that a person is told.
func (e *MemQLEngine) ChangeRoles(caller context.Context, saver string, change RoleChange) (RoleOutcome, error) {
	if !auth.PlacesDecide() {
		return RoleOutcome{}, ErrNoPermissionsHere
	}
	var outcome RoleOutcome
	err := e.saveUnderAuthority(caller, saver, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		invitations, err := e.openInvitations(ctx)
		if err != nil {
			return nil, nil, err
		}
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, approvalOfRole(change.Does, team.roles[change.Role], change.Name))
		if err != nil || refused != nil {
			return nil, refused, err
		}
		by := team.person(saver)
		judged, no := team.judge(by, change, invitations)
		switch {
		case no != nil:
			return nil, no, nil
		case judged.Revision != change.Revision && (change.Role != "" || change.Revision != ""):
			return nil, refusedToLookAgain(), nil
		case judged.NeedsReplacement():
			return nil, roleRefused("role_replacement_needed", "Somebody has only this role, or is invited with it alone. Choose another one for them first."), nil
		}
		outcome = judged
		if change.Role == "" {
			outcome.Role.ID = id.NewShortId()
		}
		written, err = e.writeRole(ctx, tx, team, by, change.Does, outcome)
		if err != nil || len(written) == 0 {
			return nil, nil, err
		}
		after, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		if now, there := after.roles[outcome.Role.ID]; there == (change.Does == RoleDeleted) || there && !sameRole(now, outcome.Role) {
			return nil, nil, errNotWhatWasToBeSaved
		}
		for _, one := range outcome.OnlyThis {
			if len(after.people[one.ID].Roles) == 0 {
				return nil, nil, errNotWhatWasToBeSaved
			}
		}
		return written, nil, nil
	})
	if err != nil {
		return RoleOutcome{}, err
	}
	return outcome, nil
}

var errNotWhatWasToBeSaved = errors.New("what is stored is not what was to be saved")

// GivenRoles is what giving somebody these roles comes to.
type GivenRoles struct {
	Person   TickedPerson // as they are after it
	Effect   RoleEffect
	Revision string // for the next change

	want         []string
	given, taken []TeamRole
}

// CheckRolesOf is what GiveRoles would come to now. Nothing is written.
func (e *MemQLEngine) CheckRolesOf(ctx context.Context, asker, userID string, roles []string) (GivenRoles, error) {
	if !auth.PlacesDecide() {
		return GivenRoles{}, ErrNoPermissionsHere
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return GivenRoles{}, unreadRefusal(ctx, CodeAccessUnavailable, "the roles", err)
	}
	person := team.person(userID)
	is, refused := team.judgeRolesOf(team.person(asker), person, roles, team.revisionOf(person))
	if refused != nil {
		return GivenRoles{}, refused
	}
	return is, nil
}

// GiveRoles makes a member's roles these and no others, in one transaction under the lock of
// all authority. A role that this program does not know stays (TickedPerson.Unknown). revision
// is the one that PersonsRoles gave. saver is who WhoChangesTheTeam says. It answers a
// RoleRefusal where that is not done for a reason that a person is told.
func (e *MemQLEngine) GiveRoles(caller context.Context, saver, userID string, roles []string, revision string) (GivenRoles, error) {
	if !auth.PlacesDecide() {
		return GivenRoles{}, ErrNoPermissionsHere
	}
	var done GivenRoles
	err := e.saveUnderAuthority(caller, saver, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		by, person := team.person(saver), team.person(userID)
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, ApprovalOfRoles(person.Name, person.ID))
		if err != nil || refused != nil {
			return nil, refused, err
		}
		is, no := team.judgeRolesOf(by, person, roles, revision)
		if no != nil {
			return nil, no, nil
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, team.state(by.ID, person.ID), by.ID, accountAuthorityMutation{}, "personRolesSet")
		if err := w.putRoles(ctx, team, person.ID, is.want); err != nil {
			return nil, nil, err
		}
		if err := w.recordRolesOf(ctx, by.Place, is.Effect, is.given, is.taken); err != nil {
			return nil, nil, err
		}
		if err := w.endMoney(ctx, team, by.Place, is.Effect); err != nil {
			return nil, nil, err
		}
		if len(w.written) > 0 {
			if team, err = e.readTeam(ctx); err != nil {
				return nil, nil, err
			}
		}
		done = is
		done.Person = team.person(person.ID)
		done.Revision = team.revisionOf(done.Person)
		if !slices.Equal(roleIDs(done.Person.Roles), is.want) {
			return nil, nil, errNotWhatWasToBeSaved
		}
		return w.written, nil, nil
	})
	if err != nil {
		return GivenRoles{}, err
	}
	return done, nil
}

// saveUnderAuthority is writeUnderAuthority for a saver, and announces what is stored.
func (e *MemQLEngine) saveUnderAuthority(caller context.Context, saver string, save func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error)) error {
	return e.saveAbout(caller, saver, nil, save)
}

// saveAbout is saveUnderAuthority for a save that ends the access of these people, by their
// bare ids. It holds their rows from before the lock on. What lets one of them in is stored only
// while their row is as it was (component/identity, Store.AsRead), so it is either there for the
// save to end, or is not stored after it.
func (e *MemQLEngine) saveAbout(caller context.Context, saver string, people []string, save func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error)) error {
	written, err := e.writeHolding(caller, people, save)
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(caller, saver, written)
	return nil
}

// writeUnderAuthority runs a save in one transaction under the lock of all authority. What it
// wrote is stored then, and for the caller to announce. refused is the answer to whoever saves,
// as it is, and nothing is stored then. Any other error says to try again.
func (e *MemQLEngine) writeUnderAuthority(caller context.Context, save func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error)) ([]memorynodes.Node, error) {
	return e.writeHolding(caller, nil, save)
}

// writeHolding is writeUnderAuthority for a save about these people (saveAbout).
func (e *MemQLEngine) writeHolding(caller context.Context, people []string, save func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error)) ([]memorynodes.Node, error) {
	unavailable := func(err error) error {
		if caller.Err() != nil {
			return err
		}
		return &BuiltinRefusal{Status: 14 /* Unavailable */, Code: CodeAccessUnavailable, Sentence: "this could not be saved just now; try again: " + err.Error()}
	}
	db := e.database()
	if db == nil {
		return nil, unavailable(errNoDatabaseForCatalog)
	}
	ctx, cancel := context.WithTimeout(caller, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	var refused error
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) (err error) {
		if err := lockPeople(ctx, tx, people); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		if written, refused, err = save(contextWithAuthorityTx(ctx, tx), tx); refused != nil {
			return refused
		}
		return err
	})
	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, unavailable(err)
	}
	return written, nil
}

// lockPeople holds the versions of these people's rows, which comes before the lock of all authority.
func lockPeople(ctx context.Context, tx bun.Tx, people []string) error {
	if len(people) == 0 {
		return nil
	}
	rows := make([]string, len(people))
	for i, person := range people {
		rows[i] = conceptIdentityUser + ":" + person
	}
	slices.Sort(rows)
	return lockVersionsOfRows(ctx, tx, rows)
}

// openInvitations is every invitation that can still be accepted, or sent once more, and
// brings a role.
func (e *MemQLEngine) openInvitations(ctx context.Context) ([]memorynodes.MemoryNode, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	rows, err := authorityRows(ctx, db, "v1:identity:invitation")
	return slices.DeleteFunc(rows, func(row memorynodes.MemoryNode) bool {
		p := accountRowPayload(row)
		return p["active"] != true || p["status"] != "pending" || len(accessStrings(p["roleIds"])) == 0
	}), err
}

func runsOut(invitation map[string]any) bool {
	expires, err := time.Parse(time.RFC3339Nano, stringFromAny(invitation["expiresAt"]))
	return err != nil || !expires.After(time.Now())
}

// person is somebody by either spelling of their id, and nobody known where there is no row.
func (t *wholeTeam) person(userID string) TickedPerson {
	person := strings.TrimPrefix(strings.TrimSpace(userID), conceptIdentityUser+":")
	if is, there := t.people[person]; there {
		return is
	}
	return TickedPerson{ID: person}
}

func (t *wholeTeam) byName() []TickedPerson {
	return slices.SortedFunc(maps.Values(t.people), func(a, b TickedPerson) int {
		if byName := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); byName != 0 {
			return byName
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// state is what a writer has to know of the people that its entries in the log are about.
func (t *wholeTeam) state(people ...string) *accountAccessState {
	s := &accountAccessState{users: map[string]memorynodes.MemoryNode{}}
	for _, person := range people {
		s.users[person] = t.rows[person].user
	}
	return s
}

func (p TickedPerson) hasRole(role string) bool {
	return slices.ContainsFunc(p.Roles, func(one TeamRole) bool { return one.ID == role })
}

// shutOut reports whether somebody's account is closed. Whoever is suspended comes back.
func (p TickedPerson) shutOut() bool { return !p.Suspended && p.Standing.Place == auth.PlaceNone }

func roleIDs(roles []TeamRole) []string {
	ids := make([]string, len(roles))
	for i, role := range roles {
		ids[i] = role.ID
	}
	slices.Sort(ids)
	return ids
}

func sameRole(a, b TeamRole) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Shipped == b.Shipped && a.Edited == b.Edited && slices.Equal(a.Permissions, b.Permissions)
}

// sameAs is every other role with exactly the permissions of this one.
func (t *wholeTeam) sameAs(role TeamRole) []TeamRole {
	return slices.DeleteFunc(inOrder(t.roles), func(other TeamRole) bool {
		return other.ID == role.ID || !slices.Equal(other.Permissions, role.Permissions)
	})
}

// revisionOf moves with somebody's place, ticks and roles, and with every role that there is.
func (t *wholeTeam) revisionOf(person TickedPerson) string {
	return digestOfJSON("person", person.ID, person.Place, person.Suspended, person.Standing.Place, person.Ticks, roleIDs(person.Roles), person.Unknown, inOrder(t.roles))
}

func digestOfJSON(parts ...any) string {
	encoded, _ := json.Marshal(parts) // of words, lists and flags alone
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func refusedAsNotTheirs(by TickedPerson) *RoleRefusal {
	if place := by.Standing.Place; place != auth.PlaceOwner && place != auth.PlaceManager {
		return roleRefused("roles_not_yours", "Only the Owner and Managers change roles.")
	}
	return nil
}

// refusedAsNotHad refuses to give with a role what the giver does not have themselves.
// What no app declares gives nothing, so nobody has it, and it is in nobody's way. An app that
// the instance has not now is judged as if it had it (auth.Standing.GivenPermission).
func refusedAsNotHad(by TickedPerson, permissions []string, declared map[string]auth.Permission) *RoleRefusal {
	for _, name := range permissions {
		app, permission, _ := strings.Cut(name, "/")
		if p, known := declared[name]; known && auth.GivenByARole(name) && !by.Standing.GivenPermission(app, permission) {
			return roleRefused("role_not_yours_to_give", fmt.Sprintf("You can give only what you have, and “%s” is not among it.", p.Says), name)
		}
	}
	return nil
}

// refusedOverMoney refuses a Manager a change by which somebody gains or loses a permission for
// money. Only the Owner turns money on and off, and what it needs turns it on and off as well.
func refusedOverMoney(by TickedPerson, effects []RoleEffect, declared map[string]auth.Permission) *RoleRefusal {
	if by.Standing.Place == auth.PlaceOwner {
		return nil
	}
	var money, says, names []string
	var people []RoleEffect
	for _, one := range effects {
		moved := slices.DeleteFunc(slices.Concat(one.Gains, one.Loses), func(name string) bool { return declared[name].Money == auth.NotMoney })
		if len(moved) == 0 {
			continue
		}
		money, names, people = append(money, moved...), append(names, one.Name), append(people, one)
	}
	if len(people) == 0 {
		return nil
	}
	money = auth.SortedPermissions(money)
	for _, name := range money {
		says = append(says, "“"+declared[name].Says+"”")
	}
	no := roleRefused("role_moves_money", fmt.Sprintf("This would change who has %s, which is about money, for %s. The Owner can make this change.",
		strings.Join(says, " and "), strings.Join(names, " and ")), money...)
	no.People = people
	return no
}

// judgeRolesOf is what it comes to when the saver gives the person these roles, or why they
// may not.
func (t *wholeTeam) judgeRolesOf(by, person TickedPerson, asked []string, revision string) (GivenRoles, *RoleRefusal) {
	if no := refusedAsNotTheirs(by); no != nil {
		return GivenRoles{}, no
	}
	switch {
	case person.ID == by.ID:
		return GivenRoles{}, roleRefused("roles_own", "Nobody changes their own roles.")
	case !person.Known:
		return GivenRoles{}, roleRefused("roles_unknown_person", "This person is not here.")
	case person.Suspended:
		return GivenRoles{}, roleRefused("roles_person_suspended", "This person is suspended. End the suspension first, then change their roles.")
	case person.Place == auth.PlaceNone:
		return GivenRoles{}, roleRefused("roles_person_closed", "This person is not on the team, so there is nothing to change.")
	case person.shutOut():
		return GivenRoles{}, roleRefused("roles_person_closed", "This person's account is closed, so there is nothing to change.")
	case person.Place == auth.PlaceOwner:
		return GivenRoles{}, roleRefused("roles_not_a_member", "This person is the Owner, who may do everything and has no roles.")
	case person.Place == auth.PlaceManager:
		return GivenRoles{}, roleRefused("roles_not_a_member", "This person is a Manager, and a Manager has no roles.")
	case revision != t.revisionOf(person):
		return GivenRoles{}, refusedToLookAgain()
	}
	declared := declaredPermissions()
	want := slices.Compact(slices.Sorted(slices.Values(asked)))
	for _, role := range want {
		is, there := t.roles[role]
		if !there {
			return GivenRoles{}, refusedAsUnknownRole()
		}
		if !person.hasRole(role) {
			if no := refusedAsNotHad(by, is.Permissions, declared); no != nil {
				return GivenRoles{}, no
			}
		}
	}
	if len(want) == 0 {
		return GivenRoles{}, roleRefused("roles_last", "A person has at least one role. Give them another one before you take this one away.")
	}
	is := GivenRoles{want: want, Person: person, Revision: revision}
	is.Person.Roles = nil
	for _, role := range want {
		is.Person.Roles = append(is.Person.Roles, t.roles[role])
	}
	is.given, is.taken = rolesBeside(is.Person.Roles, person.Roles), rolesBeside(person.Roles, is.Person.Roles)
	is.Effect = person.changedBy(is.Person.Roles, declared)
	if no := refusedOverMoney(by, []RoleEffect{is.Effect}, declared); no != nil {
		return GivenRoles{}, no
	}
	return is, nil
}

// declaredPermissions is every permission by its name, as "campaigns/send".
func declaredPermissions() map[string]auth.Permission {
	all := map[string]auth.Permission{}
	for _, app := range auth.Permissions() {
		for _, p := range app.Permissions {
			all[app.App+"/"+p.ID] = p
		}
	}
	return all
}

// judge is what a change comes to when by makes it, or why it is not made.
func (t *wholeTeam) judge(by TickedPerson, change RoleChange, invitations []memorynodes.MemoryNode) (RoleOutcome, *RoleRefusal) {
	if no := refusedAsNotTheirs(by); no != nil {
		return RoleOutcome{}, no
	}
	declared := declaredPermissions()
	var out RoleOutcome
	if change.Role != "" || change.Does != RoleSaved {
		before, there := t.roles[change.Role]
		if !there {
			return RoleOutcome{}, refusedAsUnknownRole()
		}
		out.Before = before
	}
	var no *RoleRefusal
	switch change.Does {
	case RoleSaved:
		out.Role, no = t.judgeSaved(by, out.Before, change, declared)
	case RoleReset:
		original, shipped := auth.ShippedTeamRoles()[change.Role]
		if !shipped && out.Before.Shipped {
			return RoleOutcome{}, roleRefused("role_original_away", "The original of this role is not here at the moment. It comes with an app or a version of the program that this one is not.")
		}
		if !shipped {
			return RoleOutcome{}, roleRefused("role_not_shipped", "This role was made here, so there is no original to go back to.")
		}
		out.Role = TeamRole{TeamRole: original, Shipped: true}
		if no = t.refusedAsTaken(out.Before, out.Role); no != nil {
			no.Message += " Give that one another name, and then put this one back."
		} else {
			no = refusedAsNotHad(by, missingFrom(original.Permissions, out.Before.Permissions), declared)
		}
	case RoleDeleted:
		out.Role = out.Before
		if out.Before.Shipped {
			return RoleOutcome{}, roleRefused("role_shipped", "This role comes with the program and can't be deleted. You can change it, and put it back to its original.")
		}
		if change.Replacement == "" {
			break
		}
		there := false
		if out.replacement, there = t.roles[change.Replacement]; !there || change.Replacement == change.Role {
			return RoleOutcome{}, roleRefused("role_replacement_unknown", "Choose another role that is here for whoever has only this one.")
		}
		no = refusedAsNotHad(by, out.replacement.Permissions, declared)
	default:
		return RoleOutcome{}, roleRefused("role_change_unknown", "Say whether the role is to be saved, reset or deleted.")
	}
	if no != nil {
		return RoleOutcome{}, no
	}
	if change.Does != RoleDeleted {
		out.Same = t.sameAs(out.Role)
	}
	if change.Does == RoleSaved {
		out.Stayed = slices.DeleteFunc(slices.Clone(out.Role.Permissions), func(name string) bool {
			_, known := declared[name]
			return known || slices.Contains(change.Permissions, name)
		})
	}
	t.reach(&out, change.Does == RoleDeleted, declared)
	t.reachInvited(&out, change.Does == RoleDeleted, invitations)
	if !out.NeedsReplacement() { // with one, it is another change
		if no := refusedOverMoney(by, out.holders, declared); no != nil {
			return RoleOutcome{}, no
		}
	}
	out.Revision = out.digest(change.Does)
	return out, nil
}

// judgeSaved is the role that a save makes of these permissions and this name. What a
// permission needs comes along. What the role has and no app declares stays, said or not:
// whoever saves may not have been shown it, and its app can come back. To drop it they name it.
func (t *wholeTeam) judgeSaved(by TickedPerson, before TeamRole, change RoleChange, declared map[string]auth.Permission) (TeamRole, *RoleRefusal) {
	role := TeamRole{TeamRole: auth.TeamRole{ID: before.ID, Name: strings.Join(strings.Fields(change.Name), " ")}, Shipped: before.Shipped}
	switch {
	case role.Name == "":
		return role, roleRefused("role_name_missing", "A role needs a name.")
	case utf8.RuneCountInString(role.Name) > longestRoleName:
		return role, roleRefused("role_name_long", fmt.Sprintf("The name of a role has at most %d letters.", longestRoleName))
	case strings.ContainsFunc(role.Name, func(letter rune) bool { return !unicode.IsGraphic(letter) }):
		return role, roleRefused("role_name_letters", "The name has a letter that nobody can see. Type it anew.")
	case auth.CalledLikeAPlace(role.Name):
		return role, roleRefused("role_name_place", fmt.Sprintf("“%s” is not a role: the Owner and Managers have none. Take another name.", role.Name))
	case len(change.Permissions) == 0:
		return role, roleRefused("role_empty", "A role has at least one permission.")
	}
	if no := t.refusedAsTaken(before, role); no != nil {
		return role, no
	}
	for _, name := range before.Permissions {
		if _, known := declared[name]; !known && !slices.Contains(change.Drops, name) {
			role.Permissions = append(role.Permissions, name)
		}
	}
	add := func(name string) {
		if !slices.Contains(role.Permissions, name) {
			role.Permissions = append(role.Permissions, name)
		}
	}
	for _, name := range change.Permissions {
		p, known := declared[name]
		switch {
		case !known && slices.Contains(before.Permissions, name):
			continue // it is there already, or is dropped
		case !known:
			return role, roleRefused("permission_unknown", "One of these permissions does not exist here.", name)
		case p.Money != auth.NotMoney:
			return role, roleRefused("role_money", fmt.Sprintf("“%s” is about money, which is in no role. The Owner gives it to one person, beside their roles.", p.Says), name)
		case p.For == auth.ForEverybody:
			return role, roleRefused("permission_not_given", fmt.Sprintf("“%s” is not given to anybody: everybody has it.", p.Says), name)
		case p.For != auth.ForTeam:
			return role, roleRefused("permission_not_given", fmt.Sprintf("“%s” is not for members.", p.Says), name)
		}
		add(name)
		for p.Needs != "" {
			needed := strings.TrimSuffix(name, p.ID) + p.Needs
			its := declared[needed]
			if its.For == auth.ForEverybody {
				break
			}
			if !auth.GivenByARole(needed) {
				why := "is not for members"
				if its.Money != auth.NotMoney {
					why = "is about money and in no role"
				}
				return role, roleRefused("permission_needs", fmt.Sprintf("“%s” needs “%s”, which %s.", p.Says, its.Says, why), name, needed)
			}
			add(needed)
			name, p = needed, its
		}
	}
	role.Permissions = auth.SortedPermissions(role.Permissions)
	if no := refusedAsNotHad(by, missingFrom(role.Permissions, before.Permissions), declared); no != nil {
		return role, no
	}
	original := auth.ShippedTeamRoles()[role.ID]
	role.Edited = role.Shipped && (original.Name != role.Name || !slices.Equal(original.Permissions, role.Permissions))
	return role, nil
}

// refusedAsTaken refuses a name that another role has. A role that keeps its own is not
// asked, so that one of the same name from a new version of the program is in nobody's way.
func (t *wholeTeam) refusedAsTaken(before, after TeamRole) *RoleRefusal {
	key := auth.TeamRoleNameKey(after.Name)
	if before.ID != "" && auth.TeamRoleNameKey(before.Name) == key {
		return nil
	}
	for _, other := range inOrder(t.roles) {
		if other.ID != before.ID && auth.TeamRoleNameKey(other.Name) == key {
			return roleRefused("role_name_taken", fmt.Sprintf("There is a role “%s” already.", other.Name))
		}
	}
	return nil
}

func missingFrom(list, from []string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(one string) bool { return slices.Contains(from, one) })
}

// changedBy is what somebody gains and loses by having these roles instead of their own. Whoever
// is suspended or shut out is judged as if they were not.
func (p TickedPerson) changedBy(roles []TeamRole, declared map[string]auth.Permission) RoleEffect {
	after := p
	after.Roles = roles
	return p.changedInto(after, declared)
}

// changedInto is what somebody gains and loses when their ticks and roles become those of after,
// also of an app that the instance has not now: ticks and roles wait for it.
func (p TickedPerson) changedInto(after TickedPerson, declared map[string]auth.Permission) RoleEffect {
	held := func(is TickedPerson) []string {
		standing := standingWith(is.Place, is.Ticks, is.Roles)
		var holds []string
		for name, one := range declared {
			if app, permission, _ := strings.Cut(name, "/"); one.For == auth.ForTeam && standing.GivenPermission(app, permission) {
				holds = append(holds, name)
			}
		}
		slices.Sort(holds)
		return holds
	}
	had, has := held(p), held(after)
	effect := RoleEffect{ID: p.ID, Name: p.Name, Gains: missingFrom(has, had), Loses: missingFrom(had, has)}
	effect.Ends = slices.DeleteFunc(slices.Clone(effect.Loses), func(name string) bool {
		return declared[name].Money == auth.NotMoney || !slices.Contains(p.Ticks, name)
	})
	return effect
}

// reach works out whom the change reaches, and what each of them gains and loses. Whoever is
// shut out is not told of.
func (t *wholeTeam) reach(out *RoleOutcome, deleted bool, declared map[string]auth.Permission) {
	for _, person := range t.byName() {
		if out.Before.ID == "" || !person.hasRole(out.Before.ID) {
			continue
		}
		roles := slices.DeleteFunc(slices.Clone(person.Roles), func(role TeamRole) bool { return role.ID == out.Before.ID })
		switch {
		case !deleted:
			roles = append(roles, out.Role)
		case len(roles) > 0:
		default:
			if out.replacement.ID != "" {
				roles = append(roles, out.replacement)
			}
			if !person.shutOut() {
				out.OnlyThis = append(out.OnlyThis, RoleEffect{ID: person.ID, Name: person.Name})
			}
		}
		effect := person.changedBy(roles, declared)
		out.holders = append(out.holders, effect)
		if len(effect.Gains)+len(effect.Loses) > 0 && !person.shutOut() {
			out.People = append(out.People, effect)
		}
	}
}

func (t *wholeTeam) reachInvited(out *RoleOutcome, deleted bool, invitations []memorynodes.MemoryNode) {
	for _, row := range invitations {
		p := accountRowPayload(row)
		brings := accessStrings(p["roleIds"])
		if out.Before.ID == "" || !slices.Contains(brings, out.Before.ID) {
			continue
		}
		out.invitations = append(out.invitations, row)
		if runsOut(p) {
			continue
		}
		out.Invitations++
		if deleted && t.bringsNoOther(brings, out.Before.ID) {
			out.InvitedOnly++
		}
	}
}

// digest moves with everything that whoever confirms the change was told of it.
func (o RoleOutcome) digest(does string) string {
	facts := []any{does, o.Before, o.Role, o.replacement, o.Same, o.Stayed}
	for _, one := range o.People {
		facts = append(facts, "gains", one.ID, one.Gains, one.Loses, one.Ends)
	}
	for _, one := range o.OnlyThis {
		facts = append(facts, "only", one.ID)
	}
	return digestOfJSON(append(facts, o.Invitations, o.InvitedOnly)...)
}

// writeRole stores what a judged change comes to. One that changes nothing stores nothing.
func (e *MemQLEngine) writeRole(ctx context.Context, tx bun.Tx, team *wholeTeam, by TickedPerson, does string, out RoleOutcome) ([]memorynodes.Node, error) {
	if does != RoleDeleted && sameRole(out.Before, out.Role) {
		return nil, nil
	}
	people := []string{by.ID}
	for _, holder := range out.holders {
		people = append(people, holder.ID)
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, team.state(people...), by.ID, accountAuthorityMutation{}, roleSaves[does])
	// What is deleted keeps its last words, and so does an edit that is dropped.
	says := out.Role
	if does != RoleSaved {
		says = out.Before
	}
	if err := w.appendRow(ctx, conceptTeamRole, out.Role.ID, map[string]any{
		"name": says.Name, "permissions": says.Permissions, "savedBy": by.ID,
		"active": does != RoleDeleted && (!out.Role.Shipped || out.Role.Edited),
	}); err != nil {
		return nil, err
	}
	if err := w.recordRole(ctx, by, does, out); err != nil {
		return nil, err
	}
	for _, holder := range out.holders {
		if err := w.endMoney(ctx, team, by.Place, holder); err != nil {
			return nil, err
		}
	}
	if does != RoleDeleted {
		return w.written, nil
	}
	// Only what this role gave ends. One whose app is away for now stays with whoever has it.
	var ends []memorynodes.MemoryNode
	for _, holder := range out.holders {
		var given []TeamRole
		if len(team.people[holder.ID].Roles) == 1 && out.replacement.ID != "" {
			given = []TeamRole{out.replacement}
			if err := w.giveRole(ctx, holder.ID, out.replacement.ID); err != nil {
				return nil, err
			}
		}
		if err := w.recordRolesOf(ctx, by.Place, holder, given, []TeamRole{out.Before}); err != nil {
			return nil, err
		}
		for _, row := range team.rows[holder.ID].roles {
			if accountRowPayload(row)["setId"] == out.Before.ID {
				ends = append(ends, row)
			}
		}
	}
	if err := w.end(ctx, conceptPersonsRole, ends, by.ID); err != nil {
		return nil, err
	}
	_, err := w.changeRows(ctx, "v1:identity:invitation", out.invitations, func(p map[string]any) {
		brings := accessStrings(p["roleIds"])
		if out.replacement.ID != "" && team.bringsNoOther(brings, out.Before.ID) {
			brings = append(brings, out.replacement.ID)
		}
		left := missingFrom(brings, []string{out.Before.ID})
		if p["roleIds"] = left; len(left) == 0 {
			delete(p, "roleIds") // absent and never empty; this one has run out, or it would have a replacement
		}
	})
	return w.written, err
}

// bringsNoOther reports whether these roles have none that is there beside this one.
func (t *wholeTeam) bringsNoOther(roles []string, role string) bool {
	return !slices.ContainsFunc(roles, func(other string) bool { return other != role && t.roles[other].ID != "" })
}

// endMoney ends what is ticked for somebody about money and lost what it needs by this change,
// and records it. Slept on, it would come back with whoever gives them that again.
func (w *accountAccessWriter) endMoney(ctx context.Context, team *wholeTeam, by auth.Place, person RoleEffect) error {
	if len(person.Ends) == 0 {
		return nil
	}
	if err := w.end(ctx, conceptRbacTick, slices.DeleteFunc(slices.Clone(team.rows[person.ID].ticks), func(row memorynodes.MemoryNode) bool {
		return !slices.Contains(person.Ends, stringFromAny(accountRowPayload(row)["permission"]))
	}), w.actor); err != nil {
		return err
	}
	return w.record(ctx, personPermissionsChanged, "user", person.ID, map[string]any{
		"userId": person.ID, "given": []string{}, "taken": namesOf(person.Ends), "actorPlace": string(by),
	})
}

func (w *accountAccessWriter) giveRole(ctx context.Context, person, role string) error {
	return w.appendRow(ctx, conceptPersonsRole, auth.PersonsRoleRowID(person, role), map[string]any{
		"userId": person, "setId": role, "givenBy": w.actor, "active": true,
	})
}

// putRoles stores that somebody has these roles and no others, of what differs. What gives
// nothing any more, as a role that was deleted, ends with it. One that comes with another
// version of the program stays: this one cannot say what it is.
func (w *accountAccessWriter) putRoles(ctx context.Context, team *wholeTeam, person string, want []string) error {
	var ends []memorynodes.MemoryNode
	had := map[string]bool{}
	for _, row := range team.rows[person].roles {
		p := accountRowPayload(row)
		switch role := stringFromAny(p["setId"]); {
		case p["active"] == true && slices.Contains(want, role):
			had[role] = true
		case !slices.Contains(team.people[person].Unknown, role):
			ends = append(ends, row)
		}
	}
	for _, role := range want {
		if had[role] {
			continue
		}
		if err := w.giveRole(ctx, person, role); err != nil {
			return err
		}
	}
	return w.end(ctx, conceptPersonsRole, ends, w.actor)
}

// The entries that a save leaves in the log, each with the place of whoever made it. One is
// about the role itself, and one about each person who gets roles or loses them.
const personRolesChanged = "person_roles_changed"

// teamRoleEntries is the action of the entry about a changed role. A new one is teamRoleCreated.
var teamRoleEntries = map[string]string{RoleSaved: "team_role_changed", RoleReset: "team_role_reset", RoleDeleted: "team_role_deleted"}

const teamRoleCreated = "team_role_created"

// recordRole records what was made of a role, and who gained and lost what by it. For whoever
// had a deleted one there is an entry of their own as well (recordRolesOf).
func (w *accountAccessWriter) recordRole(ctx context.Context, by TickedPerson, does string, out RoleOutcome) error {
	people := []any{}
	for _, one := range out.holders {
		if len(one.Gains)+len(one.Loses) > 0 {
			people = append(people, map[string]any{"userId": one.ID, "gained": namesOf(one.Gains), "lost": namesOf(one.Loses)})
		}
	}
	detail := map[string]any{
		"roleId": out.Role.ID, "name": out.Role.Name, "actorPlace": string(by.Place), "people": people,
		"given": namesOf(missingFrom(out.Role.Permissions, out.Before.Permissions)), "taken": namesOf(missingFrom(out.Before.Permissions, out.Role.Permissions)),
	}
	action := teamRoleEntries[does]
	switch {
	case out.Before.ID == "":
		action = teamRoleCreated
	case does == RoleDeleted:
		detail["given"], detail["taken"], detail["invitations"] = []string{}, namesOf(out.Before.Permissions), out.Invitations
		if out.replacement.ID != "" {
			detail["replacement"] = roleForTheLog(out.replacement)
		}
	case out.Before.Name != out.Role.Name:
		detail["oldName"] = out.Before.Name
	}
	return w.record(ctx, action, "permissionSet", out.Role.ID, detail)
}

// recordRolesOf records which roles somebody got and which they lost, and what they gained and
// lost by that as permissions. Where no role comes or goes there is nothing to record.
func (w *accountAccessWriter) recordRolesOf(ctx context.Context, place auth.Place, person RoleEffect, given, taken []TeamRole) error {
	if len(given)+len(taken) == 0 {
		return nil
	}
	said := func(roles []TeamRole) []any {
		out := make([]any, len(roles))
		for i, role := range roles {
			out[i] = roleForTheLog(role)
		}
		return out
	}
	return w.record(ctx, personRolesChanged, "user", person.ID, map[string]any{
		"userId": person.ID, "given": said(given), "taken": said(taken), "gained": namesOf(person.Gains), "lost": namesOf(person.Loses), "actorPlace": string(place),
	})
}

// roleForTheLog is a role by its id and the name that it had then.
func roleForTheLog(role TeamRole) map[string]any {
	return map[string]any{"roleId": role.ID, "name": role.Name}
}

// namesOf is a list that is never null in an entry.
func namesOf(names []string) []string { return append([]string{}, names...) }

// rolesBeside is the roles of a list that are not in the other.
func rolesBeside(roles, others []TeamRole) []TeamRole {
	return slices.DeleteFunc(slices.Clone(roles), func(role TeamRole) bool {
		return slices.ContainsFunc(others, func(other TeamRole) bool { return other.ID == role.ID })
	})
}
