package rbac

// WHO TICKS WHAT FOR WHOM, where places decide (component/auth, places.go).
//
// The Owner gives a member every permission that is the team's, and a Manager the money,
// since they have the rest by their place. A Manager gives a member what is not money, also
// if they have the money themselves. What is ticked for a member and is not the saver's to
// give stays as it is, so a save says only what the saver may say. What a role of theirs gives
// (memql, team_roles.go) stands beside it, and is not ticked. Nobody changes their own,
// and the Owner has none ticked.
//
// A save is judged under the lock of all authority, by the saver and the person as they
// are stored at that moment (memql.ChangeTicks). Each refusal has a code for a client and a
// message for a person, which calls a permission by the words of its app.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// The codes of what a save is refused with.
const (
	codeTicksNotYours     = "permissions_not_yours_to_give"
	codeTicksOwn          = "permissions_own"
	codeTicksUnknown      = "permissions_unknown_person"
	codeTicksNotAMember   = "permissions_not_a_member"
	codeTicksSuspended    = "permissions_person_suspended"
	codeTicksClosed       = "permissions_person_closed"
	codeTicksInvalid      = "permissions_invalid"
	codeTickUnknown       = "permission_unknown"
	codeTickNotGiven      = "permission_not_given"
	codeTickOwnerOnly     = "permission_owner_only"
	codeTickNeeds         = "permission_needs"
	onlyTheOwnerGivesThis = "Only the Owner can give this."
	onlyTheOwnerTakesThis = "The Owner gave this. Only the Owner can take it away."
	aManagerHasThis       = "A Manager has this already."
)

// tickKeeper is what the engine does about ticks. A node whose engine does not do it gives
// nothing.
type tickKeeper interface {
	PersonsTicks(ctx context.Context, userID string) (memql.TickedPerson, error)
	PersonsRoles(ctx context.Context, userID string) (person memql.TickedPerson, revision string, err error)
	CheckTicks(ctx context.Context, asker, userID string, judges memql.JudgesTicks) (memql.GivenTicks, error)
	ChangeTicks(ctx context.Context, saver, userID, revision string, judges memql.JudgesTicks) (memql.GivenTicks, error)
}

var _ tickKeeper = (*memql.MemQLEngine)(nil)

func (i *Integration) ticks(ctx context.Context) (tickKeeper, error) {
	if !componentAuth.PlacesDecide() {
		return nil, memql.ErrNoPermissionsHere
	}
	if keeper, ok := i.engine.(tickKeeper); ok {
		return keeper, nil
	}
	return nil, accessUnread(ctx, "what this person may do", errors.New("this node keeps no permissions"))
}

// tickRefusal is why a save is refused. about is the permissions it is about.
type tickRefusal struct {
	code, message string
	about         []string
}

func (r *tickRefusal) Error() string { return r.code + ": " + r.message }

// declaredPermissions is every permission by its name, as "campaigns/send".
func declaredPermissions() map[string]componentAuth.Permission {
	all := map[string]componentAuth.Permission{}
	for _, app := range componentAuth.Permissions() {
		for _, p := range app.Permissions {
			all[app.App+"/"+p.ID] = p
		}
	}
	return all
}

// neededBy is the name of the permission that this one needs, "" for none.
func neededBy(name string, p componentAuth.Permission) string {
	if p.Needs == "" {
		return ""
	}
	return strings.TrimSuffix(name, p.ID) + p.Needs
}

// standingTicks is what is ticked for the person, without what an app declares and does not
// leave to be given any more: that gives nothing, and ends with the next save. One that no
// app declares is in it.
func standingTicks(person memql.TickedPerson, declared map[string]componentAuth.Permission) []string {
	return slices.DeleteFunc(slices.Clone(person.Ticks), func(name string) bool {
		p, known := declared[name]
		return known && p.For != componentAuth.ForTeam
	})
}

// mayGive reports whether somebody at the place by gives this permission to somebody at the
// place to, and takes it away. The money is the Owner's to give, whoever has it.
func mayGive(by, to componentAuth.Place, p componentAuth.Permission) bool {
	const owner, manager, member = componentAuth.PlaceOwner, componentAuth.PlaceManager, componentAuth.PlaceMember
	switch {
	case p.For != componentAuth.ForTeam:
		return false
	case p.Money != componentAuth.NotMoney:
		return by == owner && (to == manager || to == member)
	default:
		return (by == owner || by == manager) && to == member
	}
}

// hasByPlace reports whether everybody at this place has the permission of this name, whether
// or not the instance has the app: a tick is stored for the day that it has.
func hasByPlace(place componentAuth.Place, name string) bool {
	app, id, _ := strings.Cut(name, "/")
	return componentAuth.Standing{Place: place}.GivenPermission(app, id)
}

// refuseAbout says why the permissions of this person are not the saver's to change, whatever
// they are, and nil if they are.
func refuseAbout(saver, person memql.TickedPerson) *tickRefusal {
	place := saver.Standing.Place
	switch {
	case place != componentAuth.PlaceOwner && place != componentAuth.PlaceManager:
		return &tickRefusal{code: codeTicksNotYours, message: "Only the Owner and Managers change what somebody may do."}
	case person.ID == saver.ID:
		return &tickRefusal{code: codeTicksOwn, message: "Nobody changes their own permissions."}
	case !person.Known:
		return &tickRefusal{code: codeTicksUnknown, message: "This person is not here."}
	case person.Suspended:
		return &tickRefusal{code: codeTicksSuspended, message: "This person is suspended. End the suspension first, then change what they may do."}
	case person.Place == componentAuth.PlaceNone:
		return &tickRefusal{code: codeTicksClosed, message: "This person is not on the team, so there is nothing to change."}
	case person.Standing.Place == componentAuth.PlaceNone:
		return &tickRefusal{code: codeTicksClosed, message: "This person's account is closed, so there is nothing to change."}
	case person.Standing.Place == componentAuth.PlaceOwner:
		return &tickRefusal{code: codeTicksNotAMember, message: "This person is the Owner, who may do everything."}
	case person.Standing.Place == componentAuth.PlaceManager && place != componentAuth.PlaceOwner:
		return &tickRefusal{code: codeTicksNotAMember, message: "This person is a Manager. Only the Owner changes what a Manager may do."}
	}
	return nil
}

// judgeTicks is what is to be ticked for the person when the saver asks for these: those,
// and what is there and not the saver's to take away.
func judgeTicks(saver, person memql.TickedPerson, asked []string) ([]string, error) {
	if refusal := refuseAbout(saver, person); refusal != nil {
		return nil, refusal
	}
	declared := declaredPermissions()
	place, to, had := saver.Standing.Place, person.Standing.Place, standingTicks(person, declared)
	toAManager := to == componentAuth.PlaceManager
	for _, name := range asked {
		p, known := declared[name]
		var refusal *tickRefusal
		switch {
		case !known:
			refusal = &tickRefusal{code: codeTickUnknown, message: "One of these permissions does not exist here."}
		case p.For == componentAuth.ForEverybody:
			refusal = &tickRefusal{code: codeTickNotGiven, message: fmt.Sprintf("“%s” is not given to anybody: everybody has it.", p.Says)}
		case toAManager && hasByPlace(to, name):
			refusal = &tickRefusal{code: codeTickNotGiven, message: aManagerHasThis}
		case toAManager && p.For != componentAuth.ForTeam:
			refusal = &tickRefusal{code: codeTickNotGiven, message: fmt.Sprintf("“%s” is for the Owner alone.", p.Says)}
		case p.For != componentAuth.ForTeam:
			refusal = &tickRefusal{code: codeTickNotGiven, message: fmt.Sprintf("“%s” is not for members.", p.Says)}
		case !mayGive(place, to, p) && !slices.Contains(had, name):
			refusal = &tickRefusal{code: codeTickOwnerOnly, message: fmt.Sprintf("“%s” is about money. %s", p.Says, onlyTheOwnerGivesThis)}
		default:
			continue
		}
		refusal.about = []string{name}
		return nil, refusal
	}

	want := slices.Clone(asked)
	for _, name := range had {
		// One that no app declares may be money, for all a Manager can tell.
		if p, known := declared[name]; place != componentAuth.PlaceOwner && (!known || !mayGive(place, to, p)) {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	byRoles := person.GivenByRoles()
	for _, name := range want {
		p := declared[name]
		needed := neededBy(name, p)
		if needed == "" || slices.Contains(want, needed) || slices.Contains(byRoles, needed) || hasByPlace(to, needed) {
			continue
		}
		its := declared[needed]
		message := fmt.Sprintf("“%s” needs “%s”. ", p.Says, its.Says)
		switch {
		case !mayGive(place, to, p) && !slices.Contains(had, needed):
			continue // it stood without that before, gives nothing, and is not the saver's
		case !mayGive(place, to, p):
			message += "Only the Owner can take the first one away, so the second one stays too."
		case !mayGive(place, to, its) && its.For == componentAuth.ForTeam:
			message += "Only the Owner can give the second one."
		case toAManager && its.For != componentAuth.ForTeam:
			message += "The second one is for the Owner alone."
		case its.For != componentAuth.ForTeam:
			message += "The second one is not for members."
		default:
			message += "Give both or neither."
		}
		return nil, &tickRefusal{code: codeTickNeeds, message: message, about: []string{name, needed}}
	}
	// What needs something else comes to life with it. The money is the Owner's to turn on.
	after := componentAuth.Standing{Place: to, Ticks: slices.Concat(byRoles, want)}
	for _, name := range want {
		p := declared[name]
		app, id, _ := strings.Cut(name, "/")
		if p.Money != componentAuth.NotMoney && !mayGive(place, to, p) && after.GivenPermission(app, id) && !person.Standing.GivenPermission(app, id) {
			return nil, &tickRefusal{code: codeTickOwnerOnly, message: fmt.Sprintf("This would turn on “%s”, which is about money. %s", p.Says, onlyTheOwnerGivesThis), about: []string{name}}
		}
	}
	return want, nil
}

func (i *Integration) handlePersonPermissionsSet(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.ticks(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := memql.WhoChangesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	asked, refusal := permissionsAsked(args)
	if refusal != nil {
		return tickNodes(refusedTicks(refusal)), nil
	}
	var by memql.TickedPerson
	is, err := keeper.ChangeTicks(ctx, saver, stringArg(args, "userId"), stringArg(args, "revision"), func(saver, person memql.TickedPerson, stale bool) ([]string, error) {
		by = saver
		return judgeSave(saver, person, stale, asked)
	})
	if err != nil {
		return refusedOr(err)
	}
	answer := personsAnswer(by, is.Person, nil)
	answer["needsApproval"] = needsApproval(ctx)
	if err := tellsOf(ctx, keeper, answer, is.Person, is.Revision); err != nil {
		return nil, err
	}
	effect := effectInWords(is.Effect, declaredPermissions())
	answer["gains"], answer["loses"] = effect["gains"], effect["loses"]
	return tickNodes(answer), nil
}

func (i *Integration) handlePersonPermissionsCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.ticks(ctx)
	if err != nil {
		return nil, err
	}
	asked, refusal := permissionsAsked(args)
	if refusal != nil {
		return tickNodes(refusedTicks(refusal)), nil
	}
	subject, _ := componentAuth.SubjectFromContext(ctx)
	is, err := keeper.CheckTicks(ctx, subject.UserId, stringArg(args, "userId"), func(asker, person memql.TickedPerson, stale bool) ([]string, error) {
		return judgeSave(asker, person, stale, asked)
	})
	if err != nil {
		return refusedOr(err)
	}
	effect := effectInWords(is.Effect, declaredPermissions())
	return tickNodes(map[string]any{
		"ok": true, "code": "", "message": hintOf(effect), "about": []string{}, "userId": effect["userId"], "name": effect["name"],
		"gains": effect["gains"], "loses": effect["loses"], "rolesRevision": is.Revision,
		"approval": memql.ApprovalOfTicks(is.Person.Name, is.Person.ID),
	}), nil
}

func permissionsAsked(args map[string]any) ([]string, *tickRefusal) {
	asked, ok := namesIn(args["permissions"])
	if !ok {
		return nil, &tickRefusal{code: codeTicksInvalid, message: "Say which permissions this person is to have."}
	}
	return asked, nil
}

// judgeSave is judgeTicks for somebody who looked at the person before. Whether the person is
// theirs to change comes first, and then whether they still are as they were.
func judgeSave(saver, person memql.TickedPerson, stale bool, asked []string) ([]string, error) {
	if refusal := refuseAbout(saver, person); refusal != nil {
		return nil, refusal
	}
	if stale {
		return nil, memql.ErrTicksLookAgain()
	}
	return judgeTicks(saver, person, asked)
}

// tellsOf puts into the answer about a person who brought them in, by id and name and empty
// where that is not known, and the revision that a change of their roles or permissions goes with.
func tellsOf(ctx context.Context, keeper tickKeeper, answer map[string]any, person memql.TickedPerson, revision string) error {
	by := memql.TickedPerson{}
	if person.BroughtIn != "" {
		var err error
		if by, err = keeper.PersonsTicks(ctx, person.BroughtIn); err != nil {
			return err
		}
	}
	if !by.Known {
		by = memql.TickedPerson{}
	}
	answer["broughtInBy"], answer["rolesRevision"] = map[string]any{"userId": by.ID, "name": by.Name}, revision
	return nil
}

func (i *Integration) handlePersonPermissions(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	asker, person, revision, blocked, err := i.askedAbout(ctx, stringArg(args, "userId"))
	if err != nil {
		return refusedOr(err)
	}
	if !person.Known {
		return tickNodes(refusedTicks(refuseAbout(asker, person))), nil
	}
	answer := personsAnswer(asker, person, blocked)
	answer["needsApproval"] = needsApproval(ctx)
	keeper, err := i.ticks(ctx)
	if err == nil {
		err = tellsOf(ctx, keeper, answer, person, revision)
	}
	if err != nil {
		return nil, err
	}
	return tickNodes(answer), nil
}

func (i *Integration) handlePermissionsOffered(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	asker, person, _, blocked, err := i.askedAbout(ctx, stringArg(args, "userId"))
	if err != nil {
		return refusedOr(err)
	}
	answer := offerAnswer(asker, person.Place, nil, blocked)
	answer["needsApproval"] = needsApproval(ctx)
	return tickNodes(answer), nil
}

// askedAbout reads whoever asks and the person they ask about, who is a member in general
// where nobody is named. revision goes with a change of that one's roles.
// blocked is why the caller could not save anything for that person.
// An answer is for whoever the gate let in, the Owner or a Manager: their badge is let in
// nowhere here.
func (i *Integration) askedAbout(ctx context.Context, userID string) (asker, person memql.TickedPerson, revision string, blocked *tickRefusal, err error) {
	keeper, err := i.ticks(ctx)
	if err != nil {
		return asker, person, revision, nil, err
	}
	subject, _ := componentAuth.SubjectFromContext(ctx)
	if asker, err = keeper.PersonsTicks(ctx, subject.UserId); err != nil {
		return asker, person, revision, nil, err
	}
	if strings.TrimSpace(userID) == "" {
		person = memql.TickedPerson{Known: true, Place: componentAuth.PlaceMember, Standing: componentAuth.Standing{Place: componentAuth.PlaceMember}}
	} else if person, revision, err = keeper.PersonsRoles(ctx, userID); err != nil {
		return asker, person, revision, nil, err
	}
	blocked = refuseAbout(asker, person)
	if blocked != nil && blocked.code == codeTicksNotYours {
		return asker, person, revision, nil, blocked
	}
	if _, session := componentAuth.RequirePersonSession(ctx); session != nil && blocked == nil && !needsApproval(ctx) {
		blocked = &tickRefusal{code: componentAuth.PersonSessionRequired, message: "Sign in as yourself to change what somebody may do."}
	}
	return asker, person, revision, blocked, nil
}

// needsApproval is whether whoever asks comes through a connection, so that they change something
// only with an approval of theirs.
func needsApproval(ctx context.Context) bool {
	_, through := memql.ConnectionForTheTeam(ctx)
	return through
}

// namesIn is the list of names that an argument is, and false where it is no list of them.
func namesIn(value any) ([]string, bool) {
	switch list := value.(type) {
	case []string:
		return list, true
	case []any:
		names := make([]string, len(list))
		for i, one := range list {
			name, ok := one.(string)
			if !ok {
				return nil, false
			}
			names[i] = name
		}
		return names, true
	}
	return nil, false
}

// refusedOr is the answer that says why something is refused, and any other error as it is.
func refusedOr(err error) ([]memorynodes.MemoryNode, error) {
	var refusal *tickRefusal
	if errors.As(err, &refusal) {
		return tickNodes(refusedTicks(refusal)), nil
	}
	var again *memql.RoleRefusal
	if errors.As(err, &again) {
		return tickNodes(refusedTicks(&tickRefusal{code: again.Code, message: again.Message, about: again.About})), nil
	}
	return nil, err
}

func refusedTicks(r *tickRefusal) map[string]any {
	return map[string]any{"ok": false, "code": r.code, "message": r.message, "about": append([]string{}, r.about...)}
}

var forInWords = map[componentAuth.PermissionFor]string{
	componentAuth.ForTeam: "team", componentAuth.ForEverybody: "everybody",
	componentAuth.ForOwnerAndManager: "ownerAndManager", componentAuth.ForOwner: "owner",
}

// personsAnswer is one person's permissions, for whoever asks.
func personsAnswer(asker, person memql.TickedPerson, blocked *tickRefusal) map[string]any {
	answer := offerAnswer(asker, person.Place, &person, blocked)
	answer["userId"], answer["place"], answer["suspended"] = person.ID, person.Place, person.Suspended
	answer["roles"], answer["unknownRoles"] = rolesInWords(person.Roles), append([]string{}, person.Unknown...)
	return answer
}

// offerAnswer is every app's permissions for somebody at the place to, and with a person what
// that person has of them. Of a Manager only the money is ticked: the rest is held. here is
// whether the instance has the app now: without it a tick waits, and nobody holds anything of it.
func offerAnswer(asker memql.TickedPerson, to componentAuth.Place, person *memql.TickedPerson, blocked *tickRefusal) map[string]any {
	declared := declaredPermissions()
	apps := []map[string]any{}
	for _, app := range componentAuth.Permissions() {
		permissions := make([]map[string]any, 0, len(app.Permissions))
		for _, p := range app.Permissions {
			name := app.App + "/" + p.ID
			needed := neededBy(name, p)
			may := blocked == nil && mayGive(asker.Standing.Place, to, p)
			chosen := p.For == componentAuth.ForTeam && !(to == componentAuth.PlaceManager && p.Money == componentAuth.NotMoney)
			one := map[string]any{
				"permission": name, "says": p.Says, "for": forInWords[p.For], "money": p.Money != componentAuth.NotMoney,
				"needs": needed, "needsSays": declared[needed].Says, "mayGive": may, "message": "",
			}
			ticked := false
			if person != nil {
				ticked = chosen && slices.Contains(person.Ticks, name)
				one["ticked"], one["held"] = ticked, person.Standing.HoldsPermission(app.App, p.ID)
			}
			if !may && blocked == nil && p.For == componentAuth.ForTeam {
				switch {
				case !chosen:
					one["message"] = aManagerHasThis
				case ticked:
					one["message"] = onlyTheOwnerTakesThis
				default:
					one["message"] = onlyTheOwnerGivesThis
				}
			}
			permissions = append(permissions, one)
		}
		apps = append(apps, map[string]any{"app": app.App, "here": componentAuth.InstanceHas(app.App), "permissions": permissions})
	}
	answer := map[string]any{"ok": true, "code": "", "message": "", "about": []string{}, "mayChange": blocked == nil, "apps": apps}
	if blocked != nil {
		answer["message"] = blocked.message
	}
	return answer
}

func tickNodes(answer map[string]any) []memorynodes.MemoryNode {
	payload, _ := json.Marshal(answer)
	return []memorynodes.MemoryNode{{
		ID:        "integration:rbac:permissions",
		Concept:   "integration:rbac:permissions",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		Payload:   payload,
	}}
}
