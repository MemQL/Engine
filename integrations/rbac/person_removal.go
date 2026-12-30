package rbac

// WHO IS TAKEN OFF THE TEAM AND WHO COMES BACK, for the Owner and Managers where places decide.
// What it comes to is the engine's to say (memql, person_removal.go and person_return.go). Here
// a call becomes one of its changes, and what it says an answer in words.

import (
	"context"
	"errors"
	"time"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// teamKeeper is what the engine does about who is on the team.
type teamKeeper interface {
	CheckRemoval(ctx context.Context, asker, userID string) (memql.Removal, error)
	RemovePerson(ctx context.Context, saver string, request memql.RemovalRequest) (memql.Removal, error)
	KeepPeople(ctx context.Context, saver string, people []string) error
	PeopleOffTheTeam(ctx context.Context) ([]memql.RemovedPerson, []memql.WhoeverLeaves, error)
	ErasingWaits(ctx context.Context) (*memql.ErasingWait, error)
	LetErasingGoOn(ctx context.Context, saver, since string) error
	BringBack(ctx context.Context, saver, userID string, roles []string, revision string) (memql.TickedPerson, error)
}

var _ teamKeeper = (*memql.MemQLEngine)(nil)

func (i *Integration) team(ctx context.Context) (teamKeeper, error) {
	if !componentAuth.PlacesDecide() {
		return nil, memql.ErrNoPermissionsHere
	}
	if keeper, ok := i.engine.(teamKeeper); ok {
		return keeper, nil
	}
	return nil, accessUnread(ctx, "who is on the team", errors.New("this node keeps no team"))
}

// changesTheTeam is the team for a change, and who makes it: in their own session, or through
// a connection with an approval.
func (i *Integration) changesTheTeam(ctx context.Context) (keeper teamKeeper, saver string, err error) {
	if keeper, err = i.team(ctx); err == nil {
		saver, err = memql.WhoChangesTheTeam(ctx)
	}
	return keeper, saver, err
}

func (i *Integration) handlePersonRemoveCheck(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.team(ctx)
	if err != nil {
		return nil, err
	}
	subject, _ := componentAuth.SubjectFromContext(ctx)
	is, err := keeper.CheckRemoval(ctx, subject.UserId, stringArg(args, "userId"))
	if err != nil {
		return roleRefusedOr(err)
	}
	answer := removalInWords(is)
	answer["approval"] = memql.ApprovalOfRemoval(is.Name, is.ID)
	return roleNodes(answer), nil
}

func (i *Integration) handlePersonRemove(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, saver, err := i.changesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	request := memql.RemovalRequest{Person: stringArg(args, "userId"), Revision: stringArg(args, "revision")}
	if args["keep"] != nil {
		keep, ok := namesIn(args["keep"])
		if !ok {
			return roleRefusedOr(&memql.RoleRefusal{Code: "removal_keep_invalid", Message: "Say who stays as a list."})
		}
		request.Keep = append([]string{}, keep...) // an empty list keeps nobody
	}
	is, err := keeper.RemovePerson(ctx, saver, request)
	if err != nil {
		return roleRefusedOr(err)
	}
	answer := removalInWords(is)
	delete(answer, "revision") // it was good for this change
	return roleNodes(answer), nil
}

func (i *Integration) handlePeopleKeep(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, saver, err := i.changesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	people, ok := namesIn(args["userIds"])
	if !ok {
		people = nil
	}
	if err := keeper.KeepPeople(ctx, saver, people); err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(said(nil)), nil
}

func (i *Integration) handlePeopleRemoved(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if _, _, _, _, err := i.askedAbout(ctx, ""); err != nil {
		return refusedOr(err)
	}
	keeper, err := i.team(ctx)
	if err != nil {
		return nil, err
	}
	removed, leaving, err := keeper.PeopleOffTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	words := declaredPermissions()
	people, going := make([]map[string]any, len(removed)), make([]map[string]any, len(leaving))
	for i, one := range removed {
		people[i] = map[string]any{
			"userId": one.ID, "name": one.Name, "address": one.Address, "place": string(one.Place), "left": one.Left, "ownerBringsBack": one.OwnerBringsBack,
			"removedAt": dayInWords(one.RemovedAt), "removedBy": one.RemovedBy, "erasedAt": dayInWords(one.Erased), "beingErased": one.BeingErased, "overdue": one.Overdue,
			"roles": rolesInWords(one.Roles), "permissions": permissionsInWords(one.Permissions, words), "revision": one.Revision,
			"approval": memql.ApprovalOfReturn(one.Name, one.ID),
		}
	}
	for i, one := range leaving {
		going[i] = map[string]any{"userId": one.ID, "name": one.Name, "leavesAt": dayInWords(one.LeavesAt), "broughtInBy": one.BroughtBy,
			"approval": memql.ApprovalOfKeeping(one.Name, one.ID)}
	}
	waits, err := keeper.ErasingWaits(ctx)
	if err != nil {
		return nil, accessUnread(ctx, "whether erasing waits", err)
	}
	erasing := map[string]any{"waits": waits != nil, "since": "", "why": ""}
	if waits != nil {
		erasing["since"], erasing["why"] = waits.Since.UTC().Format(time.RFC3339Nano), waits.Why
	}
	return roleNodes(said(map[string]any{"people": people, "leaving": going, "erasing": erasing})), nil
}

func (i *Integration) handleErasingGoOn(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, err := i.team(ctx)
	if err != nil {
		return nil, err
	}
	saver, err := componentAuth.RequirePersonSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := keeper.LetErasingGoOn(ctx, saver, stringArg(args, "since")); err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(said(nil)), nil
}

func (i *Integration) handlePersonBringBack(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	keeper, saver, err := i.changesTheTeam(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := rolesIn(args)
	if err != nil {
		return roleRefusedOr(err)
	}
	is, err := keeper.BringBack(ctx, saver, stringArg(args, "userId"), roles, stringArg(args, "revision"))
	if err != nil {
		return roleRefusedOr(err)
	}
	return roleNodes(said(map[string]any{"userId": is.ID, "name": is.Name, "roles": rolesInWords(is.Roles)})), nil
}

// said is the answer to a call that was not refused, with this in it.
func said(answer map[string]any) map[string]any {
	if answer == nil {
		answer = map[string]any{}
	}
	answer["ok"], answer["code"], answer["message"], answer["about"] = true, "", "", []string{}
	return answer
}

// dayInWords is a day as a client reads it, and "" for none.
func dayInWords(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func removalInWords(is memql.Removal) map[string]any {
	words := declaredPermissions()
	who := func(one memql.LeavingPerson) map[string]any {
		return map[string]any{
			"userId": one.ID, "name": one.Name, "place": string(one.Place), "suspended": one.Suspended,
			"roles": rolesInWords(one.Roles), "permissions": permissionsInWords(one.Ticks, words), "goesOn": append([]memql.GoesOn{}, one.GoesOn...),
		}
	}
	answer, brought := said(who(is.LeavingPerson)), make([]map[string]any, len(is.BroughtIn))
	for i, one := range is.BroughtIn {
		brought[i] = who(one)
	}
	answer["broughtIn"], answer["kept"] = brought, append([]string{}, is.Kept...)
	answer["signInKeys"], answer["sessions"], answer["connections"], answer["invitations"] = is.Keys, is.Sessions, is.Connections, is.Invitations
	answer["daysToKeep"], answer["daysToBringBack"] = int(memql.StaysWithoutManager.Hours()/24), int(memql.RemovedDataStays.Hours()/24)
	answer["revision"], answer["settings"] = is.Revision, append([]memql.HoldsAddress{}, is.Settings...)
	return answer
}
