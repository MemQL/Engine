package groups

import (
	"context"
	"sort"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// handleGroupPeople answers with a group's people (groupPeople), or says that it could
// not be checked just now.
//
// A READ THAT FAILED IS NO ANSWER ABOUT WHOEVER ASKS. Which groups they are in, what they
// were granted and whether the client boundary judges them are each read here, and a reader
// that cannot read notes that (auth.NoteReadFailure). A right that could not be read is not
// held (auth.CapableFor), so a refusal that was worked out then may be a wrong one, and nobody
// is told it: they hear to try again. Whoever is let through all the same in their own session
// is listed the people: nothing that could take that from them is among what was not read.
// With a badge nothing is listed while any of it cannot be read.
func (i *Integration) handleGroupPeople(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	reading, failures := auth.ContextWithReadFailures(ctx)
	people, err := i.groupPeople(reading, asString(args["groupId"]))
	unread := failures.Err()
	if unread == nil || ctx.Err() != nil || err == nil && !auth.BadgeCredential(ctx) {
		return people, err
	}
	return nil, &memql.BuiltinRefusal{
		Status:   14, // Unavailable
		Code:     CodeCheckUnavailable,
		Sentence: "who may see this group's people could not be checked just now; try again: " + unread.Error(),
	}
}

// groupPeople projects only an already-authorized organization's roster. A
// delegated admin never scans global users or looks up arbitrary identities.
func (i *Integration) groupPeople(ctx context.Context, groupID string) ([]memorynodes.MemoryNode, error) {
	c, err := resolveCaller(ctx)
	if err != nil {
		return nil, err
	}
	g, err := i.requireActiveGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if err := i.requireOrganizationCapability(ctx, c, g.AccountID, auth.VerbUpdate); err != nil {
		return nil, err
	}
	if g.AccountID == "" {
		return nil, nil
	}
	if err := i.requireClientPeopleSeen(ctx, g.AccountID); err != nil {
		return nil, err
	}
	groups, err := i.store.GroupsForAccount(ctx, g.AccountID)
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, group := range groups {
		if group.Status != StatusActive {
			continue
		}
		members, err := i.store.MembersOfGroup(ctx, group.ID)
		if err != nil {
			return nil, err
		}
		for _, member := range members {
			if member.Status == StatusActive {
				ids[memql.BareShortId(member.UserID)] = true
			}
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		if id != "" {
			ordered = append(ordered, id)
		}
	}
	sort.Strings(ordered)
	if len(ordered) > 100 {
		ordered = ordered[:100]
	}
	var out []memorynodes.MemoryNode
	for _, id := range ordered {
		row, err := i.store.PersonForOrganizationManagement(ctx, id)
		if err != nil {
			return nil, err
		}
		if row == nil {
			continue
		}
		if active, ok := row["active"].(bool); !ok || !active {
			continue
		}
		person := map[string]any{"id": id, "active": true, "status": "active"}
		for _, field := range []string{"displayName", "firstName", "lastName", "primaryEmail", "role"} {
			person[field] = rowString(row, field)
		}
		nodes, err := i.node("groupPeople", person)
		if err != nil {
			return nil, err
		}
		nodes[0].ID = id
		out = append(out, nodes...)
	}
	return out, nil
}

// requireClientPeopleSeen refuses to list a CLIENT account's people to primary
// staff its own roster does not show them to.
//
// WHY IT EXISTS. requireOrganizationCapability answers whether the caller may
// manage groups, and a cluster operator passes it by role for every account;
// before client approval that was how primary staff stood in every account.
// Who of them sees a client account's people is now the account's own
// question, and the engine answers it in the roster account access returns
// (seesPeople): its managers (Admin and above by the role the account gave
// them) and the primary owner, the person the primary account names, whose
// one kept power over a client account they are not in is seeing its
// people (primaryOwnerInTx, never the role a request carries, so a
// second owner-role person outside the account is refused here). Whoever has
// come with a badge it counts as the role they act with, with their place in
// the account as far as the terminal's own role goes, and as nobody's owner
// (accountAsker in component/memql). So the
// roster is read before anything is listed, through the same account access
// the five other doors write through, and nothing is listed unless it says
// so. The read takes the account authority lock and loads the account's state,
// which is why it comes after the cheaper guard.
//
// ONLY FOR A PERSON THE CLIENT BOUNDARY JUDGES (memql.ClientBoundaryJudges:
// primary staff). The rule exists to take from them what standing in every
// account gave them, and people the boundary does not judge must not change.
// Everybody else is
// answered by the organization guard alone, as before client approval: a
// client's own people, one below Admin who manages groups by an organization
// role among them, a person whose role is scoped to one organization, the
// operator credential and the cluster acting. Asked of them, the roster
// refused every one, and a client showed such a manager a list that could not
// be read and a Retry that could not succeed.
//
// For a judged person a refusal from the roster is returned as the account
// gave it, as the other doors return theirs: a person below Admin in the
// account, and somebody it has not added who sets none of its apps. A client asks
// this read only for a person who is not a cluster operator, to pick the people a
// group may add.
//
// THE PRIMARY ACCOUNT'S PEOPLE ARE ITS MANAGERS' TO SEE AS WELL while the organization
// has an owner of its own, and the engine says who manages it
// (memql.MayManageClientAccount). While one person has both owner roles its people are the
// cluster's, cluster roles keep their meaning, and the engine's answer is yes.
//
// AN ENGINE THAT CANNOT SAY WHOM THE BOUNDARY JUDGES JUDGES EVERYBODY, and A
// NODE WITHOUT THE ACCOUNT ADAPTER LISTS NO JUDGED PERSON AN ACCOUNT'S PEOPLE.
// Production always has both (plugin.go wires engineAdapter, and the engine
// answers); without them the rule would fall back to the capability alone,
// the rule it replaces, so it fails toward listing nobody.
// Regressions: TestGroupPeopleOfAClientAccount,
// TestGroupPeopleIsAsBeforeForPeopleTheBoundaryDoesNotJudge,
// TestTheOrganizationsGroupsAreItsManagers (people_boundary_db_test.go);
// TestGroupPeopleOfAClientAccountAsksTheAccountsRoster (people_test.go).
func (i *Integration) requireClientPeopleSeen(ctx context.Context, accountID string) error {
	account := memql.BareShortId(strings.TrimSpace(accountID))
	if account == "" {
		return nil
	}
	if judge, ok := i.store.engine.(clientBoundaryJudge); ok && !judge.ClientBoundaryJudges(ctx) {
		return nil
	}
	if account == "self" {
		if managers, ok := i.store.engine.(accountManagers); !ok || !managers.MayManageClientAccount(ctx, account) {
			return refusal(CodeCapabilityMissing, "only a manager of the organization sees its people")
		}
		return nil
	}
	native, ok := i.store.engine.(accountAccessEngine)
	if !ok {
		return refusal(CodeCapabilityMissing, "this node cannot read the client account's own roster, so it lists none of its people")
	}
	roster, err := native.ManageAccount(ctx, account, nil)
	if err != nil {
		return err
	}
	if seen, _ := roster["seesPeople"].(bool); !seen {
		return refusal(CodeCapabilityMissing, "only a manager of this client account, or the primary owner, sees its people")
	}
	return nil
}

// clientBoundaryJudge is the engine's answer to whom the client boundary
// judges (memql.MemQLEngine.ClientBoundaryJudges): primary staff. Declared
// here, as accountAccessEngine is, so this package's doubles need not stand up
// an engine; a double that does not answer is judged (requireClientPeopleSeen
// says why that is the safe side).
type clientBoundaryJudge interface {
	ClientBoundaryJudges(ctx context.Context) bool
}

// ClientBoundaryJudges asks the engine the adapter wraps. An engine that does
// not answer judges everybody, for requireClientPeopleSeen's reason.
func (a engineAdapter) ClientBoundaryJudges(ctx context.Context) bool {
	judge, ok := a.engine.(clientBoundaryJudge)
	return !ok || judge.ClientBoundaryJudges(ctx)
}

// accountManagers is the engine's answer to who manages an account
// (memql.MemQLEngine.MayManageClientAccount), declared here for the same reason.
type accountManagers interface {
	MayManageClientAccount(ctx context.Context, accountID string) bool
}

// MayManageClientAccount asks the engine the adapter wraps. One that does not answer has
// shown nobody to be a manager.
func (a engineAdapter) MayManageClientAccount(ctx context.Context, accountID string) bool {
	managers, ok := a.engine.(accountManagers)
	return ok && managers.MayManageClientAccount(ctx, accountID)
}

// organizationPeople is the engine's answer to who decides about one of the organization's
// people (memql.MemQLEngine.MayManageOrganizationPerson).
type organizationPeople interface {
	MayManageOrganizationPerson(ctx context.Context, userID string) (bool, error)
}

// MayManageOrganizationPerson asks the engine the adapter wraps, as above.
func (a engineAdapter) MayManageOrganizationPerson(ctx context.Context, userID string) (bool, error) {
	people, ok := a.engine.(organizationPeople)
	if !ok {
		return false, nil
	}
	return people.MayManageOrganizationPerson(ctx, userID)
}

// requireOrganizationPerson refuses to put one of the organization's people in a group of no
// account, or to take them out, to whoever does not decide about them in the organization:
// what such a group was given and denied binds everybody in it. An account's own groups are
// changed by its rules (memql.MemQLEngine.ManageAccount).
// Regression: TestTheOrganizationsGroupsAreItsManagers.
func (i *Integration) requireOrganizationPerson(ctx context.Context, userID string) error {
	may, err := false, error(nil)
	if people, ok := i.store.engine.(organizationPeople); ok {
		may, err = people.MayManageOrganizationPerson(ctx, userID)
	}
	if err != nil {
		return &memql.BuiltinRefusal{
			Status:   14, // Unavailable
			Code:     CodeCheckUnavailable,
			Sentence: "who decides about this person could not be checked just now; try again: " + err.Error(),
		}
	}
	if !may {
		return refusal(CodeCapabilityMissing, "only somebody above them in the organization places or removes one of its people")
	}
	return nil
}
