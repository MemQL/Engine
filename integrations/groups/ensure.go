package groups

// ensure.go -- an account's groups, from its beginning to its end (epic
// memql#5165).
//
// Every account gets a group of its own, at a DERIVED id, and that is what makes
// the callers safe to run repeatedly: the automations fire on the writes to an
// account, and the seed materializer sweeps every account on every boot. A
// minted id would have made the sweep write a new group per boot forever. When
// the account is archived, that group ends, and so does every other that was
// made in the account.
//
// BOTH BUILTINS BELOW ARE THE SERVER'S. Nobody asks for either of them: the
// automations of dsl/accounts/automations.memql and the sweep at a node's start
// (component/memql/account_group_backfill.go) call them, with INTERNAL ORIGIN.
// So each handler asks for that origin before it reads anything, and everybody
// else is answered with one sentence, whichever account they name and whether
// there is one. What a person may do with a group is in capabilities.go.

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/automations/workflowhost"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// AccountGroupID derives the account-kind group's id from its account's.
//
// `acct-` rather than a hash, because an operator reading a membership row in
// a log should be able to tell which account it grants without a second query.
func AccountGroupID(accountID string) string {
	return "acct-" + memql.BareShortId(strings.TrimSpace(accountID))
}

// handleGroupEnsureForAccount writes the account-kind group if none is active,
// keeps its name in step with the account's, and puts the account's owner in it.
//
// THE SERVER'S ALONE, by the origin it asks for (the header says who calls it).
// Do not leave that to `@sdk`: it is a generator marker with no engine effect,
// so it decides what sdk/go emits and nothing about who may name this builtin
// over the wire.
func (i *Integration) handleGroupEnsureForAccount(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if !auth.OriginFromContext(ctx).IsInternal() {
		return nil, fmt.Errorf("an account's own group requires internal origin")
	}
	accountID := memql.BareShortId(strings.TrimSpace(asString(args["accountId"])))
	if accountID == "" {
		return nil, refusal(CodeAccountNotFound, "an account id is required")
	}
	account, err := i.store.AccountByID(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if account == nil {
		return nil, refusal(CodeAccountNotFound, accountID+" names no account")
	}
	// An ARCHIVED account gets no group. The cascade archives the group when
	// the account is archived, so writing one here would undo that on the
	// next boot sweep -- a backfill and a cascade fighting each other, with
	// the boot winning and nobody watching.
	if strings.TrimSpace(rowString(account, "status")) != StatusActive {
		return i.node("groupEnsureForAccount", map[string]any{
			"accountId": accountID, "groupId": "", "created": false,
		})
	}

	ensureOwner := func() error {
		if owner := memql.BareShortId(rowString(account, "ownerUserId")); owner != "" {
			if accountID == "self" {
				return i.ensurePrimaryMember(ctx, owner, "")
			}
			members, err := i.store.MembersOfGroup(ctx, AccountGroupID(accountID))
			if err != nil {
				return err
			}
			present := false
			for _, m := range members {
				if m.Status == StatusActive && sameUser(m.UserID, owner) {
					present = true
				}
			}
			if !present {
				m := Membership{ID: MembershipID(AccountGroupID(accountID), owner), GroupID: AccountGroupID(accountID), UserID: owner, Origin: OriginAdded, Status: StatusActive}
				if err := i.store.WriteMembership(ctx, m, "", ""); err != nil {
					return err
				}
				i.logPlace(ctx, caller{}, "group_member_added", m, accountID)
			}
		}

		return nil

	}

	presentation, err := workflowhost.Run(ctx, "accountGroupPresentation", map[string]any{"accountId": accountID, "name": strings.TrimSpace(rowString(account, "name"))}, workflowhost.Options{})
	if err != nil {
		return nil, err
	}
	labels, ok := presentation.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("account group presentation must return labels")
	}
	groupName, description := asString(labels["name"]), asString(labels["description"])
	groupID := AccountGroupID(accountID)
	existing, err := i.store.GroupByID(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.Status == StatusActive {
		// The boot seed uses a placeholder name. Ownership setup names the
		// existing organization; keep its derived group in step without
		// replacing the group or disturbing any memberships.
		name := strings.TrimSpace(rowString(account, "name"))
		if name != "" && existing.Name != name && existing.Kind == KindAccount && existing.AccountID == accountID {
			existing.Name = name
			existing.Description = description
			if err := i.store.WriteGroup(ctx, *existing); err != nil {
				return nil, err
			}
			i.log(ctx, caller{}, "group_updated", existing.ID, map[string]any{"name": name, "accountId": accountRef(accountID)})
		}
		if err := ensureOwner(); err != nil {
			return nil, err
		}
		return i.node("groupEnsureForAccount", map[string]any{
			"accountId": accountID, "groupId": existing.ID, "created": false,
		})
	}

	g := Group{
		ID:          groupID,
		Name:        groupName,
		Description: description,
		Kind:        KindAccount,
		AccountID:   accountID,
		Status:      StatusActive,
	}
	if err := i.store.WriteGroup(ctx, g); err != nil {
		return nil, err
	}
	i.log(ctx, caller{}, "group_created", g.ID, map[string]any{"name": g.Name, "accountId": accountRef(accountID), "kind": g.Kind})
	if err := ensureOwner(); err != nil {
		return nil, err
	}
	return i.node("groupEnsureForAccount", map[string]any{
		"accountId": accountID, "groupId": g.ID, "created": true,
	})
}

// handleGroupArchiveForAccount is the entry point of the archiveAccountGroup
// cascade, and of the sweep for the accounts it did not reach.
//
// THE SERVER'S ALONE, as handleGroupEnsureForAccount is: one call takes everybody
// out of every group an account has. What decides that is the archive of the
// ACCOUNT, which `@requiresRank("admin")` on archiveClientAccount gates. The
// cascade runs as the engine rather than as whoever archived it, so it asks for
// no grant of theirs.
func (i *Integration) handleGroupArchiveForAccount(ctx context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	if !auth.OriginFromContext(ctx).IsInternal() {
		return nil, fmt.Errorf("the end of an account's groups requires internal origin")
	}
	accountID := memql.BareShortId(strings.TrimSpace(asString(args["accountId"])))
	groups, memberships, err := i.ArchiveGroupsForAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return i.node("groupArchiveForAccount", map[string]any{
		"accountId": accountID, "groupsArchived": groups, "membershipsRemoved": memberships,
	})
}

// ArchiveGroupsForAccount archives every group tied to one account and removes
// their memberships -- the `archiveAccountGroup` cascade.
//
// BOTH KINDS, not just the account-kind one. A custom group tied to an
// archived account grants access to a client that is gone; leaving it active
// would mean the account's archive changed what its screens show and not what
// its people can reach.
//
// ONLY OF AN ACCOUNT THAT IS ARCHIVED, by its stored status rather than by the
// event a caller heard: an account can be made active again, and by then its
// people are in its groups for good reason.
//
// It asks for the groups until none is left, because one answer has so many of
// them and no more.
func (i *Integration) ArchiveGroupsForAccount(ctx context.Context, accountID string) (groupsArchived, membershipsRemoved int, err error) {
	accountID = memql.BareShortId(strings.TrimSpace(accountID))
	if accountID == "" {
		return 0, 0, refusal(CodeAccountNotFound, "an account id is required")
	}
	switch status, err := i.store.AccountStatus(ctx, accountID); {
	case err != nil:
		return 0, 0, err
	case status == "":
		return 0, 0, refusal(CodeAccountNotFound, accountID+" names no account")
	case status != StatusArchived:
		return 0, 0, refusal(CodeGroupAccountActive, fmt.Sprintf("account %s is %s, and its groups end when it is archived", accountID, status))
	}
	for archived := map[string]bool{}; ; {
		tied, err := i.store.GroupsForAccount(ctx, accountID)
		if err != nil {
			return len(archived), membershipsRemoved, err
		}
		before := len(archived)
		for _, g := range tied {
			if g.Status != StatusActive || archived[g.ID] {
				continue
			}
			removed, err := i.archiveGroup(ctx, g, caller{})
			if err != nil {
				return len(archived), membershipsRemoved, err
			}
			archived[g.ID] = true
			membershipsRemoved += removed
		}
		if len(archived) == before {
			return before, membershipsRemoved, nil
		}
	}
}
