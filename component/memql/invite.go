package memql

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// invite.go -- the roles that an invitation brings, where places decide.
//
// Everybody new is a member, and a member has at least one role. So whoever invites chooses the
// roles, by the rule of whoever gives them to somebody who is there: a Manager gives only what
// they have. The invitation keeps their ids, and what counts is what they hold on the day that
// it is accepted (let_in.go).

// invitedAccount is the organization as an invitation names it: its edge says account, which is
// one of the invitation's own domain there.
var invitedAccount = conceptIdentityAccount + ":" + primaryAccountBareId()

// NewInvitation is an invitation to store.
type NewInvitation struct {
	ID, Email, TokenHash, InviterName string
	ExpiresAt                         time.Time
	Roles                             []string // their bare ids
}

// InvitationRoles is the roles by these ids, in the order of their names, if inviter may invite
// somebody with them now. Otherwise the error is a RoleRefusal. Nothing is written.
func (e *MemQLEngine) InvitationRoles(ctx context.Context, inviter string, roles []string) ([]TeamRole, error) {
	if !auth.PlacesDecide() {
		return nil, ErrNoPermissionsHere
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return nil, unreadRefusal(ctx, CodeAccessUnavailable, "the roles", err)
	}
	brings, refused := team.judgeInvited(team.person(inviter), roles)
	if refused != nil {
		return nil, refused
	}
	return brings, nil
}

// Invite stores an invitation into the organization with its roles, under the lock of all
// authority: a role that is deleted at the same moment is in it no more, or is not deleted
// without it. inviter is somebody in their own session or with an approval of theirs, which
// the caller has asked.
func (e *MemQLEngine) Invite(caller context.Context, inviter string, in NewInvitation) ([]TeamRole, error) {
	if !auth.PlacesDecide() {
		return nil, ErrNoPermissionsHere
	}
	inviter = BareShortId(inviter)
	var brings []TeamRole
	err := e.saveUnderAuthority(caller, inviter, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		judged, no := team.judgeInvited(team.person(inviter), in.Roles)
		if no != nil {
			return nil, no, nil
		}
		if _, there, err := authorityRow(ctx, tx, conceptIdentityInvitation, in.ID); err != nil {
			return nil, nil, err
		} else if there {
			return nil, nil, errors.New("there is an invitation of this id already")
		}
		brings = judged
		state := team.state(inviter)
		state.invitations = map[string]memorynodes.MemoryNode{}
		ctx, w := e.newAccountAccessWriter(ctx, tx, state, inviter, accountAuthorityMutation{}, "invite")
		err = w.appendRow(ctx, conceptIdentityInvitation, in.ID, map[string]any{
			"kind": "user", "status": "pending", "active": true, "deliveryState": "not_attempted",
			"inviteeEmail": in.Email, "inviteeRole": auth.ArrivalRole(""), "tokenHash": in.TokenHash,
			"expiresAt": in.ExpiresAt.UTC().Format(time.RFC3339), "inviterId": conceptIdentityUser + ":" + inviter, "inviterName": in.InviterName,
			"accountId": invitedAccount, "accountRole": string(auth.AccountViewer), "groupIds": []string{},
			"roleIds": roleIDs(brings),
		})
		return w.written, nil, err
	})
	if err != nil {
		return nil, err
	}
	return brings, nil
}

// judgeInvited is the roles that an invitation of theirs brings, or why it may not.
func (t *wholeTeam) judgeInvited(by TickedPerson, asked []string) ([]TeamRole, *RoleRefusal) {
	if no := refusedAsNotTheirs(by); no != nil {
		return nil, no
	}
	if len(asked) == 0 {
		return nil, roleRefused("role_missing", "Choose at least one role for whoever you invite.")
	}
	declared := declaredPermissions()
	brings := map[string]TeamRole{}
	for _, id := range asked {
		role, there := t.roles[BareShortId(id)]
		if !there {
			return nil, refusedAsUnknownRole()
		}
		if no := refusedAsNotHad(by, role.Permissions, declared); no != nil {
			return nil, no
		}
		brings[role.ID] = role
	}
	return inOrder(brings), nil
}

// RolesOfInvitation is the names of the roles that an invitation brings, of those that there
// still are, for the page that its link opens.
func (e *MemQLEngine) RolesOfInvitation(ctx context.Context, invitationID string) ([]string, error) {
	if !auth.PlacesDecide() {
		return nil, nil
	}
	db := e.database()
	if db == nil {
		return nil, errAccountInvitationUnavailable
	}
	row, _, err := authorityRow(ctx, db, conceptIdentityInvitation, invitationID)
	if err != nil {
		return nil, err
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, role := range team.broughtBy(accountRowPayload(row)) {
		names = append(names, role.Name)
	}
	return names, nil
}

// broughtBy is the roles that an invitation brings, of those that there still are.
func (t *wholeTeam) broughtBy(invitation map[string]any) []TeamRole {
	ids := accessStrings(invitation["roleIds"])
	return slices.DeleteFunc(inOrder(t.roles), func(role TeamRole) bool { return !slices.Contains(ids, role.ID) })
}

// PermissionsInWords is these permissions as their apps say them, of those that an app here
// declares: [{permission, says}].
func PermissionsInWords(names []string) []map[string]any {
	declared, out := declaredPermissions(), []map[string]any{}
	for _, name := range names {
		if p, known := declared[name]; known {
			out = append(out, map[string]any{"permission": name, "says": p.Says})
		}
	}
	return out
}
