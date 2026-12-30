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

	// AsRead is these roles as somebody approved them, or nil where nobody had to. If one is
	// called something else by now or holds something else, nobody is invited (ErrRoleNotAsRead).
	AsRead []TeamRole
}

// ErrRoleNotAsRead is the answer for an invitation with a role that has changed since somebody
// approved it.
var ErrRoleNotAsRead = errors.New("a role has changed since it was approved")

// refuseInvitedAddress refuses an address that has an invitation which can still be accepted:
// whoever wants another one calls that off first. lapsed is the other open ones for it, which
// nobody can accept: they end when there is a new one. An address that is not one yet has none.
func (e *MemQLEngine) refuseInvitedAddress(ctx context.Context, team *wholeTeam, email string) (lapsed []memorynodes.MemoryNode, refused, err error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, nil, errNoDatabaseForCatalog
	}
	rows, err := authorityRows(ctx, db, conceptIdentityInvitation)
	if err != nil {
		return nil, nil, err
	}
	rows = slices.DeleteFunc(rows, func(row memorynodes.MemoryNode) bool {
		p := accountRowPayload(row)
		return p["kind"] != "user" || p["active"] != true || p["status"] != "pending" || !sameAddress(stringFromAny(p["inviteeEmail"]), email)
	})
	if len(rows) == 0 {
		return nil, nil, nil
	}
	s, err := loadAccountAccess(ctx, db, primaryAccountBareId())
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		p := accountRowPayload(row)
		if runsOut(p) {
			continue
		}
		if _, no := team.acceptable(s, p); no == nil || errors.Is(no, errRoleOfAnotherVersion) {
			return nil, roleRefused("address_invited", "This address has an open invitation already. Call that one off first, or wait until it ends."), nil
		}
	}
	return rows, nil, nil
}

// endLapsed ends invitations that another one takes the place of.
func (w *accountAccessWriter) endLapsed(ctx context.Context, lapsed []memorynodes.MemoryNode, replacedBy string) error {
	for _, row := range lapsed {
		p := accountRowPayload(row)
		p["active"], p["status"], p["respondedAt"] = false, "dismissed", time.Now().UTC().Format(time.RFC3339Nano)
		if err := w.appendRow(ctx, conceptIdentityInvitation, row.ID, p); err != nil {
			return err
		}
		id := BareShortId(row.ID)
		if err := w.record(ctx, "user_invitation_revoked", "invitation", id, map[string]any{"invitationId": id, "replacedBy": replacedBy}); err != nil {
			return err
		}
	}
	return nil
}

func sameAddress(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// InvitationRoles is the roles by these ids, in the order of their names, if inviter may invite
// this address with them now. Otherwise the error is a RoleRefusal. Nothing is written.
func (e *MemQLEngine) InvitationRoles(ctx context.Context, inviter, email string, roles []string) ([]TeamRole, error) {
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
	_, invited, err := e.refuseInvitedAddress(ctx, team, email)
	if err != nil {
		return nil, unreadRefusal(ctx, CodeAccessUnavailable, "who is invited", err)
	}
	if invited != nil {
		return nil, invited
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
		if in.AsRead != nil && !slices.EqualFunc(judged, in.AsRead, func(is, read TeamRole) bool {
			return is.ID == read.ID && is.Name == read.Name && slices.Equal(is.Permissions, read.Permissions)
		}) {
			return nil, ErrRoleNotAsRead, nil
		}
		lapsed, refused, err := e.refuseInvitedAddress(ctx, team, in.Email)
		if refused != nil || err != nil {
			return nil, refused, err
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
		if err := w.endLapsed(ctx, lapsed, in.ID); err != nil {
			return nil, nil, err
		}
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
		return nil, roleRefused("role_missing", "Choose at least one role for this person.")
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
	brings, err := team.broughtBy(accountRowPayload(row))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, role := range brings {
		names = append(names, role.Name)
	}
	return names, nil
}

// errRoleOfAnotherVersion is the answer of a node that does not know a role which comes with
// the program. Another node may run a version that has it, so nothing is lost by waiting.
var errRoleOfAnotherVersion = errors.New("this node does not know a role of the invitation, which comes with another version of the program; try again")

// broughtBy is the roles that an invitation brings, of those that there still are.
func (t *wholeTeam) broughtBy(invitation map[string]any) ([]TeamRole, error) {
	ids := accessStrings(invitation["roleIds"])
	for _, id := range ids {
		if _, known := t.roles[id]; !known && auth.ShippedRole(id) {
			return nil, errRoleOfAnotherVersion
		}
	}
	return slices.DeleteFunc(inOrder(t.roles), func(role TeamRole) bool { return !slices.Contains(ids, role.ID) }), nil
}

// PermissionsInWords is what a role with these permissions gives, as its apps say it:
// [{permission, says}]. A permission of an app that is not here is among them, by its name: it
// gives something as soon as the app is. What no role gives is not.
func PermissionsInWords(names []string) []map[string]any {
	declared, out := declaredPermissions(), []map[string]any{}
	for _, name := range names {
		p, known := declared[name]
		if known && !auth.GivenByARole(name) {
			continue
		}
		says := p.Says
		if !known {
			says = name + ", of an app that is not here"
		}
		out = append(out, map[string]any{"permission": name, "says": says})
	}
	return out
}

// PermissionInWords is a permission as its app says it.
type PermissionInWords struct {
	Says  string `json:"says"`
	Money bool   `json:"money"`
}

// TicksInWords is what is ticked for one person, the money too.
func TicksInWords(names []string) []PermissionInWords {
	declared, out := declaredPermissions(), make([]PermissionInWords, len(names))
	for i, name := range names {
		p, known := declared[name]
		out[i] = PermissionInWords{Says: p.Says, Money: p.Money == auth.IsMoney}
		if !known {
			out[i].Says = name + ", of an app that is not here"
		}
	}
	return out
}
