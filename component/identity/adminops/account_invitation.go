package adminops

// account_invitation.go -- what an invitation asks the engine about the
// account it names. A client's manager inviting a Viewer through the account's
// own group was decided here by a reading of its own until it was folded into
// the account-role rule (account_role_invitation.go): every invitation
// names its account now, and the roster's actorRole is the one answer about
// the inviter, as that rule asks it. Such an invitation still needs no cluster
// capability: the role the account gave the inviter authorizes it, reaching the
// account's own groups only (confines). Roles above Viewer are assigned after
// arrival through the account's transactional membership API, or named on the
// invitation within the account's rank rule.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// accountRoster is the engine's answer about one account, read as the caller
// (builtin accountAccess): the roster an account's People tab reads, reduced
// to what an invitation needs. The engine decides each answer from the rows,
// per request; this package keeps no account state of its own, so it cannot
// disagree with the answer every account-access change is decided by.
type accountRoster struct {
	accountID   string
	accountName string
	// actorRole is the role the account gave the caller, "" for somebody
	// outside it.
	actorRole auth.AccountRole
	// canReplaceOwner is the primary owner on a client account, the one
	// person who invites a new owner for it and withdraws that invitation.
	canReplaceOwner bool
	// ownerInvitationPending says the account already has an owner invitation
	// waiting for its invitee.
	ownerInvitationPending bool
	// revision is what a change of the account has to name.
	revision string
	// invitations are the open ones that the account's managers may withdraw.
	invitations map[string]bool
	// groups are the account's own groups, for a reader the roster shows them
	// to (its managers and the primary owner); empty for anybody else.
	groups map[string]bool
}

// errAccountUnread is accountRoster's error where nothing was said of the account
// or of whoever asks. Whether they may do what they asked is not known then, so it
// is answered with CodeUnavailable, and never as a refusal.
var errAccountUnread = errors.New("the account could not be read just now")

// accountRoster asks the engine about one account. Deliberately the caller's
// own context, with no internal-origin or synthetic elevation: the engine
// resolves current account authority, and a refusal (somebody the account has
// not added, a person who is not active, an account that is not active) comes
// back as the error, in the engine's words. An account that could not be read,
// and an answer about another account than the one asked, which is never
// trusted, are errAccountUnread.
func (s *Service) accountRoster(ctx context.Context, accountID string) (accountRoster, error) {
	result, err := s.Engine.Execute(ctx, fmt.Sprintf("builtin accountAccess(accountId: %s)", langparser.QuoteString(accountID)))
	var refusal *memql.BuiltinRefusal
	if errors.As(err, &refusal) && refusal.Status == CodeUnavailable || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return accountRoster{}, s.accountUnread(accountID, err)
	}
	if err != nil {
		return accountRoster{}, err
	}
	rows := memql.MaterializeRows(result)
	if len(rows) != 1 {
		return accountRoster{}, s.accountUnread(accountID, errors.New("the engine gave no answer about it"))
	}
	state := rows[0]
	if payload, ok := state["payload"].(map[string]any); ok {
		state = payload
	}
	roster := accountRoster{
		accountID:              memql.BareShortId(rowString(state, "accountId")),
		accountName:            rowString(state, "accountName"),
		actorRole:              auth.AccountRole(rowString(state, "actorRole")),
		canReplaceOwner:        state["canReplaceOwner"] == true,
		ownerInvitationPending: state["ownerInvitationPending"] == true,
		groups:                 idsOf(state["groups"]),
		revision:               rowString(state, "revision"),
		invitations:            idsOf(state["invitations"]),
	}
	if roster.accountID != memql.BareShortId(accountID) {
		return accountRoster{}, s.accountUnread(accountID, errors.New("the engine answered about another account"))
	}
	return roster, nil
}

// refusedAccount is whether an account's roster was refused: the caller is not of the account,
// or it is closed. Any other error is that it could not be read, which says nothing of the
// caller and nothing of what the account has.
func refusedAccount(err error) bool {
	return err != nil && (strings.HasPrefix(err.Error(), "account_access_refused") || strings.HasPrefix(err.Error(), "account_unavailable"))
}

// idsOf is the ids of a list of a roster's.
func idsOf(list any) map[string]bool {
	ids := map[string]bool{}
	rows, _ := list.([]any)
	for _, raw := range rows {
		if row, ok := raw.(map[string]any); ok {
			ids[memql.BareShortId(rowString(row, "id"))] = true
		}
	}
	return ids
}

// accountUnread is errAccountUnread, with why in the log.
func (s *Service) accountUnread(accountID string, why error) error {
	if s.Logger != nil {
		s.Logger.Warn("identity admin: the account of an invitation could not be read",
			slog.String("account", accountID), slog.String("error", why.Error()))
	}
	return errAccountUnread
}

// confines reports whether every group named is one of the account's own: the
// reach of an authority that is a role in the account and nothing more.
func (r accountRoster) confines(groupIDs []string) bool {
	for _, gid := range groupIDs {
		if !r.groups[memql.BareShortId(gid)] {
			return false
		}
	}
	return true
}
