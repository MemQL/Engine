package memql

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// connection_approval.go -- a person changes the team through a connection of theirs, such as
// their assistant or a page inside it.
//
// The People page does that with eight operations: ChangeRoles (save, reset and delete),
// GiveRoles, ChangeTicks, RemovePerson, KeepPeople and BringBack. Each needs an approval that
// the person gave with their passkey, and nothing else about it changes. An approval gives no
// right: whoever may not make the change is refused as in a session of their own.
//
// The approval says the operation and whom or what it is about in a line of the engine's own,
// which an app gets from the check that comes before the change and puts among the lines that
// the person reads. The line has the id, because two people can have one name. Which roles or
// permissions somebody gets is for the app to hold to what was approved, by its digest.

// ApprovalServesAfter is how long past its ten minutes an approval still serves, when it was
// taken in time.
const ApprovalServesAfter = 3 * time.Minute

// longestNameInApproval is how much of a name a line shows. With it and an id the longest line
// has the 120 characters that the page takes (identity.MostApprovalLineCharacters). A longer name
// loses its middle, so that two that differ at either end still look different.
const longestNameInApproval = 52

// nameless stands for a name that has nothing to read.
const nameless = "a name that does not show"

func nameWithID(name, id string) string {
	shown := []rune(cmp.Or(NameInQuotes(name), nameless))
	if head := longestNameInApproval / 2; len(shown) > longestNameInApproval {
		shown = slices.Concat(shown[:head], []rune{'…'}, shown[len(shown)-(longestNameInApproval-head-1):])
	}
	return "“" + string(shown) + "” (" + id + ")"
}

// approvalOfRole is what an approval of a change of this role says. A new role has only a name.
func approvalOfRole(does string, before TeamRole, name string) []string {
	if before.ID == "" {
		return []string{"Make the role “" + cmp.Or(NameInQuotes(name), nameless) + "”."}
	}
	what := map[string]string{RoleSaved: "Change", RoleReset: "Put back", RoleDeleted: "Delete"}[does]
	return []string{what + " the role " + nameWithID(before.Name, before.ID) + "."}
}

// Approval is what an approval of this change says.
func (o RoleOutcome) Approval(does string) []string {
	return approvalOfRole(does, o.Before, o.Role.Name)
}

// ApprovalOfRoles is what an approval of a change of somebody's roles says.
func ApprovalOfRoles(name, id string) []string {
	return []string{"Change the roles of " + nameWithID(name, id) + "."}
}

// ApprovalOfTicks is what an approval of a change of somebody's own permissions says.
func ApprovalOfTicks(name, id string) []string {
	return []string{"Change the permissions of " + nameWithID(name, id) + "."}
}

// ApprovalOfRemoval is what an approval to take somebody off the team says.
func ApprovalOfRemoval(name, id string) []string {
	return []string{"Take " + nameWithID(name, id) + " off the team."}
}

// ApprovalOfReturn is what an approval to bring somebody back says.
func ApprovalOfReturn(name, id string) []string {
	return []string{"Bring " + nameWithID(name, id) + " back to the team."}
}

// ApprovalOfKeeping is what an approval to keep this person says. One for several people has the
// line of each and of nobody else.
func ApprovalOfKeeping(name, id string) []string {
	return []string{keeps + nameWithID(name, id) + " on the team."}
}

const keeps = "Keep "

// changesTheTeam is how each line above begins.
var changesTheTeam = []string{"Make the role “", "Change the role “", "Put back the role “", "Delete the role “",
	"Change the roles of “", "Change the permissions of “", "Take “", "Bring “", keeps + "“"}

// ConnectionForTheTeam is the connection that a call came in through, where that one works in
// the organization itself. One that works in a client's account changes nothing about the team.
func ConnectionForTheTeam(ctx context.Context) (auth.AssistantCaller, bool) {
	connection, through := auth.AssistantSession(ctx)
	return connection, through && BareShortId(connection.Account) == primaryAccountBareId()
}

// WhoChangesTheTeam is whoever makes one of the eight changes: somebody in their own session, or
// through a connection with an approval, which the change itself then reads and uses up.
func WhoChangesTheTeam(ctx context.Context) (string, error) {
	if connection, team := ConnectionForTheTeam(ctx); team && connection.Approval != "" {
		return connection.UserID, nil
	}
	return auth.RequirePersonSession(ctx)
}

type approvalUsedKey struct{}

// useApprovalFor lets a change go on that came in through a connection, and uses its approval up
// in the transaction of the change. says is what the approval has to say. Without a connection
// there is nothing to ask: the caller has asked for the person's own session. refused is the
// same for whatever is wrong, so nobody learns whose approval it is.
//
// The caller holds the lock of all authority. The approval's row is locked after it, as every
// row that people sign in with is. What answers is the context for the entries in the log.
func (e *MemQLEngine) useApprovalFor(ctx context.Context, tx bun.Tx, saver string, says []string) (noted context.Context, refused, err error) {
	connection, through := auth.AssistantSession(ctx)
	if !through {
		return ctx, nil, nil
	}
	refused = auth.RefuseWithoutApproval()
	if _, team := ConnectionForTheTeam(ctx); !team || connection.Approval == "" || !sameID(saver, connection.UserID) {
		return ctx, refused, nil
	}
	if err := lockRowVersions(ctx, tx, conceptIdentityApproval, BareShortId(connection.Approval)); err != nil {
		return ctx, nil, err
	}
	row, _, err := authorityRow(ctx, tx, conceptIdentityApproval, connection.Approval)
	if err != nil {
		return ctx, nil, err
	}
	approval := accountRowPayload(row)
	if !servesConnection(approval, connection, time.Now()) || !saysOnly(accessStrings(approval["details"]), says) {
		return ctx, refused, nil
	}
	// The passkey that approved it is still one of theirs. Whoever removes one holds the same lock.
	touched, _, err := authorityRow(ctx, tx, conceptIdentityIdentity, stringFromAny(approval["identityId"]))
	if err != nil {
		return ctx, nil, err
	}
	if passkey := accountRowPayload(touched); !boolFromAny(passkey["active"]) || passkey["identityType"] != "passkey" || !sameID(stringFromAny(passkey["userId"]), connection.UserID) {
		return ctx, refused, nil
	}
	approval["usedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
	writes, w := e.newAccountAccessWriter(ctx, tx, &accountAccessState{}, BareShortId(saver), accountAuthorityMutation{}, "approvalUsed")
	if err := w.appendRow(writes, conceptIdentityApproval, BareShortId(row.ID), approval); err != nil {
		return ctx, nil, err
	}
	return context.WithValue(ctx, approvalUsedKey{}, connection), nil, nil
}

// servesConnection is whether an approval was given out to this connection of this person in
// this account, and is neither used nor over.
func servesConnection(approval map[string]any, connection auth.AssistantCaller, now time.Time) bool {
	text := func(field string) string { return stringFromAny(approval[field]) }
	expires, err := time.Parse(time.RFC3339Nano, text("expiresAt"))
	return text("state") == "taken" &&
		text("usedAt") == "" &&
		err == nil && now.Before(expires.Add(ApprovalServesAfter)) &&
		sameID(text("sessionId"), connection.SessionID) &&
		sameID(text("userId"), connection.UserID) &&
		sameID(text("approvedBy"), connection.UserID) &&
		sameID(text("account"), connection.Account)
}

func sameID(one, other string) bool {
	return one != "" && other != "" && BareShortId(one) == BareShortId(other)
}

// saysOnly is whether these lines of an approval have each of what it has to say, whole, and
// none that says another change of the team. So one touch is for one change.
func saysOnly(lines, says []string) bool {
	if len(says) == 0 {
		return false
	}
	for _, one := range says {
		if !slices.Contains(lines, one) {
			return false
		}
	}
	return !slices.ContainsFunc(lines, func(line string) bool {
		return !slices.Contains(says, line) && slices.ContainsFunc(changesTheTeam, func(begins string) bool { return strings.HasPrefix(line, begins) })
	})
}

// noteApproval puts into an entry of the log through which connection somebody made the change,
// and with which approval.
func noteApproval(ctx context.Context, detail map[string]any) {
	if connection, used := ctx.Value(approvalUsedKey{}).(auth.AssistantCaller); used {
		detail["assistant"], detail["approvalId"] = connection.Label, BareShortId(connection.Approval)
	}
}
