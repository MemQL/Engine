package adminops

// person_invitation.go -- a person invites somebody, or calls an invitation off, from an
// app of the instance or through their assistant (builtins personInvite, personInviteCheck
// and personInvitationCallOff).
//
// What an invitation may give is decided by IssueUserInvitation, for this way as for the
// other. This one adds who may ask, and where the link goes. An invitation's link lets its
// holder in, and here no answer ever has it. It goes to whom it is for by email. Where that
// is not possible, the person who approved the invitation gets it on the page where they
// touched their passkey, to pass on (component/identity/approval_link.go), and the sign-in
// node sends it as well where it sends email (component/identity/invitation_letter.go). An
// invitation whose link nobody would get is not made.

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

// ApprovalStore is what an invitation needs of the approval that a person gave for it:
// production wires an *identity.Store.
type ApprovalStore interface {
	LookupApprovalRequestById(ctx context.Context, id string) (*identity.ApprovalRequestRow, error)
	UseApprovalRequest(ctx context.Context, read *identity.ApprovalRequestRow, now time.Time) error
	CanLeaveApprovalLink() error
	LeaveApprovalLink(ctx context.Context, request *identity.ApprovalRequestRow, link identity.ApprovalLink) error
}

// InvitationLetters takes the letter of an invitation for the sign-in node, which emails it:
// production wires an *identity.Store.
type InvitationLetters interface {
	LeaveInvitationLetter(ctx context.Context, request *identity.ApprovalRequestRow, letter identity.InvitationLetter) error
	// MailInvitation answers when the email has gone, or with why nobody gets it.
	MailInvitation(ctx context.Context, letter identity.InvitationLetter) error
	CanLeaveApprovalLink() error
}

// AddressHolders is what an invitation needs of the people of the instance: production
// wires an *identity.Store.
type AddressHolders interface {
	HolderOfAddress(ctx context.Context, email string) (*identity.UserRow, error)
}

// PersonInvitation is whom a person invites.
type PersonInvitation struct {
	Email     string
	Role      string // the role in the account: developer, admin, member or viewer
	AccountId string
	GroupId   string   // a group that they join as well, or ""
	RoleIds   []string // the roles that they have from the first moment, where places decide
}

// Where the link of an invitation is (Result.InvitationGiven).
const (
	givenByEmail = "email" // whom it is for has it
	givenOnPage  = "page"  // the person who approved finds it on the page where they did
)

// handover is how the link of an invitation gets to a person when the answer must not have
// it: by email, or on the page of this approval. Without an approval it is email alone.
type handover struct {
	approval *identity.ApprovalRequestRow
	noted    map[string]any // for the audit trail: which assistant asked, and with which approval
	checks   bool           // somebody only asks whether the invitation would be made (CheckInvitation)
	assisted bool           // a person's assistant asks, with this approval or to check
}

// The reasons of a refusal that are this file's own. Each is a word that apps go by.
const (
	reasonApprovalRequired   = "approval_required"
	reasonApprovalEnded      = "approval_ended"
	reasonApprovalForAnother = "approval_for_another"
	reasonOtherConnection    = "connection_in_another_account"
	reasonNoPage             = "invitation_page_missing"
	reasonNotByLink          = "role_not_by_link"
	reasonNoDelivery         = "invitation_delivery_unavailable"
	reasonNotDelivered       = "invitation_not_delivered"
	reasonInvitationNotFound = "invitation_not_found"
	reasonAddressNotPossible = "address_not_possible"
	reasonUnderPermissions   = "under_permissions"
)

// longestAddress is the most characters that an address can have (RFC 5321, 4.5.3.1.3).
const longestAddress = 254

// InvitePerson invites somebody as the caller.
//
// WHO MAY ASK. An assistant's person needs the approval that they gave for this very call
// (auth.AssistantCaller.Approval): it was given out to this connection, it names the
// address and the role, and it lets one person in, once. Anybody else has to be in their
// own signed-in session, on an instance that sends email: this node, or the sign-in node
// while they wait. That none does shows only then, and calls the invitation off. A badge, a role test, a program
// and a token of somebody's own invite nobody here.
//
// Where places decide what is chosen is roles of the team (IssueUserInvitation). The approval
// then has the address, and every line of these roles as identity.ApprovalLines says them now.
// So a role that was changed since it was read is approved once more.
func (s *Service) InvitePerson(ctx context.Context, in PersonInvitation) Result {
	return s.invitePerson(ctx, in, false)
}

// CheckInvitation is whether InvitePerson would invite somebody now, or what it would refuse
// it for. An app asks this before its person approves anything, so nobody touches their
// passkey for an invitation that cannot be made. The same code decides, nothing is written,
// sent or used up, and the audit trail has nothing of it.
//
// One refusal comes only from InvitePerson: refuseHolder says which.
func (s *Service) CheckInvitation(ctx context.Context, in PersonInvitation) Result {
	asks := *s
	asks.Audit = unwritten{}
	res := asks.invitePerson(ctx, in, true)
	res.AuditEventId = ""
	return res
}

// unwritten is the audit trail of a question: nothing was done.
type unwritten struct{}

func (unwritten) Log(context.Context, identity.AuditEvent) {}

func (s *Service) invitePerson(ctx context.Context, in PersonInvitation, checks bool) Result {
	role := auth.AccountRole(strings.ToLower(strings.TrimSpace(in.Role)))
	issue := UserInvitation{Email: strings.TrimSpace(in.Email), AccountId: in.AccountId, AccountRole: string(role), RoleIds: in.RoleIds, handover: &handover{checks: checks}}
	if group := strings.TrimSpace(in.GroupId); group != "" {
		issue.GroupIds = []string{group}
	}
	account, email := issue.invitationAccount(), ""
	act, _ := resolveActor(ctx)
	detail := map[string]any{"accountId": account, "accountRole": string(role)}
	refuse := func(code int32, reason, sentence string) Result {
		return s.refuse(ctx, code, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeBlocked, reason, "identity admin: "+sentence)
	}

	if issue.Email != "" && !plainAddress(issue.Email) {
		return refuse(CodeInvalidArgument, "malformed_email", "this is not a plain email address")
	}
	email = strings.ToLower(issue.Email)
	onInstance, known := clusterRoleFor(role)
	places := auth.PlacesDecide()
	if !known && !places {
		return refuse(CodeInvalidArgument, reasonAccountRoleInvalid, "choose developer, admin, member or viewer")
	}
	if account == primaryAccountID {
		issue.Role = onInstance
	}
	if !s.InvitationPage {
		return refuse(CodeFailedPrecondition, reasonNoPage, "this instance has no page where an invitation is accepted")
	}
	if !places && !auth.LinkMayGive(account == primaryAccountID, role) {
		return refuse(CodeInvalidArgument, reasonNotByLink, "nobody comes to look after the instance by a link; invite them as a member, and change their role when they are in")
	}

	assistant, through := auth.AssistantSession(ctx)
	if !through {
		if _, err := auth.RequirePersonSession(ctx); err != nil {
			return refuse(CodePermissionDenied, auth.PersonSessionRequired, err.Error())
		}
		if s.SendInvitationEmail == nil {
			if s.Letters == nil {
				return refuse(CodeFailedPrecondition, reasonNoDelivery, "this instance sends no email, so nobody would get the link")
			}
			if err := s.Letters.CanLeaveApprovalLink(); err != nil {
				return refuse(CodeFailedPrecondition, reasonNoDelivery, "no link can be left for the sign-in node to email: "+err.Error())
			}
		}
		return s.IssueUserInvitation(ctx, issue)
	}

	detail["assistant"], detail["approvalId"] = assistant.Label, assistant.Approval
	if account != "" && account != memql.BareShortId(assistant.Account) {
		return refuse(CodePermissionDenied, reasonOtherConnection, "the assistant works in another account")
	}
	if assistant.Approval == "" && !checks {
		return refuse(CodePermissionDenied, reasonApprovalRequired, "nobody approved this")
	}
	if s.Approvals == nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", errors.New("identity admin: this node cannot read what a person approved"))
	}
	if !checks {
		approval, err := s.approvalOf(ctx, assistant)
		switch {
		case err != nil:
			return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", err)
		case approval == nil:
			return refuse(CodeFailedPrecondition, reasonApprovalEnded, "the approval is over, or was used")
		case email != "" && !hasRead(approval, email), !places && !hasRead(approval, string(role)):
			// So an approval of something else lets nobody in.
			return refuse(CodePermissionDenied, reasonApprovalForAnother, "what the person approved does not name this address and who they become")
		}
		issue.handover.approval = approval
	}
	if err := s.Approvals.CanLeaveApprovalLink(); err != nil {
		return refuse(CodeFailedPrecondition, reasonNoDelivery, "no link can be left on the page of the approval: "+err.Error())
	}
	issue.handover.assisted, issue.handover.noted = true, map[string]any{"assistant": assistant.Label, "approvalId": assistant.Approval}
	return s.IssueUserInvitation(ctx, issue)
}

// refuseHolder refuses an address that is somebody's on the instance already. They could
// accept nothing: nobody new is made for it (identity.Store.HolderOfAddress).
//
// WHO IS TOLD THAT. The managers of the instance's own account see everybody, so they are
// told whether the person is active or suspended. A client's manager sees the people of
// that account alone, and this must not say who else is on the instance. They get one
// refusal without a reason, and the reason is on the audit trail, which the owner of the
// instance reads. They get it only when they invite: whoever only asks (CheckInvitation) is
// not told, and nothing is looked up, which would take time. Through an assistant that is
// one approval for each address, used up before the address is looked up. In their own
// session, on an instance that sends email, there is no touch: an address that nobody has
// is then sent an invitation in their name, and every try is on the audit trail.
func (s *Service) refuseHolder(ctx context.Context, act actor, email, account string, detail map[string]any, checks bool) (Result, bool) {
	seesEverybody := account == primaryAccountID
	if checks && !seesEverybody {
		return Result{}, false
	}
	var holder *identity.UserRow
	err := errors.New("identity admin: this node cannot read who has an address")
	if s.Holders != nil {
		holder, err = s.Holders.HolderOfAddress(ctx, email)
	}
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", err), true
	}
	if holder == nil {
		return Result{}, false
	}
	reason, refusal := holder.AddressRefusal()
	res := s.refuse(ctx, CodeFailedPrecondition, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeBlocked, reason, refusal.Error())
	if !seesEverybody {
		res.Reason, res.ErrorMessage = reasonAddressNotPossible, "identity admin: this address cannot be invited"
	}
	return res, true
}

// useApproval uses the approval up that a call runs with, if it runs with one.
func (s *Service) useApproval(ctx context.Context, act actor, email string, detail map[string]any, approval *identity.ApprovalRequestRow) (Result, bool) {
	if approval == nil {
		return Result{}, false
	}
	switch err := s.Approvals.UseApprovalRequest(ctx, approval, s.Now()); {
	case errors.Is(err, identity.ErrApprovalRequestMoved):
		return s.refuse(ctx, CodeFailedPrecondition, "user_invitation_issued", act, "", email, detail,
			identity.AuditOutcomeBlocked, reasonApprovalEnded, "identity admin: the approval is over, or was used"), true
	case err != nil:
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", err), true
	}
	return Result{}, false
}

// approvalOf is the approval that a call of an assistant runs with, or nil when it is not
// one to invite with: it was given out to this connection and is not used, and the browser
// it was given in can read a link.
func (s *Service) approvalOf(ctx context.Context, assistant auth.AssistantCaller) (*identity.ApprovalRequestRow, error) {
	row, err := s.Approvals.LookupApprovalRequestById(ctx, assistant.Approval)
	if err != nil || row == nil {
		return nil, err
	}
	now, same := s.Now(), func(a, b string) bool { return a != "" && memql.BareShortId(a) == memql.BareShortId(b) }
	if row.StateAt(now) != identity.ApprovalTaken || !now.Before(row.ServesUntil()) || !row.UsedAt.IsZero() || row.ReaderHash == "" ||
		!same(row.UserId, assistant.UserID) || !same(row.SessionId, assistant.SessionID) || !same(row.Account, assistant.Account) {
		return nil, nil
	}
	return row, nil
}

// hasRead is whether the words that a person approved have this one in them, whole.
func hasRead(approval *identity.ApprovalRequestRow, whole string) bool {
	return slices.ContainsFunc(append([]string{approval.Says}, approval.Details...), func(line string) bool {
		return slices.ContainsFunc(strings.Fields(line), func(word string) bool {
			word = strings.Trim(word, `"“”‘’()<>.,:;`)
			// An address can begin with an apostrophe, so one is a quotation mark only in a pair.
			if inner, opened := strings.CutPrefix(word, "'"); opened {
				if inner, closed := strings.CutSuffix(inner, "'"); closed {
					word = inner
				}
			}
			return strings.EqualFold(word, whole)
		})
	})
}

// hasReadRoles is whether the words that a person approved have every line of these roles, as
// they are now.
func hasReadRoles(approval *identity.ApprovalRequestRow, roles []memql.TeamRole) bool {
	return !slices.ContainsFunc(RolesForApproval(roles), func(line string) bool { return !slices.Contains(approval.Details, line) })
}

// RolesForApproval is the lines that a person reads of roles before they approve an invitation.
func RolesForApproval(roles []memql.TeamRole) []string {
	said := make([]identity.RoleForApproval, len(roles))
	for i, role := range roles {
		said[i].Name = role.Name
		for _, permission := range memql.PermissionsInWords(role.Permissions) {
			said[i].Gives = append(said[i].Gives, permission["says"].(string))
		}
	}
	return identity.ApprovalLines(said)
}

// plainAddress is whether a text is one email address, of visible ASCII characters. One
// with other letters may read as somebody else's, and what the person goes by is what they
// read.
func plainAddress(text string) bool {
	parsed, err := mail.ParseAddress(text)
	return err == nil && parsed.Address == text && len(text) <= longestAddress &&
		!strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r > '~' })
}

// clusterRoleFor is the role of the cluster that means a role on the primary account:
// primaryAccountRole the other way round, for the roles that a person can be invited to.
func clusterRoleFor(role auth.AccountRole) (string, bool) {
	switch role {
	case auth.AccountDeveloper, auth.AccountAdmin, auth.AccountViewer:
		return string(role), true
	case auth.AccountMember:
		return "user", true
	}
	return "", false
}

// callOffAttempts is how often it is tried while others change the same account.
const callOffAttempts = 3

// CallOffInvitation withdraws an invitation that nobody has accepted yet, as the caller.
//
// Whoever may withdraw it already may do it here, by the same code: whoever admits people
// (RevokeUserInvitation), and a client account's own managers, for the invitations that
// their roster lists (builtin accountAccessUpdate). An assistant's person needs no
// approval, because this lets nobody in, and reaches the account of the connection alone.
// To everybody else, and when it is not open, an invitation is not there.
func (s *Service) CallOffInvitation(ctx context.Context, invitationID string) Result {
	const action = "user_invitation_revoked"
	invitationID = memql.BareShortId(strings.TrimSpace(invitationID))
	act, _ := resolveActor(ctx)
	detail := map[string]any{"invitationId": invitationID}
	refuse := func(code int32, reason, sentence string) Result {
		return s.refuse(ctx, code, action, act, "", "", detail, identity.AuditOutcomeBlocked, reason, "identity admin: "+sentence)
	}
	assistant, through := auth.AssistantSession(ctx)
	if !through {
		if _, err := auth.RequirePersonSession(ctx); err != nil {
			return refuse(CodePermissionDenied, auth.PersonSessionRequired, err.Error())
		}
	}
	if invitationID == "" {
		return refuse(CodeInvalidArgument, "missing_invitation_id", "invitationId is required")
	}

	// Read by the deployment, as for ownerInvitationWithdrawal. What the row says is told to
	// nobody who may not call it off.
	read, err := s.Engine.Execute(memql.ContextWithFreshRead(ownerInvitationContext(ctx)),
		fmt.Sprintf(`query invitationByIdSystem(invitationId: %s)`, quote(invitationID)))
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, action, act, "", "", detail, "", err)
	}
	rows := memql.MaterializeRows(read)
	account := ""
	if len(rows) == 1 {
		account = memql.BareShortId(rowString(rows[0], "accountId"))
	}
	if len(rows) != 1 || !s.isOpen(rows[0]) || through && account != memql.BareShortId(assistant.Account) {
		return refuse(CodeNotFound, reasonInvitationNotFound, "there is no such open invitation")
	}
	ownerInvitation := auth.AccountRole(rowString(rows[0], "accountRole")) == auth.AccountOwner
	if auth.CanAdmitPeople(act.userContext()) {
		manages := ownerInvitation || account == "" || account == primaryAccountID
		if !manages {
			if manages, err = s.managesClientAccount(ctx, account); err != nil {
				return s.refuse(ctx, CodeUnavailable, action, act, "", "", detail, identity.AuditOutcomeFailure, reasonAccountUnread,
					"identity admin: "+err.Error()+", so the invitation was not called off; try again")
			}
		}
		if manages {
			return s.RevokeUserInvitation(ctx, invitationID)
		}
	}

	for range callOffAttempts {
		var roster accountRoster
		roster, err = s.accountRoster(ctx, account)
		if errors.Is(err, errAccountUnread) {
			// The link still works, so nobody is told that there is none.
			return s.refuse(ctx, CodeUnavailable, action, act, "", "", detail, identity.AuditOutcomeFailure, reasonAccountUnread,
				"identity admin: "+err.Error()+", so the invitation was not called off; try again")
		}
		if err != nil && !refusedAccount(err) {
			break
		}
		if err != nil || !roster.invitations[invitationID] {
			return refuse(CodeNotFound, reasonInvitationNotFound, "there is no such open invitation")
		}
		if ownerInvitation {
			return refuse(CodePermissionDenied, reasonOwnerInvitationRefused, "only the cluster's owner can withdraw an owner invitation")
		}
		_, err = s.Engine.Execute(ctx, fmt.Sprintf(`builtin accountAccessUpdate(accountId: %s, revision: %s, operation: "revokeInvitation", invitationId: %s)`,
			quote(account), quote(roster.revision), quote(invitationID)))
		if err == nil || !strings.HasPrefix(err.Error(), "account_access_changed") {
			break
		}
	}
	return s.finish(ctx, identity.AuditCategoryAdmin, action, act, "", "", detail, "Invitation revoked. The link stops working now.", err)
}

// isOpen is whether an invitation can still be accepted.
func (s *Service) isOpen(row map[string]any) bool {
	until, err := time.Parse(time.RFC3339Nano, rowString(row, "expiresAt"))
	return err == nil && s.Now().Before(until) && row["active"] == true && rowString(row, "kind") == "user" && rowString(row, "status") == "pending"
}
