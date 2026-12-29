package adminops

// The admin issuer for user invitations (memql#4270).
//
// # The half that was missing
//
// v1:identity:invitation has carried kind="user" since it was written, and the
// login page has REDEEMED one the whole time -- stage needs_invite posts
// form=invite and the value reaches the magic-link issuer. Nothing ever ISSUED
// one. The only writer of invitation rows was the guest-space flow, no
// `mutation invitation ...` existed in any DSL file, and IdentityAdminMsg carried
// profile / role / suspend / tokens / settings / enrolment / recovery-key and
// no invite.
//
// So an owner could put a cluster into invite_only mode from the portal's own
// settings page and then have no way to let anybody in. approveAccessRequest
// could not be driven either: it REQUIRES an invitationId, and nothing could
// mint one, so waitlist mode collected requests that could never be approved.
//
// # Why it lives here
//
// Same argument enrolment.go makes: minting a credential that admits somebody
// to the cluster is an owner/admin decision of exactly the kind this package
// gates. One implementation, one audit event per call including refusals, and
// reachable from the bff where an admin actually clicks rather than from the
// identity node alone.
//
// # The registration mode is POLICY, and it is applied here
//
// Not in the DSL, and not in the console. The mutation cannot see it (the
// policy is not on the row) and the console must not be the check (a client
// deciding its own authorization is not a check). What the mode does:
//
//	invite_only        the normal path.
//	waitlist           this verb mints the invitationId approveAccessRequest
//	                   needs, which is what turns the queue into an admission.
//	domain_restricted  REFUSED unless the address matches the allowlist. A link
//	                   the recipient cannot redeem is worse than a refusal --
//	                   they only find out after clicking.
//	open               permitted, and the Result says the mode so a console can
//	                   tell the operator this is a courtesy rather than a gate:
//	                   the recipient could have registered unaided.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/registration"
	"github.com/MemQL/Engine/component/memql"
)

// UserInvitation is the issue request.
type UserInvitation struct {
	// A review records its decision before the credential leaves the process.
	beforeDelivery func(invitationID string) error
	// handover is set when the answer must not have the link (person_invitation.go).
	handover *handover
	// Email is the address the invitation authorizes to register.
	Email string
	// Role is the cluster role the recipient lands with. Empty means the
	// cluster's default for a new user.
	Role string
	// TTLSeconds overrides the default lifetime. 0 uses invitation.DefaultTTL;
	// anything above invitation.MaxTTL is clamped down to it.
	TTLSeconds int
	// GroupIds are the groups the recipient JOINS on acceptance (epic
	// memql#5165, section G). Empty is the ordinary case and joins nobody.
	//
	// Validated at ISSUE rather than at acceptance: the refusal belongs to
	// the inviter who chose them, and the rank rule -- the invitee must rank
	// strictly below the inviter, the same rule groupMemberAdd applies -- can
	// only be checked while the inviter is present.
	GroupIds []string
	// AccountId names the account the recipient joins, and AccountRole the
	// role it gives them there: owner, developer, admin, member or viewer
	// EVERY INVITATION NAMES ITS ACCOUNT: AccountId, or the account's own
	// group (acct-<id>)
	// among GroupIds, from which it is read; one that does neither is refused
	// (account_required). AccountRole empty takes the least the account gives:
	// Viewer on a client account, the role the cluster role means on the
	// primary account. "owner" invites a new owner for a client account, which
	// only the primary owner may do; every other role must rank strictly below
	// the inviter's own role in that account. The rules are
	// account_role_invitation.go's.
	AccountId   string
	AccountRole string
	// RoleIds are the roles that whoever is invited has from the first moment, by their ids.
	// Where places decide it needs at least one, and they are the inviter's to give
	// (component/memql, invite.go). Where roles decide there are none.
	RoleIds []string
}

// RoleInviter is what an invitation needs of the engine where places decide. The engine of a
// node is one.
type RoleInviter interface {
	InvitationRoles(ctx context.Context, inviter, email string, roles []string) ([]memql.TeamRole, error)
	Invite(ctx context.Context, inviter string, in memql.NewInvitation) ([]memql.TeamRole, error)
}

// refuseRoles answers whoever chose roles that the invitation cannot bring.
func (s *Service) refuseRoles(ctx context.Context, act actor, email string, detail map[string]any, err error) Result {
	var no *memql.RoleRefusal
	if !errors.As(err, &no) {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", err)
	}
	return s.refuse(ctx, CodeFailedPrecondition, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeBlocked, no.Code, "identity admin: "+no.Message)
}

// rolesNoted is roles as the audit trail has them.
func rolesNoted(roles []memql.TeamRole) []any {
	noted := make([]any, len(roles))
	for i, role := range roles {
		noted[i] = map[string]any{"roleId": role.ID, "name": role.Name}
	}
	return noted
}

func namesOfRoles(roles []memql.TeamRole) []string {
	names := make([]string, len(roles))
	for i, role := range roles {
		names[i] = role.Name
	}
	return names
}

// IssueUserInvitation mints a user-targeted invitation and returns the link
// that redeems it.
//
// The plaintext is returned ONCE, on this Result, and is never persisted:
// invitation.Mint hands back the token and its SHA-256 digest, and only the
// digest reaches the row. It is deliberately absent from the audit detail --
// the trail records that an invitation was issued, to whom and by whom, and
// putting the credential itself into an append-only log would make it very
// hard to redact later.
//
// WHERE PLACES DECIDE everybody is invited as a member (asAMember) and with at least one role of
// the team. A person makes one in their own signed-in session, or through their assistant with an
// approval that says each role with all that it gives (InvitePerson): no badge and no token.
func (s *Service) IssueUserInvitation(ctx context.Context, in UserInvitation) Result {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	role := strings.ToLower(strings.TrimSpace(in.Role))
	detail := map[string]any{"email": email, "role": role}
	if in.handover != nil {
		maps.Copy(detail, in.handover.noted)
	}

	// THE SHARED-MAILBOX SIGNAL IS RECORDED HERE AND STAMPED ELSEWHERE
	// (memql#4304). An invitation creates no user row -- the row is minted
	// when the invitee first consumes a magic link, and the heuristic runs
	// there, in the ONE place an account comes into existence. Duplicating
	// the stamp onto the invitation would give two writers for one fact and
	// no way to tell which was right when they disagreed.
	//
	// What belongs here is the SIGNAL: an admin inviting `team@example.com`
	// is about to create an account whose sign-in surface is a mailbox
	// several people read, and the audit trail should say so at the moment
	// they chose to.
	if registration.LooksLikeSharedMailbox(email) {
		detail["sharedMailbox"] = true
	}

	if act, known := resolveActor(ctx); known && auth.PlacesDecide() {
		refuse := func(code int32, reason, sentence string) Result {
			return s.refuse(ctx, code, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeBlocked, reason, "identity admin: "+sentence)
		}
		switch _, err := auth.RequirePersonSession(ctx); {
		case !memql.InvitesToTheOrganization(in.AccountId, in.GroupIds):
			return refuse(CodeFailedPrecondition, reasonUnderPermissions,
				"nobody is invited to another account or to a group any more: there is one organization, and what somebody may do in it is done under the person's permissions")
		case !auth.ArrivesAsAMember(in.Role) || !auth.ArrivesAsAMember(in.AccountRole):
			return refuse(CodeFailedPrecondition, reasonUnderPermissions,
				"everybody is invited as a member; what somebody may do is done under the person's permissions when they are in")
		case err != nil && (in.handover == nil || !in.handover.assisted):
			return refuse(CodePermissionDenied, auth.PersonSessionRequired, err.Error())
		}
		in = asAMember(in)
		role = in.Role
	}

	// EVERY INVITATION NAMES ITS ACCOUNT AND A ROLE IN IT, and is decided by
	// the engine's answer
	// about the inviter in that account (account_role_invitation.go), which
	// also settles the cluster role, the account role and the groups it
	// carries. There is no second path: an invitation that names no account,
	// and carries no account's own group to read one from, is refused there.
	named, refusal, ok := s.decideAccountInvitation(ctx, in, email, role, detail)
	if !ok {
		return refusal
	}
	act, role, groupIDs := named.act, named.role, named.groupIDs
	scoped, scopedRole := named.byAccountRole, named.actorRole
	detail["role"] = role
	// Whoever came by the link of an invitation themselves invites nobody until they have
	// shown their address (component/memql, address_not_shown.go). The engine stores no
	// invitation of theirs. Asked here, it uses no approval up and says nothing of the
	// address, and whoever only asks (CheckInvitation) is told it too. Where it cannot be
	// read they are not refused: they try again, as with an account that cannot be read.
	inviter, err := s.userById(ctx, act.userID)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Warn("identity admin: whether whoever invites has shown their address could not be read; nobody was invited",
				slog.String("inviter", act.userID), slog.String("error", err.Error()))
		}
		return s.refuse(ctx, CodeUnavailable, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeFailure, reasonAccountUnread,
			"identity admin: whether you have shown your address could not be read just now, so nobody was invited; try again")
	}
	if inviter != nil && inviter.AddressNotShown {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", memql.ErrOwnAddressNotShown)
	}
	if email == "" {
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_issued",
			act, "", "", detail, identity.AuditOutcomeFailure, "missing_email",
			"identity admin: an email address is required")
	}
	if !strings.Contains(email, "@") {
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_issued",
			act, "", email, detail, identity.AuditOutcomeFailure, "malformed_email",
			"identity admin: "+email+" is not an email address")
	}
	// A NEW OWNER IS SOMEBODY NEW, asked once the address is known to be one.
	if named.accountRole == auth.AccountOwner {
		if refusal, refused := s.refuseExistingOwnerInvitee(ctx, act, email, detail); refused {
			return refusal
		}
	}

	// The cluster's own rules about the cluster role this invitation gives
	// (refuseClusterRole). Skipped where the account rule fixed the cluster
	// role at the floor itself (accountInvitation's floorRole says why), and
	// where the primary account asked them already, before the roster.
	if role != "" && !scoped && !named.floorRole && !named.clusterRoleAsked {
		if refusal, refused := s.refuseClusterRole(ctx, act, email, role, groupIDs, detail); refused {
			return refusal
		}
	}

	mode, domains, policyErr := s.registrationPolicy(ctx)
	if policyErr != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", policyErr)
	}
	detail["registrationMode"] = mode
	if mode == string(identity.RegistrationModeDomainRestricted) && !domainAllowed(email, domains) {
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_issued",
			act, "", email, detail, identity.AuditOutcomeBlocked, "domain_not_allowed",
			"identity admin: this cluster only admits addresses at "+strings.Join(domains, ", ")+
				", so an invitation for "+email+" could not be redeemed")
	}

	// The groups this invitation carries, validated BEFORE anything is
	// written (epic memql#5165, section G).
	inviterRank := inviterRankOf(act)
	if scoped {
		inviterRank = auth.AccountRoleRank(scopedRole)
	}
	groups, refusalReason, groupErr := s.validateInvitationGroups(ctx, groupIDs, inviterRank, role, named.accountID, named.ownerOf)
	if groupErr != nil {
		if refusalReason == "" {
			return s.groupReadFailed(ctx, act, email, detail, groupErr)
		}
		code := int32(CodeInvalidArgument)
		if refusalReason == "invitee_rank_not_below_inviter" || refusalReason == "client_invitation_refused" {
			code = CodePermissionDenied
		}
		return s.refuse(ctx, code, "user_invitation_issued",
			act, "", email, detail, identity.AuditOutcomeBlocked, refusalReason, groupErr.Error())
	}
	if len(groups.ids) > 0 {
		detail["groupIds"] = groups.ids
	}
	// The account the row records is the one the invitation names, or the
	// one read from its own group: every group it carries belongs to that
	// account or to none (validateInvitationGroups).
	rowAccount := named.accountID
	detail["accountId"] = rowAccount

	var brings []memql.TeamRole
	var inviting RoleInviter
	approved := in.handover != nil && in.handover.approval != nil
	notAsRead := func() Result {
		return s.refuse(ctx, CodePermissionDenied, "user_invitation_issued", act, "", email, detail, identity.AuditOutcomeBlocked, reasonApprovalForAnother,
			"identity admin: what the person approved does not say these roles with what they give now")
	}
	if auth.PlacesDecide() {
		var can bool
		if inviting, can = s.Engine.(RoleInviter); !can {
			return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", errors.New("identity admin: this node cannot read the roles"))
		}
		if brings, err = inviting.InvitationRoles(ctx, act.userID, email, in.RoleIds); err != nil {
			detail["roleIds"] = append([]string{}, in.RoleIds...)
			return s.refuseRoles(ctx, act, email, detail, err)
		}
		detail["roles"] = rolesNoted(brings)
		if approved && !hasReadRoles(in.handover.approval, brings) {
			return notAsRead()
		}
	}

	base, baseErr := s.invitationBaseURL(ctx)
	if baseErr != "" {
		// Refused BEFORE the row is written, for the reason IssueEnrolmentLink
		// gives: minting a token whose link cannot be composed leaves a live
		// credential in the database that nobody can use and nobody knows about.
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_issued",
			act, "", email, detail, identity.AuditOutcomeFailure, "identity_base_url_unusable", baseErr)
	}

	ttl := invitation.ClampTTL(time.Duration(in.TTLSeconds) * time.Second)
	expiresAt := s.Now().Add(ttl)
	detail["expiresAt"] = expiresAt.Format(time.RFC3339Nano)
	detail["ttlSeconds"] = int(ttl / time.Second)

	// The last things before the invitation is made, so that no refusal uses an approval up.
	// One does: whoever may not see everybody on the instance learns that an address is
	// somebody's at the price of the approval (refuseHolder), so one touch asks about one.
	if in.handover != nil {
		first := func() (Result, bool) {
			return s.refuseHolder(ctx, act, email, rowAccount, detail, in.handover.checks)
		}
		then := func() (Result, bool) { return s.useApproval(ctx, act, email, detail, in.handover.approval) }
		if rowAccount != primaryAccountID {
			first, then = then, first
		}
		if refusal, refused := first(); refused {
			return refusal
		}
		if refusal, refused := then(); refused {
			return refusal
		}
		if in.handover.checks {
			return Result{OK: true, InvitationRoles: brings}
		}
	}

	plain, hash, err := invitation.Mint()
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email,
			detail, "", fmt.Errorf("invitation token mint: %w", err))
	}
	invitationID, err := identity.NewRandomId("")
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email,
			detail, "", fmt.Errorf("invitation id mint: %w", err))
	}

	var b strings.Builder
	fmt.Fprintf(&b,
		`mutation createUserInvitation(invitationId: %s, email: %s, tokenHash: %s, expiresAt: %s, inviterId: %s, inviterName: %s, role: %s`,
		quote(invitationID), quote(email), quote(hash), quote(expiresAt.Format(time.RFC3339)),
		quote(act.userID), quote(act.email), quote(role),
	)
	// The groups are appended only when there are some, so an invitation
	// carrying none writes no groupIds key. The account and the role in it
	// are always named: every invitation names its account.
	if len(groups.ids) > 0 {
		fmt.Fprintf(&b, ", groupIds: %s", renderStringList(groups.ids))
	}
	fmt.Fprintf(&b, ", accountId: %s, accountRole: %s", quote(rowAccount), quote(string(named.accountRole)))
	b.WriteString(")")
	q := b.String()
	// WHO WRITES THE ROW. The inviter, on internal origin (the mutations are
	// @serverOnly and the gate ran above), except an owner invitation, which
	// the deployment files on the primary owner's authority to replace an
	// account's owner (ownerInvitationContext says why). The same context
	// writes the row's later stamps below, so a write the boundary would
	// refuse them is never
	// half done.
	writeCtx := auth.ContextWithInternalOrigin(ctx)
	if named.accountRole == auth.AccountOwner {
		writeCtx = ownerInvitationContext(ctx)
	}
	if inviting != nil {
		// Judged once more, under the lock that every change of a role takes.
		// What a person approved is what goes out: they read the roles as brings has them.
		asked := memql.NewInvitation{ID: invitationID, Email: email, TokenHash: hash, InviterName: act.email, ExpiresAt: expiresAt, Roles: in.RoleIds}
		if approved {
			asked.AsRead = brings
		}
		if brings, err = inviting.Invite(ctx, act.userID, asked); errors.Is(err, memql.ErrRoleNotAsRead) {
			return notAsRead()
		} else if err != nil {
			return s.refuseRoles(ctx, act, email, detail, err)
		}
		detail["roles"] = rolesNoted(brings)
	} else if _, err := s.Engine.Execute(writeCtx, q); err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email,
			detail, "", err)
	}
	detail["invitationId"] = invitationID
	if in.handover != nil {
		// Whoever asked may go while the email is on its way. What became of it is still
		// written, and an invitation that nobody got is still called off.
		ctx, writeCtx = context.WithoutCancel(ctx), context.WithoutCancel(writeCtx)
	}
	if in.beforeDelivery != nil {
		if err := in.beforeDelivery(invitationID); err != nil {
			_, _ = s.Engine.Execute(writeCtx, fmt.Sprintf(`mutation revokeUserInvitation(invitationId: %s)`, quote(invitationID)))
			return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email, detail, "", err)
		}
	}

	link := invitationURL(base, plain)

	// ===================================================================
	// DELIVERY (memql#4584)
	// ===================================================================
	// THE SEND RUNS AFTER THE ROW IS COMMITTED, AND ITS FAILURE IS NOT THE
	// OPERATION'S FAILURE. Both halves of that are deliberate:
	//
	// After, because an invitation that was emailed but not persisted is a
	// link that cannot be redeemed -- the redeem path looks the token up by
	// hash, so a message promising access the database has never heard of is
	// worse than no message.
	//
	// Not fatal, because the LINK is what actually admits somebody, and it is
	// already in hand by the time we get here. Failing the call over a
	// transient Graph outage would discard a minted credential the caller can
	// never fetch again -- there is no second request that returns it, only
	// its digest was stored -- and force the operator to issue a second
	// invitation to replace one that was perfectly good. The row would be left
	// behind too, pending and unusable, and the person waiting would still be
	// waiting. So a delivery fault degrades the outcome by exactly one notch:
	// the operator is told to deliver the link themselves.
	//
	// WHAT GOES IN THE TRAIL, AND WHAT DOES NOT. The delivery verdict does:
	// this event is what an operator greps when somebody says an invitation
	// never arrived, and the whole lesson of memql#4477 is that a trail which
	// reports mail as sent when nothing left the process sends them to a spam
	// folder instead of to the configuration that is wrong. The LINK does not,
	// and must never: it is a bearer credential, v1:identity:auditEvent is
	// append-only, and a credential written there cannot be redacted later.
	// The comment above IssueUserInvitation states this rule; this block is
	// the one place with an opportunity to break it, so it says so again.
	//
	// The audit OUTCOME stays success even when delivery fails, which is where
	// this deliberately parts company with magiclink.Issuer. There, delivery
	// IS the operation -- an undelivered magic link reaches nobody, because
	// the link is returned to no one. Here the link is returned to the caller
	// on this very Result, so an invitation whose email bounced is still an
	// invitation that was successfully issued. Stamping it failure would make
	// the trail contradict pendingUserInvitations, which will list the row
	// either way. The detail fields below carry the delivery verdict instead,
	// where it can be read without lying about what happened.
	emailSent := false
	emailErr := ""
	if s.SendInvitationEmail == nil {
		// No mail seam on this node. Not a failure -- nobody asked for a send
		// -- but it is recorded, because "we never tried" and "we tried and it
		// broke" send an operator to two different places.
		detail["emailAttempted"] = false
	} else {
		detail["emailAttempted"] = true
		mail := InvitationEmail{
			To:          email,
			InviterName: act.email,
			Role:        role,
			LinkURL:     link,
			ExpiresAt:   expiresAt,
			// Mode travels so the message can be honest under `open`, where an
			// invitation is a convenience rather than a gate.
			RegistrationMode: mode,
			// The message says which account and as what. The name is the
			// roster's, the engine's own word about the account.
			AccountName: named.accountName,
			AccountRole: string(named.accountRole),
		}
		if auth.PlacesDecide() {
			mail.Role, mail.AccountRole, mail.Roles = "", string(auth.AccountMember), namesOfRoles(brings) // the words that people read
		}
		sendErr := s.SendInvitationEmail(ctx, mail)
		if sendErr != nil {
			// The sender's text may have the message in it, and with that the link.
			emailErr = strings.ReplaceAll(sendErr.Error(), plain, "...")
			if in.handover != nil {
				// Here nobody may have the link, and the message may be in there encoded.
				emailErr = "the email could not be sent"
			}
			detail["emailDelivered"] = false
			// The provider's own text, not a fixed token: an operator
			// diagnosing this needs to know whether Graph refused the
			// credential, refused the sender, or was simply unreachable, and a
			// token like "delivery_failed" collapses all three.
			detail["emailError"] = emailErr
			if s.Logger != nil {
				s.Logger.Warn("identity admin: invitation issued but its email could not be delivered",
					slog.String("invitationId", invitationID),
					slog.String("to", email),
					slog.String("error", emailErr))
			}
		} else {
			emailSent = true
			detail["emailDelivered"] = true
		}
	}

	// THE VERDICT GOES ON THE ROW, not only into the trail and this response
	// (memql#4587). Both of those are read at the moment of issue, by the
	// operator who is already looking; neither is visible to the one who comes
	// back a week later and asks why somebody never joined. `status: pending`
	// reads identically whether the invitee got the link or the panel was
	// closed and forgotten -- which is how memql#4583 went unnoticed until the
	// owner asked the colleague in person.
	//
	// BEST-EFFORT, and deliberately so: the invitation is already issued and
	// its link is already in `res`. Failing the whole operation because a
	// bookkeeping write did not land would throw away a working credential to
	// record that a working credential exists. The log line is the fallback,
	// which is exactly the state this field improves on rather than replaces.
	deliveryState := "not_attempted"
	switch {
	case emailErr != "":
		deliveryState = "failed"
	case emailSent:
		deliveryState = "sent"
	}
	letter := identity.InvitationLetter{ApprovalLink: identity.ApprovalLink{URL: link, For: email, Until: expiresAt},
		Invitation: invitationID, Role: string(named.accountRole)}
	if auth.PlacesDecide() {
		letter.Role, letter.Roles = string(auth.AccountMember), namesOfRoles(brings) // the words that people read
	}
	given := givenByEmail
	var leaveErr error
	if in.handover != nil && in.handover.approval == nil && s.SendInvitationEmail == nil && s.Letters != nil {
		detail["emailAttempted"] = true
		leaveErr = s.Letters.MailInvitation(ctx, letter)
		emailSent = leaveErr == nil
		detail["emailDelivered"] = emailSent
		if emailSent {
			deliveryState = "sent"
		}
	}
	if in.handover != nil && !emailSent {
		// The answer does not have the link, so somebody else has to. When nobody does, the
		// invitation is one that nobody can accept.
		switch {
		case in.handover.approval != nil:
			leaveErr = s.Approvals.LeaveApprovalLink(ctx, in.handover.approval, letter.ApprovalLink)
		case leaveErr == nil:
			leaveErr = errors.New("it was not emailed")
		}
		if leaveErr != nil {
			_, revokeErr := s.Engine.Execute(writeCtx, fmt.Sprintf(`mutation revokeUserInvitation(invitationId: %s)`, quote(invitationID)))
			detail["calledOff"] = revokeErr == nil
			return s.refuse(ctx, CodeFailedPrecondition, "user_invitation_issued", act, "", email, detail,
				identity.AuditOutcomeFailure, reasonNotDelivered, "identity admin: nobody got the link of the invitation, so it was called off: "+leaveErr.Error())
		}
		given, deliveryState = givenOnPage, givenOnPage
	}
	deliveryQ := fmt.Sprintf(
		`mutation recordUserInvitationDelivery(invitationId: %s, deliveryState: %s, deliveryError: %s)`,
		quote(invitationID), quote(deliveryState), quote(emailErr),
	)
	if _, err := s.Engine.Execute(writeCtx, deliveryQ); err != nil && s.Logger != nil {
		s.Logger.Warn("identity admin: invitation delivery verdict could not be recorded on the row",
			slog.String("invitationId", invitationID),
			slog.String("deliveryState", deliveryState),
			slog.String("error", err.Error()))
	}
	if given == givenOnPage && s.Letters != nil {
		// After the verdict above, which the sign-in node replaces when the letter has gone.
		if err := s.Letters.LeaveInvitationLetter(ctx, in.handover.approval, letter); err != nil && s.Logger != nil {
			s.Logger.Warn("identity admin: the invitation is on the page of its approval, and is not emailed",
				slog.String("invitationId", invitationID), slog.String("error", err.Error()))
		}
	}

	message := "Invitation issued. Copy the link now -- it is not shown again."
	if mode == string(identity.RegistrationModeOpen) {
		message = "Invitation issued. Note that this cluster allows open sign-up, " +
			"so this link is a convenience rather than a gate."
	}
	switch {
	case emailErr != "":
		// Said in the status line as well as on the structured fields, because
		// this is the sentence that stops an operator from walking away
		// believing the recipient has been told.
		message = "Invitation issued, but the email could not be delivered (" + emailErr +
			"). The invitation itself is valid -- copy the link and send it yourself."
	case emailSent:
		message = "Invitation issued and emailed to " + email +
			". The link is also shown here once, in case you need to send it yourself."
	}
	if in.handover != nil {
		message, detail["given"] = "Invitation issued.", given
	}

	res := s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_issued", act, "", email,
		detail, message, nil)
	if in.handover != nil {
		res.InvitationGiven = given
	} else {
		res.InvitationURL = link
	}
	res.InvitationID, res.InvitationExpiresAt, res.InvitationRoles = invitationID, expiresAt, brings
	res.RegistrationMode = mode
	res.InvitationEmailSent = emailSent
	res.InvitationEmailError = emailErr
	return res
}

// asAMember is an invitation where places decide: into the organization, as what everybody new
// is. The groups are left out, because it can name none but the organization's own.
func asAMember(in UserInvitation) UserInvitation {
	in.AccountId, in.GroupIds = primaryAccountID, nil
	in.Role = auth.ArrivalRole("")
	in.AccountRole = string(primaryAccountRole(in.Role))
	return in
}

// refuseClusterRole applies the cluster's own rules about the cluster role an
// invitation gives, and answers the refusal to return, audited, or false.
//
// An inviter cannot grant above their own role. Without this an admin could
// mint an owner invitation and hold the cluster through the account it
// creates -- privilege escalation with a delay and a paper trail that looks
// like an ordinary invitation.
//
// ONE RULE, SHARED WITH SetUserRole (memql#5166). The paragraph that
// stood in IssueUserInvitation restated the rank cap and the people-authority
// clause inline, correctly, while SetUserRole applied neither -- and a rule of
// this shape kept in two places does not stay in two agreeing places. The
// reasoning now lives in auth.MayAssignRole beside the rule.
//
// The invitee's current rung is EMPTY: there is no principal yet. That is also
// what selects the CAPABILITY the caller must hold -- create-on-admission or
// create-on-principal rather than update-on-principal -- so a developer keeps
// the invitations memql#4917 gave it.
//
// THE MEMBERSHIP A SCOPED ROLE NEEDS is the invitation's own: there is
// no principal to look up, and accepting makes the recipient a member of every
// group the invitation carries. So a scoped role is issuable exactly when one
// of those groups is an active group of its organization. While one of them
// cannot be read, that is what the inviter is told (groupReadFailed), and not
// that the recipient is no member.
//
// Two callers, one rule: IssueUserInvitation for a client account's
// scoped role, and decideAccountInvitation for the primary account, which asks
// it before the roster (account_role_invitation.go says why).
func (s *Service) refuseClusterRole(ctx context.Context, act actor, email, role string, groupIDs []string, detail map[string]any) (Result, bool) {
	if !auth.IsValidRole(auth.Role(role)) {
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_issued",
			act, "", email, detail, identity.AuditOutcomeFailure, "unknown_role",
			"identity admin: "+role+" is not a cluster role"), true
	}
	inviterSlug := auth.Role(strings.ToLower(strings.TrimSpace(string(act.role))))
	var unread error
	refusal := auth.MayAssignRole(
		auth.UserContext{ID: act.userID, Role: inviterSlug},
		auth.AssignOnInvitation,
		"", "", role,
		func(accountID string) (joins bool) {
			joins, unread = s.invitationJoinsAccount(ctx, groupIDs, accountID)
			return joins
		},
	)
	if unread != nil {
		return s.groupReadFailed(ctx, act, email, detail, unread), true
	}
	if refusal == auth.AssignAllowed {
		return Result{}, false
	}
	// `role_above_inviter` is KEPT for the two refusals that meant it before
	// this call site changed -- the rank cap and the people-authority clause.
	// An audit trail whose reason strings change meaning under a refactor is a
	// trail nobody can read backwards.
	reason := string(refusal)
	if refusal == auth.AssignAboveCaller || refusal == auth.AssignAuthorityBeyond {
		reason = "role_above_inviter"
	}
	return s.refuse(ctx, CodePermissionDenied, "user_invitation_issued",
		act, "", email, detail, identity.AuditOutcomeBlocked, reason,
		"identity admin: "+auth.AssignRefusalSentence(refusal, inviterSlug, role)), true
}

// groupReadFailed answers an invitation for which a group could not be read, or
// who manages a group's account (errGroupUnread, errManagersUnread). An engine
// failure rather than a refusal: nothing the caller did is wrong, so it is
// reported as a failure and not a block, and they are told to try again.
func (s *Service) groupReadFailed(ctx context.Context, act actor, email string, detail map[string]any, unread error) Result {
	return s.refuse(ctx, CodeUnavailable, "user_invitation_issued",
		act, "", email, detail, identity.AuditOutcomeFailure, "group_read_failed",
		"identity admin: "+unread.Error()+", so nobody was invited; try again")
}

// RevokeUserInvitation kills an unaccepted invitation before its TTL runs out.
//
// A SOFT cancel: the row stays, active goes false. It is audit history, and its
// tokenHash must remain taken -- revoking does not make the holder forget the
// token they were sent.
func (s *Service) RevokeUserInvitation(ctx context.Context, invitationID string) Result {
	invitationID = strings.TrimSpace(invitationID)
	detail := map[string]any{"invitationId": invitationID}

	act, refusal, allowed := s.authorizeAdmission(ctx, "revoking a user invitation", detail)
	if !allowed {
		return refusal
	}
	if invitationID == "" {
		return s.refuse(ctx, CodeInvalidArgument, "user_invitation_revoked",
			act, "", "", detail, identity.AuditOutcomeFailure, "missing_invitation_id",
			"identity admin: invitationId is required")
	}
	// AN OWNER INVITATION IS THE PRIMARY OWNER'S TO WITHDRAW: anybody else
	// withdrawing it would stop a replacement the primary owner may make at
	// any time. The decision also says whose
	// write the revoke is (ownerInvitationWithdrawal).
	writeCtx, refusal, refused := s.ownerInvitationWithdrawal(ctx, act, invitationID, detail)
	if refused {
		return refusal
	}

	q := fmt.Sprintf(`mutation revokeUserInvitation(invitationId: %s)`, quote(invitationID))
	_, err := s.Engine.Execute(writeCtx, q)
	return s.finish(ctx, identity.AuditCategoryAdmin, "user_invitation_revoked", act, "", "",
		detail, "Invitation revoked. The link stops working now.", err)
}

// registrationPolicy reads the mode and allowlist in force.
//
// A seam for the reason IdentityBaseURL is one: this Service is constructed on
// every node with an engine, and the config is not the same on all of them.
// Unset degrades to "open", which is the mode that adds no restriction -- a
// node that cannot read the policy must not invent one, and inventing
// invite_only here would refuse invitations on a cluster that never asked for
// that.
func (s *Service) registrationPolicy(ctx context.Context) (string, []string, error) {
	if s.RegistrationPolicy == nil {
		return string(identity.RegistrationModeOpen), nil, nil
	}
	mode, domains, err := s.RegistrationPolicy(ctx)
	mode = strings.TrimSpace(strings.ToLower(mode))
	if mode == "" {
		mode = string(identity.RegistrationModeOpen)
	}
	return mode, domains, err
}

func domainAllowed(email string, domains []string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return false
	}
	host := strings.ToLower(email[at+1:])
	for _, d := range domains {
		if strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(d, "@")), host) {
			return true
		}
	}
	return false
}

// invitationBaseURL resolves the public origin an invitation link points at.
//
// Shares enrolmentBaseURL's https requirement, and for the same reason: the
// link carries a plaintext bearer, so over http it would be readable by every
// hop and would sit in a proxy log afterwards. The check moves to the ARTIFACT
// -- refuse to mint unless the link would be https -- which is stronger than
// refusing to serve one after the fact.
func (s *Service) invitationBaseURL(ctx context.Context) (string, string) {
	base, err := s.enrolmentBaseURL(ctx)
	if err != "" {
		return "", strings.ReplaceAll(err, "enrolment link", "invitation link")
	}
	return base, ""
}

// invitationURL composes the link an invitation is mailed and handed over as.
// The parameter is `code`, as it is in the link that adds a passkey
// (enrolmentURL).
//
// /invitation is a page of the sign-in node, wherever an assistant may connect
// to the instance (web.On). There the person who has the link accepts it, and it
// goes on until they have a passkey (component/identity/invitation/page.go).
//
// An invitation to look after the instance, or to own an account, is not accepted
// there. The token in its link is what a sign-in letter for the invited address is
// asked for with (`invitationId` at POST /auth/magic-link). Completing such a
// letter spends the invitation (magiclink.Verifier.Finish), and nothing here
// completes one: Finish is called for the owner's claim alone
// (magiclink.OwnerClaim), which takes no letter of an invitation.
func invitationURL(base, plainToken string) string {
	return base + "/invitation?code=" + url.QueryEscape(plainToken)
}
