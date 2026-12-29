package adminops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// person_invitation_test.go -- a person invites somebody, and calls an invitation off,
// from an app or through their assistant. What the invitation may give is held by
// account_role_invitation_test.go: both ways run the same code. Here is who may ask,
// where the link goes, and that no answer and no audit row has it.

// approvalRows is the approval that a call runs with, and the link that was left.
type approvalRows struct {
	row      *identity.ApprovalRequestRow
	usedBy   int   // how many used it
	moved    bool  // another call uses it first
	readErr  error // it cannot be read
	noKey    error // the node has no key to seal a link with
	leaveErr error
	left     *identity.ApprovalLink
	leftWith string // the row it was left for

	letter    *identity.InvitationLetter // what the sign-in node is to email
	letterErr error
	mailed    *identity.InvitationLetter // what it emailed while the person waited
	mailErr   error
}

func (a *approvalRows) LookupApprovalRequestById(_ context.Context, id string) (*identity.ApprovalRequestRow, error) {
	if a.readErr != nil || a.row == nil || memqlengine.BareShortId(a.row.ID) != id {
		return nil, a.readErr
	}
	row := *a.row
	return &row, nil
}

func (a *approvalRows) UseApprovalRequest(_ context.Context, _ *identity.ApprovalRequestRow, _ time.Time) error {
	if a.moved {
		return identity.ErrApprovalRequestMoved
	}
	a.usedBy++
	return nil
}

func (a *approvalRows) CanLeaveApprovalLink() error { return a.noKey }

func (a *approvalRows) LeaveApprovalLink(_ context.Context, request *identity.ApprovalRequestRow, link identity.ApprovalLink) error {
	if a.leaveErr != nil {
		return a.leaveErr
	}
	a.left, a.leftWith = &link, request.ID
	return nil
}

func (a *approvalRows) LeaveInvitationLetter(_ context.Context, _ *identity.ApprovalRequestRow, letter identity.InvitationLetter) error {
	if a.letterErr != nil {
		return a.letterErr
	}
	a.letter = &letter
	return nil
}

func (a *approvalRows) MailInvitation(_ context.Context, letter identity.InvitationLetter) error {
	a.mailed = &letter
	return a.mailErr
}

// addresses is who has an address on the instance already.
type addresses struct {
	holder *identity.UserRow
	err    error
	asked  []string
}

func (a *addresses) HolderOfAddress(_ context.Context, email string) (*identity.UserRow, error) {
	a.asked = append(a.asked, email)
	return a.holder, a.err
}

// approvedFor is an approval that was taken, whose person read these words.
func approvedFor(says string) *identity.ApprovalRequestRow {
	return &identity.ApprovalRequestRow{
		ID: "v1:identity:approvalRequest:q1", Says: says, Assistant: "An assistant",
		UserId: "caller", SessionId: "s1", Account: "self",
		State: identity.ApprovalTaken, ReaderHash: identity.HashSessionToken("x"), ExpiresAt: time.Now().Add(time.Minute),
	}
}

// throughAssistant is a call of the caller's assistant, which works in an account, with
// this approval.
func throughAssistant(role auth.Role, account, approval string) context.Context {
	return auth.ContextWithAssistantSession(ctxAs(role), auth.AssistantCaller{
		UserID: "caller", SessionID: "s1", Label: "An assistant", Account: account, Approval: approval})
}

// inTheirSession is a call of the caller from their own signed-in session.
func inTheirSession(role auth.Role) context.Context {
	return auth.ContextWithClaims(ctxAs(role), map[string]any{"sub": "v1:identity:user:caller"})
}

// invitingNode is the service with an approval on it, and no email.
func invitingNode(t *testing.T, eng *rosterEngine, says string) (*Service, *approvalRows, *capturingAudit) {
	t.Helper()
	svc, audit, _ := newAccountRoleService(t, eng)
	rows := &approvalRows{row: approvedFor(says)}
	svc.SendInvitationEmail, svc.Approvals, svc.Letters, svc.Holders, svc.InvitationPage = nil, rows, rows, &addresses{}, true
	return svc, rows, audit
}

const inviteKit = `Invite kit@example.test to "Primary" as a member.`

// inviteKitAs is what a person approves who invites them at another role.
func inviteKitAs(role string) string {
	return strings.Replace(inviteKit, "member", role, 1)
}

var kit = PersonInvitation{Email: "Kit@Example.test", Role: "member", AccountId: "self"}

// codeOf is the one-use code in a link.
func codeOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	require.NoError(t, err)
	require.NotEmpty(t, u.Query().Get("code"))
	return u.Query().Get("code")
}

// requireNowhere: neither the answer, nor the audit trail, nor a statement the engine
// got has the code.
func requireNowhere(t *testing.T, code string, res Result, audit *capturingAudit, eng *rosterEngine) {
	t.Helper()
	require.NotEmpty(t, code)
	told, err := json.Marshal([]any{res, audit.events, eng.queries})
	require.NoError(t, err)
	require.NotContains(t, string(told), code)
}

// THE LINK GOES TO THE PERSON WHO APPROVED, ON THE PAGE WHERE THEY DID, and nowhere else.
// The assistant is told which invitation it is, until when it works, and where the link
// is.
func TestAnAssistantInvitesAndThePersonGetsTheLink(t *testing.T) {
	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, rows, audit := invitingNode(t, eng, inviteKit)

	res := svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit)

	minted := requireMinted(t, res, eng, `email: "kit@example.test"`, `role: "user"`, `accountId: "self"`, `accountRole: "member"`)
	require.Equal(t, "page", res.InvitationGiven)
	require.Equal(t, callArg(minted, "invitationId"), res.InvitationID)
	require.Equal(t, callArg(minted, "expiresAt"), res.InvitationExpiresAt.Format(time.RFC3339))
	require.Empty(t, res.InvitationURL)

	require.Equal(t, 1, rows.usedBy)
	require.Equal(t, "v1:identity:approvalRequest:q1", rows.leftWith)
	require.Equal(t, "kit@example.test", rows.left.For)
	require.Equal(t, res.InvitationExpiresAt, rows.left.Until)
	require.True(t, strings.HasPrefix(rows.left.URL, "https://identity.example.test/invitation?code="), rows.left.URL)
	require.True(t, eng.ran(`mutation recordUserInvitationDelivery(invitationId: "`+res.InvitationID+`", deliveryState: "page"`), "%v", eng.queries)

	requireNowhere(t, codeOf(t, rows.left.URL), res, audit, eng)
	event := lastInvitationEvent(t, audit)
	require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
	require.Equal(t, "page", event.Detail["given"])
	require.Equal(t, "An assistant", event.Detail["assistant"])
	require.Equal(t, "q1", event.Detail["approvalId"])
	require.Equal(t, []string{"invitation", res.InvitationID, "kit@example.test"}, []string{event.TargetType, event.TargetId, event.TargetEmail})
}

// Where the instance sends email, the invitee has the link already, and none waits on the
// page. It is so for an assistant's person and for one in their own session.
func TestAnInvitationThatWasEmailedLeavesNoLink(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"through an assistant": throughAssistant(auth.RoleOwner, "self", "q1"),
		"in their own session": inTheirSession(auth.RoleOwner),
	} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
			svc, rows, audit := invitingNode(t, eng, inviteKit)
			var sent []InvitationEmail
			svc.SendInvitationEmail = func(_ context.Context, in InvitationEmail) error { sent = append(sent, in); return nil }

			res := svc.InvitePerson(ctx, kit)

			requireMinted(t, res, eng)
			require.Equal(t, "email", res.InvitationGiven)
			require.Len(t, sent, 1)
			require.Nil(t, rows.left)
			require.Empty(t, res.InvitationURL)
			require.True(t, eng.ran(`mutation recordUserInvitationDelivery(invitationId: "`+res.InvitationID+`", deliveryState: "sent"`))
			requireNowhere(t, codeOf(t, sent[0].LinkURL), res, audit, eng)
		})
	}
}

// A PERSON IN THEIR OWN SESSION INVITES FROM A NODE THAT SENDS NO EMAIL. The sign-in node
// sends it while they wait, and the answer is what became of it. When it did not go, nobody
// has the link: the invitation is called off, also for a person who has not waited.
func TestAPersonsOwnInvitationIsEmailedByTheSignInNode(t *testing.T) {
	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, rows, audit := invitingNode(t, eng, "")
	require.True(t, svc.CheckInvitation(inTheirSession(auth.RoleOwner), kit).OK)
	require.Nil(t, rows.mailed, "a question sends nothing")

	res := svc.InvitePerson(inTheirSession(auth.RoleOwner), kit)

	requireMinted(t, res, eng)
	require.Equal(t, "email", res.InvitationGiven)
	require.True(t, res.InvitationEmailSent)
	require.Empty(t, res.InvitationURL)
	require.NotNil(t, rows.mailed)
	require.Equal(t, []string{"kit@example.test", "member", res.InvitationID}, []string{rows.mailed.For, rows.mailed.Role, rows.mailed.Invitation})
	require.Equal(t, res.InvitationExpiresAt, rows.mailed.Until)
	require.Nil(t, rows.left)
	require.Nil(t, rows.letter)
	require.Equal(t, true, lastInvitationEvent(t, audit).Detail["emailDelivered"])
	requireNowhere(t, codeOf(t, rows.mailed.URL), res, audit, eng)

	eng.queries, rows.mailErr = nil, errors.New("no sign-in node sends email")
	res = svc.InvitePerson(inTheirSession(auth.RoleOwner), kit)
	require.False(t, res.OK)
	require.Equal(t, "invitation_not_delivered", res.Reason)
	require.True(t, eng.ran(`mutation revokeUserInvitation(invitationId: "`+callArg(eng.minted(), "invitationId")+`")`), "%v", eng.queries)
	requireNowhere(t, codeOf(t, rows.mailed.URL), res, audit, eng)
}

// Email that does not go out leaves the link on the page. With no page either, nobody
// would have it, so the invitation is called off and the caller is told that it was not
// given. What the sender says of its failure may have the message in it, and with that
// the link: nobody is told that part.
func TestAnInvitationThatReachedNobodyIsCalledOff(t *testing.T) {
	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, rows, audit := invitingNode(t, eng, inviteKit)
	link := ""
	svc.SendInvitationEmail = func(_ context.Context, in InvitationEmail) error {
		link = in.LinkURL
		return fmt.Errorf("refused: %s, as it was sent: %s", in.LinkURL, base64.StdEncoding.EncodeToString([]byte(in.LinkURL)))
	}
	res := svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit)
	requireMinted(t, res, eng)
	require.Equal(t, "page", res.InvitationGiven)
	require.Equal(t, link, rows.left.URL)
	requireNowhere(t, codeOf(t, link), res, audit, eng)
	requireNowhere(t, base64.StdEncoding.EncodeToString([]byte(link)), res, audit, eng)

	for name, ctx := range map[string]context.Context{
		"through an assistant": throughAssistant(auth.RoleOwner, "self", "q1"),
		"in their own session": inTheirSession(auth.RoleOwner),
	} {
		eng.queries, rows.left, rows.leaveErr = nil, nil, errors.New("the row was not written")
		res := svc.InvitePerson(ctx, kit)
		require.False(t, res.OK, name)
		require.Equal(t, "invitation_not_delivered", res.Reason, name)
		require.Equal(t, int32(CodeFailedPrecondition), res.Code, name)
		id := callArg(eng.minted(), "invitationId")
		require.NotEmpty(t, id, name)
		require.True(t, eng.ran(`mutation revokeUserInvitation(invitationId: "`+id+`")`), "%s: %v", name, eng.queries)
		requireNowhere(t, codeOf(t, link), res, audit, eng)
		require.Equal(t, identity.AuditOutcomeFailure, lastInvitationEvent(t, audit).Outcome, name)
	}
}

// WHO MAY ASK AT ALL is decided before anything is written, and before the account is
// asked about: an assistant's person with the approval that they gave for this very
// invitation, and a person in their own session where there is email.
func TestWhoCannotInviteGetsNothingWritten(t *testing.T) {
	yesterday := time.Now().Add(-24 * time.Hour)
	assistant := func(approval string) context.Context { return throughAssistant(auth.RoleOwner, "self", approval) }
	for name, c := range map[string]struct {
		ctx    context.Context
		in     PersonInvitation
		row    func(*identity.ApprovalRequestRow)
		rows   func(*approvalRows)
		code   int32
		reason string
	}{
		"an assistant without an approval": {ctx: assistant(""), code: CodePermissionDenied, reason: "approval_required"},
		"an approval that is not there":    {ctx: assistant("q2"), code: CodeFailedPrecondition, reason: "approval_ended"},
		"one that was not taken":           {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.State = identity.ApprovalGiven }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one of long ago":                  {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.ExpiresAt = yesterday }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one that was used":                {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.UsedAt = yesterday }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one that another call uses":       {ctx: assistant("q1"), rows: func(a *approvalRows) { a.moved = true }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one no browser can read for":      {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.ReaderHash = "" }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"another person's":                 {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.UserId = "somebody" }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"another connection's":             {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.SessionId = "s2" }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one of another account":           {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Account = "acme" }, code: CodeFailedPrecondition, reason: "approval_ended"},
		"one for somebody else":            {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Says = "Archive the group Kitchen." }, code: CodePermissionDenied, reason: "approval_for_another"},
		"one for an address that ends so":  {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Says = "Invite notkit@example.test." }, code: CodePermissionDenied, reason: "approval_for_another"},
		"one with another role":            {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Says = "Invite kit@example.test as a viewer." }, code: CodePermissionDenied, reason: "approval_for_another"},
		"one to call off":                  {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Says = "Call off the invitation of kit@example.test." }, code: CodePermissionDenied, reason: "approval_for_another"},
		"one with an apostrophe before it": {ctx: assistant("q1"), row: func(r *identity.ApprovalRequestRow) { r.Says = "Invite 'kit@example.test as a member." }, code: CodePermissionDenied, reason: "approval_for_another"},
		"an account the assistant is not in": {ctx: assistant("q1"), in: PersonInvitation{Email: "kit@example.test", Role: "member", AccountId: "acme"},
			code: CodePermissionDenied, reason: "connection_in_another_account"},
		"that account by its group": {ctx: assistant("q1"), in: PersonInvitation{Email: "kit@example.test", Role: "member", GroupId: "acct-acme"},
			code: CodePermissionDenied, reason: "connection_in_another_account"},
		"a node with no key":                         {ctx: assistant("q1"), rows: func(a *approvalRows) { a.noKey = errors.New("no key") }, code: CodeFailedPrecondition, reason: "invitation_delivery_unavailable"},
		"their own session, and no key to seal with": {ctx: inTheirSession(auth.RoleOwner), rows: func(a *approvalRows) { a.noKey = errors.New("no key") }, code: CodeFailedPrecondition, reason: "invitation_delivery_unavailable"},
		"no session":                                 {ctx: ctxAs(auth.RoleOwner), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
		"a token of their own":                       {ctx: auth.ContextWithClaims(ctxAs(auth.RoleOwner), map[string]any{"sub": "v1:identity:user:caller", "pat_id": "p1"}), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
		"a program":                                  {ctx: auth.ContextWithClaims(ctxAs(auth.RoleOwner), map[string]any{"sub": "v1:identity:user:caller", "class": auth.ForwardedClassAppSession}), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
		"a role test":                                {ctx: auth.ContextWithClaims(ctxAs(auth.RoleOwner), map[string]any{"sub": "v1:identity:user:caller", "class": auth.RoleTestClass}), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
		"nobody":                                     {ctx: context.Background(), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
	} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
			svc, rows, audit := invitingNode(t, eng, inviteKit)
			if c.row != nil {
				c.row(rows.row)
			}
			if c.rows != nil {
				c.rows(rows)
			}
			if reflect.ValueOf(c.in).IsZero() {
				c.in = kit
			}
			res := svc.InvitePerson(c.ctx, c.in)
			requireRefused(t, res, eng, audit, c.code, c.reason, "")
			require.Equal(t, c.reason, res.Reason)
			require.Nil(t, rows.left)
			require.Zero(t, rows.usedBy, "the approval was used up for nothing")
			require.False(t, eng.ran("mutation "), "%v", eng.queries)
		})
	}

	// An instance without the page that the link opens makes no link that leads nowhere.
	for _, ctx := range []context.Context{assistant("q1"), inTheirSession(auth.RoleOwner)} {
		eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
		svc, rows, audit := invitingNode(t, eng, inviteKit)
		svc.InvitationPage, svc.SendInvitationEmail = false, func(context.Context, InvitationEmail) error { return nil }
		res := svc.InvitePerson(ctx, kit)
		requireRefused(t, res, eng, audit, CodeFailedPrecondition, "invitation_page_missing", "")
		require.Equal(t, "invitation_page_missing", res.Reason)
		require.Zero(t, rows.usedBy)
	}

	// What cannot be read is no refusal, and nothing is written either.
	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, rows, _ := invitingNode(t, eng, inviteKit)
	rows.readErr = errors.New("the read failed")
	res := svc.InvitePerson(assistant("q1"), kit)
	require.Equal(t, int32(CodeInternal), res.Code)
	require.Empty(t, res.Reason)
	require.Empty(t, eng.queries)

	for name, unread := range unreadAccount {
		for _, asks := range []func(*Service, context.Context, PersonInvitation) Result{(*Service).InvitePerson, (*Service).CheckInvitation} {
			eng = &rosterEngine{rosterErr: unread, groups: accountRoleGroups()}
			svc, rows, _ = invitingNode(t, eng, inviteKit)
			res = asks(svc, assistant("q1"), kit)
			require.Equal(t, []any{int32(CodeUnavailable), "account_access_unavailable"}, []any{res.Code, res.Reason}, "%s: %s", name, res.ErrorMessage)
			require.Zero(t, rows.usedBy)
			require.Empty(t, eng.minted())
		}
	}
}

// The rules are the ones of the other way to invite, but that no link lets anybody in to
// look after the instance, and each refusal says which it was. An approval is not used up
// by one.
func TestAPersonInvitesByTheRulesOfTheOtherWay(t *testing.T) {
	for name, c := range map[string]struct {
		role   auth.Role
		in     PersonInvitation
		roster map[string]any
		policy string
		noRow  bool
		reason string
	}{
		"a role that no link gives, as high as their own":  {role: auth.RoleAdmin, roster: selfRoster("admin"), in: PersonInvitation{Role: "admin", AccountId: "self"}, reason: "role_not_by_link"},
		"whoever may invite nobody":                        {role: "user", roster: selfRoster("member"), in: PersonInvitation{Role: "viewer", AccountId: "self"}, reason: "role_cannot_admit"},
		"a role as high as theirs in the client's account": {role: "viewer", roster: acmeRoster("admin", false, false), in: PersonInvitation{Role: "admin", AccountId: "acme"}, reason: "account_invitation_role_refused"},
		"a group of another account":                       {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Role: "member", AccountId: "self", GroupId: "acme-reviewers"}, reason: "invitation_group_other_account"},
		"a group that is not there":                        {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Role: "member", AccountId: "self", GroupId: "none"}, reason: "group_not_found"},
		"no account":                                       {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Role: "member"}, reason: "account_required"},
		"an address that is let in nowhere":                {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Role: "member", AccountId: "self"}, policy: "elsewhere.test", reason: "domain_not_allowed"},
		"an owner":                                         {role: auth.RoleOwner, roster: acmeRoster("", true, false), in: PersonInvitation{Role: "owner", AccountId: "acme"}, reason: "account_role_invalid"},
		"a role of the cluster":                            {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Role: "user", AccountId: "self"}, reason: "account_role_invalid"},
		"no role":                                          {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{AccountId: "self"}, reason: "account_role_invalid"},
		"no address":                                       {role: auth.RoleOwner, roster: selfRoster("owner"), in: PersonInvitation{Email: " ", Role: "member", AccountId: "self"}, reason: "missing_email"},
	} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: c.roster, groups: accountRoleGroups()}
			svc, rows, audit := invitingNode(t, eng, inviteKitAs(c.in.Role))
			if c.policy != "" {
				svc.RegistrationPolicy = func(context.Context) (string, []string, error) { return "domain_restricted", []string{c.policy}, nil }
			}
			account := memqlengine.BareShortId(c.in.AccountId)
			if account == "" {
				account = "self"
			}
			rows.row.Account = account
			if c.in.Email == "" {
				c.in.Email = "kit@example.test"
			}
			res := svc.InvitePerson(throughAssistant(c.role, account, "q1"), c.in)
			require.Equal(t, c.reason, res.Reason, res.ErrorMessage)
			requireRefused(t, res, eng, audit, res.Code, c.reason, "")
			require.Zero(t, rows.usedBy)
			require.Contains(t, []int32{CodeInvalidArgument, CodePermissionDenied, CodeFailedPrecondition}, res.Code, "the door tells no other code")

			// Asked before anybody approved, it is refused for the same, and leaves nothing.
			audit.events, eng.queries = nil, nil
			checked := svc.CheckInvitation(throughAssistant(c.role, account, ""), c.in)
			require.Equal(t, []any{res.Code, res.Reason, res.ErrorMessage}, []any{checked.Code, checked.Reason, checked.ErrorMessage})
			require.Empty(t, checked.AuditEventId)
			require.Empty(t, audit.events)
			require.False(t, eng.ran("mutation "), "%v", eng.queries)
		})
	}
}

// AN APP ASKS BEFORE ITS PERSON TOUCHES ANYTHING whether an invitation would be made. Nothing
// is made by that, whoever asks: no row, no entry on the trail, no email, and no approval is
// used.
func TestAskingWhetherAnInvitationIsPossibleMakesNothing(t *testing.T) {
	for name, c := range map[string]struct {
		ctx    context.Context
		change func(*Service, *approvalRows)
		code   int32
		reason string
	}{
		"through an assistant":       {ctx: throughAssistant(auth.RoleOwner, "self", "")},
		"with an approval":           {ctx: throughAssistant(auth.RoleOwner, "self", "q1")},
		"in their own session":       {ctx: inTheirSession(auth.RoleOwner)},
		"with nothing to approve by": {ctx: throughAssistant(auth.RoleOwner, "self", ""), change: func(s *Service, _ *approvalRows) { s.Approvals = nil }, code: CodeInternal},
		"in another account":         {ctx: throughAssistant(auth.RoleOwner, "acme", ""), code: CodePermissionDenied, reason: "connection_in_another_account"},
		"with no session":            {ctx: ctxAs(auth.RoleOwner), code: CodePermissionDenied, reason: auth.PersonSessionRequired},
		"with no page":               {ctx: throughAssistant(auth.RoleOwner, "self", ""), change: func(s *Service, _ *approvalRows) { s.InvitationPage = false }, code: CodeFailedPrecondition, reason: "invitation_page_missing"},
		"with no key":                {ctx: throughAssistant(auth.RoleOwner, "self", ""), change: func(_ *Service, a *approvalRows) { a.noKey = errors.New("no key") }, code: CodeFailedPrecondition, reason: "invitation_delivery_unavailable"},
		"with no email":              {ctx: inTheirSession(auth.RoleOwner), change: func(s *Service, _ *approvalRows) { s.SendInvitationEmail, s.Letters = nil, nil }, code: CodeFailedPrecondition, reason: "invitation_delivery_unavailable"},
		"with no address to link to": {ctx: throughAssistant(auth.RoleOwner, "self", ""), change: func(s *Service, _ *approvalRows) { s.IdentityBaseURL = func(context.Context) string { return "" } }, code: CodeInvalidArgument, reason: "identity_base_url_unusable"},
	} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
			svc, rows, audit := invitingNode(t, eng, inviteKit)
			svc.SendInvitationEmail = func(context.Context, InvitationEmail) error { t.Error("it was sent"); return nil }
			if c.change != nil {
				c.change(svc, rows)
			}
			res := svc.CheckInvitation(c.ctx, kit)
			require.Equal(t, c.code == 0, res.OK, res.ErrorMessage)
			require.Equal(t, []any{c.code, c.reason}, []any{res.Code, res.Reason})
			require.Empty(t, res.InvitationID+res.InvitationURL+res.InvitationGiven+res.AuditEventId)
			require.Empty(t, audit.events)
			require.False(t, eng.ran("mutation "), "%v", eng.queries)
			require.Zero(t, rows.usedBy)
			require.Nil(t, rows.left)
		})
	}
}

// WHOEVER CAME BY AN INVITATION'S LINK THEMSELVES INVITES NOBODY until they have shown their
// address. They are told it before anything is approved, no approval is used up by it, and
// nothing is said of the address, though somebody has it. Where that cannot be read, nobody is
// invited either, and they are told to try again.
func TestNobodyInvitesBeforeTheyHaveShownTheirAddress(t *testing.T) {
	ways := map[string]context.Context{"through an assistant": throughAssistant(auth.RoleOwner, "self", "q1"), "in their own session": inTheirSession(auth.RoleOwner)}
	for name, ctx := range ways {
		for asks, how := range map[string]func(*Service, context.Context, PersonInvitation) Result{"asks": (*Service).CheckInvitation, "invites": (*Service).InvitePerson} {
			t.Run(name+" "+asks, func(t *testing.T) {
				node := func(caller map[string]any, err error) (*rosterEngine, *approvalRows, Result) {
					eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups(), caller: caller, callerErr: err}
					svc, rows, _ := invitingNode(t, eng, inviteKit)
					svc.SendInvitationEmail = func(context.Context, InvitationEmail) error { return nil }
					return eng, rows, how(svc, ctx, kit)
				}
				nothing := func(eng *rosterEngine, rows *approvalRows, res Result, code int32, reason string) {
					t.Helper()
					require.Equal(t, []any{false, code, reason}, []any{res.OK, res.Code, res.Reason}, res.ErrorMessage)
					require.False(t, eng.ran("mutation "), "%v", eng.queries)
					require.Zero(t, rows.usedBy, "the approval was used up for nothing")
				}

				eng, rows, res := node(map[string]any{"letInBy": "an-invitation"}, nil)
				nothing(eng, rows, res, CodeFailedPrecondition, "address_not_shown")
				eng, rows, res = node(nil, errors.New("the read failed"))
				nothing(eng, rows, res, CodeUnavailable, "account_access_unavailable")
				require.Contains(t, res.ErrorMessage, "try again")

				for _, caller := range []map[string]any{{"letInBy": "an-invitation", "addressShownAt": "2026-12-24T10:00:00Z"}, {"displayName": "Ana"}} {
					_, _, res = node(caller, nil)
					require.True(t, res.OK, res.ErrorMessage)
				}
			})
		}
	}

	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups(), caller: map[string]any{"letInBy": "an-invitation"}}
	svc, _, _ := invitingNode(t, eng, inviteKit)
	svc.Holders = &addresses{holder: &identity.UserRow{ID: "somebody", Active: true}}
	require.Equal(t, "address_not_shown", svc.InvitePerson(ways["through an assistant"], kit).Reason)
	require.Empty(t, svc.Holders.(*addresses).asked, "whether somebody has the address was looked up")
}

// WHOEVER HAS THE ADDRESS ALREADY CAN ACCEPT NOTHING, so they are not invited. The managers of
// the instance's own account, who see everybody, are told why, also before the touch. A
// client's manager must not learn who else is on the instance: one refusal for all of it,
// after a touch alone, and the reason is on the audit trail, which the owner of the instance
// reads. Asked before the touch, nothing is even looked up for them.
func TestWhoeverIsOnTheInstanceIsNotInvited(t *testing.T) {
	active := &identity.UserRow{ID: "v1:identity:user:u1", PrimaryEmail: "kit@example.test", Active: true}
	suspended := &identity.UserRow{ID: "v1:identity:user:u2", PrimaryEmail: "kit@example.test", SuspendedAt: "2026-01-01T00:00:00Z"}
	invites := func(t *testing.T, account string, there *addresses) (res, checked Result, trail string) {
		t.Helper()
		role, roster := auth.RoleOwner, selfRoster("owner")
		if account != "self" {
			role, roster = "viewer", acmeRoster("admin", false, false)
		}
		eng := &rosterEngine{roster: roster, groups: accountRoleGroups()}
		svc, rows, audit := invitingNode(t, eng, inviteKit)
		rows.row.Account, svc.Holders = account, there
		in := PersonInvitation{Email: "Kit@example.test", Role: "member", AccountId: account}
		checked = svc.CheckInvitation(throughAssistant(role, account, ""), in)
		require.Empty(t, audit.events)
		if account != "self" {
			require.Empty(t, there.asked, "a client's manager can tell by the time it takes")
		}
		res = svc.InvitePerson(throughAssistant(role, account, "q1"), in)
		require.False(t, res.OK)
		require.Empty(t, eng.minted())
		require.False(t, eng.ran("mutation "), "%v", eng.queries)
		if account == "self" {
			require.Zero(t, rows.usedBy, "the approval was used up for nothing")
		} else {
			require.Equal(t, 1, rows.usedBy, "one touch asks about any number of addresses")
		}
		require.Contains(t, there.asked, "kit@example.test")
		require.Len(t, audit.events, 1)
		return res, checked, audit.events[0].FailureReason
	}
	for reason, holder := range map[string]*identity.UserRow{"address_in_use": active, "account_suspended": suspended} {
		res, checked, trail := invites(t, "self", &addresses{holder: holder})
		require.Equal(t, []any{int32(CodeFailedPrecondition), reason}, []any{res.Code, res.Reason})
		require.Equal(t, []any{res.Code, res.Reason, res.ErrorMessage}, []any{checked.Code, checked.Reason, checked.ErrorMessage})
		require.Equal(t, reason, trail)
	}
	told := map[string]bool{}
	for reason, holder := range map[string]*identity.UserRow{"address_in_use": active, "account_suspended": suspended} {
		res, checked, trail := invites(t, "acme", &addresses{holder: holder})
		require.Equal(t, []any{int32(CodeFailedPrecondition), "address_not_possible"}, []any{res.Code, res.Reason})
		require.True(t, checked.OK, checked.ErrorMessage)
		require.Equal(t, reason, trail)
		told[res.ErrorMessage] = true
	}
	require.Len(t, told, 1, "%v", told)

	// An approval that another call has used already asks about nobody.
	there := &addresses{holder: active}
	eng := &rosterEngine{roster: acmeRoster("admin", false, false), groups: accountRoleGroups()}
	svc, rows, _ := invitingNode(t, eng, inviteKit)
	rows.row.Account, rows.moved, svc.Holders = "acme", true, there
	res := svc.InvitePerson(throughAssistant("viewer", "acme", "q1"), PersonInvitation{Email: "kit@example.test", Role: "member", AccountId: "acme"})
	require.Equal(t, "approval_ended", res.Reason)
	require.Empty(t, there.asked)

	eng = &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, _, _ = invitingNode(t, eng, inviteKit)
	svc.Holders = nil
	require.Equal(t, int32(CodeInternal), svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit).Code, "a node that cannot ask")

	// Who has it cannot be read: that is no refusal, and nobody is invited.
	for _, account := range []string{"self", "acme"} {
		res, _, _ := invites(t, account, &addresses{err: errors.New("the read failed")})
		require.Equal(t, []any{int32(CodeInternal), ""}, []any{res.Code, res.Reason})
	}
}

// An address is one that a person can compare with the one that they were asked about,
// and is one address.
func TestAnInvitedAddressIsPlain(t *testing.T) {
	for _, address := range []string{
		"kit", "kit@", "@example.test", "Kit <kit@example.test>", "kit@example.test, ana@example.test", "kit@example.test\nana@example.test",
		"kit @example.test", "k\u200bit@example.test", "k\u0456t@example.test", "kit@ex\u0430mple.test", `"kit"@example.test`, "\u202ekit@example.test",
		strings.Repeat("a", 250) + "@example.test", "kit@example.test\x00",
	} {
		eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
		svc, rows, audit := invitingNode(t, eng, "Invite "+address)
		res := svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), PersonInvitation{Email: address, Role: "member", AccountId: "self"})
		require.Equal(t, "malformed_email", res.Reason, "%q", address)
		requireRefused(t, res, eng, audit, CodeInvalidArgument, "malformed_email", "")
		require.Zero(t, rows.usedBy)
	}
	for _, says := range []string{
		"Invite as a member kit@example.test.", `Invite "KIT@example.test" to "Primary" as a "Member".`, "Invite Kit (kit@example.test), as a member",
		"Invite 'kit@example.test' as a member", "kit@example.test member",
	} {
		eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
		svc, _, _ := invitingNode(t, eng, says)
		requireMinted(t, svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit), eng)
	}
	eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
	svc, rows, _ := invitingNode(t, eng, "Invite somebody")
	rows.row.Details = []string{"Role: member", "Address: kit@example.test"}
	requireMinted(t, svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit), eng)
}

// A role in an account is what the person chose. On the primary account it is the role of
// the cluster that means it, and on a client's it is that and no role of the cluster.
func TestAnInvitedPersonGetsTheRoleOfTheAccount(t *testing.T) {
	for _, role := range []string{"developer", "admin", "member", "viewer"} {
		onPrimary, known := clusterRoleFor(auth.AccountRole(role))
		require.True(t, known, role)
		require.Equal(t, auth.AccountRole(role), primaryAccountRole(onPrimary))

		eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
		svc, rows, audit := invitingNode(t, eng, inviteKitAs(role))
		res := svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), PersonInvitation{Email: "kit@example.test", Role: role, AccountId: "self"})
		if auth.LinkMayGive(true, auth.AccountRole(role)) {
			requireMinted(t, res, eng, `role: "`+onPrimary+`"`, `accountRole: "`+role+`"`)
		} else { // the page takes no such invitation, so none is made
			requireRefused(t, res, eng, audit, CodeInvalidArgument, "role_not_by_link", "")
			require.Equal(t, "role_not_by_link", res.Reason)
			require.Zero(t, rows.usedBy, "the approval was used up for nothing")
		}

		eng = &rosterEngine{roster: acmeRoster("owner", false, false), groups: accountRoleGroups()}
		svc, rows, _ = invitingNode(t, eng, inviteKitAs(role))
		rows.row.Account = "acme"
		res = svc.InvitePerson(throughAssistant("viewer", "acme", "q1"),
			PersonInvitation{Email: "kit@example.test", Role: role, AccountId: "v1:accounts:account:acme", GroupId: "acme-reviewers"})
		requireMinted(t, res, eng, `role: "viewer"`, `groupIds: ["acme-reviewers", "acct-acme"], accountId: "acme", accountRole: "`+role+`"`)
	}
	_, known := clusterRoleFor(auth.AccountOwner)
	require.False(t, known)
}

// openInvitation is an invitation as its row has it.
func openInvitation(changes map[string]any) map[string]any {
	row := map[string]any{"id": "v1:identity:invitation:i1", "kind": "user", "active": true, "status": "pending", "inviteeEmail": "kit@example.test",
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "accountId": "self", "accountRole": "admin", "inviteeRole": "admin"}
	for key, value := range changes {
		row[key] = value
	}
	return row
}

// listing is a roster that lists the invitation, as an account's managers see theirs.
func listing(roster map[string]any) map[string]any {
	roster["invitations"], roster["revision"] = []any{map[string]any{"id": "i1"}}, "r1"
	return roster
}

// WHOEVER MAY WITHDRAW AN INVITATION TODAY MAY CALL IT OFF, through their assistant and in
// their own session: whoever may admit people, as the invitations are withdrawn in the
// administrators' list, and a client's own managers, as in the account's. It needs no
// approval, because it lets nobody in.
func TestAnInvitationIsCalledOffByWhoeverMayWithdrawIt(t *testing.T) {
	for name, c := range map[string]struct {
		ctx    context.Context
		row    map[string]any
		roster map[string]any
		runs   string
	}{
		"an admin's assistant": {ctx: throughAssistant(auth.RoleAdmin, "self", ""), row: openInvitation(nil), roster: selfRoster("admin"),
			runs: `mutation revokeUserInvitation(invitationId: "i1")`},
		"an admin": {ctx: inTheirSession(auth.RoleAdmin), row: openInvitation(nil), roster: selfRoster("admin"),
			runs: `mutation revokeUserInvitation(invitationId: "i1")`},
		"a client's manager through their assistant": {ctx: throughAssistant("viewer", "acme", ""), row: openInvitation(map[string]any{"accountId": "acme", "inviteeRole": "viewer"}),
			roster: listing(acmeRoster("admin", false, false)),
			runs:   `builtin accountAccessUpdate(accountId: "acme", revision: "r1", operation: "revokeInvitation", invitationId: "i1")`},
		"a client's manager": {ctx: inTheirSession("viewer"), row: openInvitation(map[string]any{"accountId": "acme", "inviteeRole": "viewer"}),
			roster: listing(acmeRoster("admin", false, false)),
			runs:   `builtin accountAccessUpdate(accountId: "acme", revision: "r1", operation: "revokeInvitation", invitationId: "i1")`},
		"the owner of the cluster, an owner's": {ctx: inTheirSession(auth.RoleOwner), row: openInvitation(map[string]any{"accountId": "acme", "accountRole": "owner"}),
			roster: acmeRoster("", true, true), runs: `mutation revokeUserInvitation(invitationId: "i1")`},
	} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: c.roster, invitation: c.row, clientAnswers: clientAnswers{accountsNotManaged: map[string]bool{"acme": true}}}
			svc, audit, _ := newAccountRoleService(t, eng)
			res := svc.CallOffInvitation(c.ctx, "v1:identity:invitation:i1")
			require.True(t, res.OK, res.ErrorMessage)
			require.True(t, eng.ran(c.runs), "%v", eng.queries)
			require.Len(t, audit.events, 1)
			require.Equal(t, "user_invitation_revoked", audit.events[0].Action)
			require.Equal(t, identity.AuditOutcomeSuccess, audit.events[0].Outcome)
			require.Equal(t, "i1", memqlengine.BareShortId(fmt.Sprint(audit.events[0].Detail["invitationId"])))
			require.Equal(t, []string{"invitation", "i1"}, []string{audit.events[0].TargetType, audit.events[0].TargetId}, "the entry is about the invitation")
			require.Equal(t, "v1:identity:user:caller", audit.events[0].ActorUserId)
		})
	}
}

// Everybody else learns nothing of an invitation: whether it is there, in which account,
// or over.
func TestAnInvitationThatIsNotTheirsIsNotThere(t *testing.T) {
	client := map[string]any{"accountId": "acme", "inviteeRole": "viewer", "accountRole": "viewer"}
	for name, c := range map[string]struct {
		ctx    context.Context
		id     string
		row    map[string]any
		roster map[string]any
		denied error
		reason string
		code   int32
	}{
		"none":                    {row: nil},
		"one that is accepted":    {row: openInvitation(map[string]any{"status": "accepted"})},
		"one that was called off": {row: openInvitation(map[string]any{"active": false})},
		"one that ran out":        {row: openInvitation(map[string]any{"expiresAt": time.Now().Add(-time.Second).UTC().Format(time.RFC3339)})},
		"another kind":            {row: openInvitation(map[string]any{"kind": "guest"})},
		"one of an account that the assistant is not in": {ctx: throughAssistant(auth.RoleOwner, "self", ""), row: openInvitation(client), roster: listing(acmeRoster("admin", false, false))},
		"a member's try":                     {ctx: inTheirSession("user"), roster: selfRoster("member"), row: openInvitation(nil)},
		"an outsider's try":                  {ctx: inTheirSession(auth.RoleAdmin), row: openInvitation(client), denied: errors.New("account_access_refused: no")},
		"one of an account that is closed":   {ctx: inTheirSession("viewer"), row: openInvitation(client), denied: errors.New("account_unavailable: this account is not active")},
		"one that the account does not list": {ctx: inTheirSession("viewer"), row: openInvitation(client), roster: acmeRoster("admin", false, false)},
		"no id":                              {id: " ", row: openInvitation(nil), reason: "missing_invitation_id", code: CodeInvalidArgument},
		"no session":                         {ctx: ctxAs(auth.RoleOwner), row: openInvitation(nil), reason: auth.PersonSessionRequired, code: CodePermissionDenied},
		"an owner's, by an admin who sees it": {ctx: inTheirSession(auth.RoleAdmin), row: openInvitation(map[string]any{"accountId": "acme", "accountRole": "owner"}), roster: acmeRoster("", false, true),
			reason: "account_owner_invitation_refused", code: CodePermissionDenied},
		"an owner's, by the client's manager": {ctx: inTheirSession("viewer"), row: openInvitation(map[string]any{"accountId": "acme", "accountRole": "owner"}), roster: listing(acmeRoster("admin", false, true)),
			reason: "account_owner_invitation_refused", code: CodePermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			if c.ctx == nil {
				c.ctx = inTheirSession(auth.RoleOwner)
			}
			if c.id == "" {
				c.id = "i1"
			}
			if c.roster == nil {
				c.roster = selfRoster("owner")
			}
			if c.reason == "" {
				c.reason, c.code = "invitation_not_found", CodeNotFound
			}
			eng := &rosterEngine{roster: c.roster, rosterErr: c.denied, invitation: c.row, clientAnswers: clientAnswers{accountsNotManaged: map[string]bool{"acme": true}}}
			svc, audit, _ := newAccountRoleService(t, eng)
			res := svc.CallOffInvitation(c.ctx, c.id)
			require.False(t, res.OK)
			require.Equal(t, c.reason, res.Reason, res.ErrorMessage)
			require.Equal(t, c.code, res.Code)
			require.False(t, eng.ran("mutation "), "%v", eng.queries)
			require.False(t, eng.ran("builtin accountAccessUpdate("), "%v", eng.queries)
			require.Len(t, audit.events, 1)
			require.Equal(t, identity.AuditOutcomeBlocked, audit.events[0].Outcome)
		})
	}

	// WHAT CANNOT BE READ IS NO REFUSAL, and nobody is told that the invitation is not there:
	// its link still lets somebody in.
	ofAnOwner := openInvitation(map[string]any{"accountId": "acme", "accountRole": "owner"})
	for name, c := range map[string]struct {
		eng    *rosterEngine
		code   int32
		reason string
	}{
		"the invitation":         {&rosterEngine{readErr: errors.New("the read failed")}, CodeInternal, ""},
		"the account, too late":  {&rosterEngine{rosterErr: unreadAccount["nobody waited for it"], invitation: openInvitation(client)}, CodeUnavailable, "account_access_unavailable"},
		"the account, no answer": {&rosterEngine{rosterErr: unreadAccount["it could not be read"], invitation: openInvitation(client)}, CodeUnavailable, "account_access_unavailable"},
		"whose owner it is":      {&rosterEngine{rosterErr: unreadAccount["it could not be read"], invitation: ofAnOwner}, CodeUnavailable, "account_access_unavailable"},
	} {
		for _, role := range []auth.Role{auth.RoleOwner, "viewer"} {
			c.eng.clientAnswers = clientAnswers{accountsNotManaged: map[string]bool{"acme": true}}
			svc, audit, _ := newAccountRoleService(t, c.eng)
			res := svc.CallOffInvitation(inTheirSession(role), "i1")
			require.Equal(t, []any{c.code, c.reason}, []any{res.Code, res.Reason}, "%s: %s", name, res.ErrorMessage)
			require.False(t, c.eng.ran("mutation "), "%v", c.eng.queries)
			require.Len(t, audit.events, 1)
			require.Equal(t, identity.AuditOutcomeFailure, audit.events[0].Outcome, name)
		}
	}
}

// WHO MANAGES THE ACCOUNT CANNOT ALWAYS BE READ. Whoever admits people is not taken for
// somebody else's manager then: they are told to try again, the invitation is still open, and
// the entry is of a failure. The account's own managers go by its roster, and an administrator
// who is known to manage it calls the invitation off, whatever else could not be read.
func TestAnInvitationStaysOpenWhileItCannotBeReadWhoManagesItsAccount(t *testing.T) {
	client := openInvitation(map[string]any{"accountId": "acme", "inviteeRole": "viewer", "accountRole": "viewer"})
	for name, c := range map[string]struct {
		role    auth.Role
		manages bool
		waits   bool
	}{
		"an administrator":                    {role: auth.RoleAdmin, waits: true},
		"an administrator who does manage it": {role: auth.RoleAdmin, manages: true},
		"the account's own manager":           {role: "viewer"},
	} {
		for way, ctx := range map[string]context.Context{"in their own session": inTheirSession(c.role), "through their assistant": throughAssistant(c.role, "acme", "")} {
			t.Run(name+", "+way, func(t *testing.T) {
				eng := &rosterEngine{roster: listing(acmeRoster("admin", false, false)), invitation: client,
					clientAnswers: clientAnswers{accountsNotManaged: map[string]bool{"acme": !c.manages}, accountsUnread: errRightsUnread}}
				svc, audit, _ := newAccountRoleService(t, eng)
				asking, failures := auth.ContextHearingReadFailures(ctx)
				res := svc.CallOffInvitation(asking, "i1")
				require.Len(t, audit.events, 1)
				if !c.waits {
					require.True(t, res.OK, res.ErrorMessage)
					return
				}
				require.Equal(t, []any{false, int32(CodeUnavailable), "account_access_unavailable"}, []any{res.OK, res.Code, res.Reason}, res.ErrorMessage)
				require.Equal(t, "identity admin: who manages that client account could not be read just now, so the invitation was not called off; try again", res.ErrorMessage)
				require.False(t, eng.ran("mutation ") || eng.ran("builtin accountAccessUpdate("), "%v", eng.queries)
				require.Equal(t, identity.AuditOutcomeFailure, audit.events[0].Outcome)
				require.ErrorIs(t, failures.Err(), errRightsUnread, "whoever listens to the call")
			})
		}
	}
}

// busyAccount is an account that others change at the same time: so many of its changes are
// told to look again.
type busyAccount struct {
	*rosterEngine
	busy, tried int
}

func (e *busyAccount) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(q, "builtin accountAccessUpdate(") {
		if e.tried++; e.tried <= e.busy {
			return nil, errors.New("account_access_changed: refresh before saving this change")
		}
	}
	return e.rosterEngine.Execute(ctx, q)
}

// What somebody else changed in the account at that moment does not stand in the way. When
// it goes on, it is no refusal, and the invitation is still open.
func TestCallingOffGoesOnWhileTheAccountChanges(t *testing.T) {
	for busy, done := range map[int]bool{0: true, 2: true, 3: false} {
		eng := &rosterEngine{roster: listing(acmeRoster("admin", false, false)), invitation: openInvitation(map[string]any{"accountId": "acme", "inviteeRole": "viewer"})}
		svc, audit, _ := newAccountRoleService(t, eng)
		account := &busyAccount{rosterEngine: eng, busy: busy}
		svc.Engine = account
		res := svc.CallOffInvitation(inTheirSession("viewer"), "i1")
		require.Equal(t, done, res.OK, "%d: %s", busy, res.ErrorMessage)
		require.Equal(t, min(busy+1, 3), account.tried)
		require.Empty(t, res.Reason)
		require.Len(t, audit.events, 1)
	}
}

// THE LETTER FOR THE SIGN-IN NODE HAS THE LINK OF THE PAGE. Without it the invitation is as
// good: the person who approved it has the link.
func TestAnInvitationThroughAnAssistantIsLeftToBeEmailed(t *testing.T) {
	for name, fails := range map[string]error{"left": nil, "not left": errors.New("no database")} {
		t.Run(name, func(t *testing.T) {
			eng := &rosterEngine{roster: selfRoster("owner"), groups: accountRoleGroups()}
			svc, rows, _ := invitingNode(t, eng, inviteKit)
			rows.letterErr = fails
			res := svc.InvitePerson(throughAssistant(auth.RoleOwner, "self", "q1"), kit)
			require.True(t, res.OK, "%+v", res)
			require.Equal(t, "page", res.InvitationGiven)
			require.NotNil(t, rows.left)
			if fails != nil {
				require.Nil(t, rows.letter)
				return
			}
			require.NotNil(t, rows.letter)
			require.Equal(t, *rows.left, rows.letter.ApprovalLink)
			require.Equal(t, "member", rows.letter.Role)
			require.Equal(t, res.InvitationID, rows.letter.Invitation)
		})
	}
}

// WHAT A PERSON READS BEFORE THEY APPROVE is all that a role gives, a permission of an app
// that is not here too, and nothing that it only names: money, or what is the Owner's.
func TestWhatIsReadOfARoleIsWhatItGives(t *testing.T) {
	t.Cleanup(func() { auth.UnregisterPermissions("letters") })
	one := func(id, says string, to auth.PermissionFor, money auth.MoneyAnswer) auth.Permission {
		return auth.Permission{ID: id, Says: says, For: to, Money: money, Opens: []auth.VerbResource{{Verb: "read", Resource: "app:letters/" + id}}}
	}
	auth.RegisterPermissions("letters", auth.Own, one("see", "See the letters", auth.ForTeam, auth.NotMoney),
		one("prices", "See the prices", auth.ForTeam, auth.IsMoney), one("setup", "Set the letters up", auth.ForOwner, auth.NotMoney))
	role := func(name string, permissions ...string) memqlengine.TeamRole {
		return memqlengine.TeamRole{TeamRole: auth.TeamRole{ID: name, Name: name, Permissions: permissions}}
	}
	require.Equal(t, []string{"Role “Desk”: gone/see, of an app that is not here; See the letters.", "Role “Money” gives nothing here."},
		RolesForApproval([]memqlengine.TeamRole{role("Desk", "gone/see", "letters/prices", "letters/see", "letters/setup"), role("Money", "letters/prices")}))
}
