package invitation_test

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/invitation"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// placesTeam is an instance where places decide, with an Owner, a Manager, a member who was
// an administrator and one who was nothing more.
type placesTeam struct {
	ownerInvitationCast
	role  string // one that everybody who invites may give, by its id
	stamp string
	mail  []adminops.InvitationEmail
	admin *adminops.Service
}

func (c *placesTeam) address(who string) string { return who + "-" + c.stamp + "@team.test" }
func (c *placesTeam) id(who string) string      { return "v1:identity:user:" + who + "-" + c.stamp }

func newPlacesTeam(t *testing.T) *placesTeam {
	t.Helper()
	eng, db := realEngine(t)
	store := &identity.Store{Engine: eng, Logger: discardLogger(), DirectDB: func() *sql.DB { return db.DB }}
	c := &placesTeam{stamp: fmt.Sprint(time.Now().UnixNano()), ownerInvitationCast: ownerInvitationCast{
		eng: eng, db: db, store: store, enrolments: &enrolment.Store{Engine: eng, Logger: discardLogger()},
		system: identity.ContextWithSystemCredentialActor(context.Background()),
	}}
	emptyAfter(t, db)
	for who, role := range map[string]string{"owner": "owner", "manager": "viewer", "former": "admin", "member": "viewer"} {
		require.NoError(t, authtest.FromBefore(func() error {
			return store.CreateUserOnFirstLogin(c.system, c.id(who), who, c.address(who), role, false, identity.UserProfileSeed{})
		}))
	}
	seedPrimaryAccountNaming(t, db, c.id("owner"))
	grants, members, standings := auth.InstalledGrantSource(), auth.InstalledMembershipSource(), auth.InstalledStandingSource()
	eng.InstallGrantResolution()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
		auth.SetStandingSource(standings)
	})
	t.Cleanup(auth.SetPlacesDecide(true))
	_, err := eng.Execute(auth.ContextWithInternalOrigin(c.system), fmt.Sprintf(`mutation updateUser(userId: %q, payload: {place: "manager"})`, c.id("manager")))
	require.NoError(t, err)
	auth.RegisterPermissions("letters", auth.Own,
		auth.Permission{ID: "see", Says: "See the letters", For: auth.ForTeam, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: "read", Resource: "app:letters"}}},
		auth.Permission{ID: "send", Says: "Send letters", For: auth.ForTeam, Money: auth.NotMoney, Needs: "see", Opens: []auth.VerbResource{{Verb: "create", Resource: "app:letters"}}})
	t.Cleanup(func() { auth.UnregisterPermissions("letters") })
	c.role = c.makes(t, "Reader", "letters/see")
	c.admin, err = adminops.New(&adminops.Service{
		Engine: eng, AccessRequests: store, Holders: store, Audit: &identity.SlogAuditLogger{Logger: discardLogger()}, Logger: discardLogger(), InvitationPage: true,
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" },
		SendInvitationEmail: func(_ context.Context, in adminops.InvitationEmail) error {
			c.mail = append(c.mail, in)
			return nil
		},
	})
	require.NoError(t, err)
	return c
}

// makes is a new role of the team, by its id.
func (c *placesTeam) makes(t *testing.T, name string, holds ...string) string {
	t.Helper()
	made, err := c.eng.ChangeRoles(c.system, memqlengine.BareShortId(c.id("owner")), memqlengine.RoleChange{Does: memqlengine.RoleSaved, Name: name, Permissions: holds})
	require.NoError(t, err)
	return made.Role.ID
}

// emptyAfter removes what the test wrote, when it ends.
func emptyAfter(t *testing.T, db *bun.DB) {
	began := time.Now().UTC().Add(-time.Second)
	t.Cleanup(func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where(`"createdAt" >= ?`, began).
			Where("concept IN (?)", bun.In([]string{"v1:identity:user", "v1:identity:invitation", "v1:identity:enrolmentToken", "v1:identity:groupMembership", "v1:identity:accessRequest", "v1:identity:auditEvent", "v1:accounts:account", "v1:rbac:permissionSet", "v1:rbac:personSet"})).
			Exec(context.Background())
		require.NoError(t, err)
	})
}

// in is a request of somebody, in their own session unless claims say otherwise.
func (c *placesTeam) in(t *testing.T, who string, claims map[string]any) context.Context {
	t.Helper()
	all := map[string]any{"sub": c.id(who), "email": c.address(who)}
	for name, value := range claims {
		all[name] = value
	}
	resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(ctx context.Context, _ string) (any, error) {
		row, err := c.eng.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(`query userByIdSystem(userId: %q)`, c.id(who)))
		if err != nil {
			return nil, err
		}
		return memqlengine.MaterializeRows(row)[0], nil
	}), nil)
	ac, err := resolver.LoadFromClaims(c.system, all)
	require.NoError(t, err)
	return auth.ContextWithAccess(auth.ContextWithToken(auth.ContextWithClaims(context.Background(), all), auth.BuildTokenInfo(all)), ac)
}

func (c *placesTeam) isAMemberWithTheirRole(t *testing.T, who string) {
	t.Helper()
	person, err := c.store.LookupUserByEmail(c.system, c.address(who))
	require.NoError(t, err)
	require.NotNil(t, person, who)
	assert.Equal(t, "viewer", person.Role, who)
	standing, err := c.eng.StandingOf(c.system, person.ID)
	require.NoError(t, err)
	assert.Equal(t, auth.Standing{Place: auth.PlaceMember, Ticks: []string{"letters/see"}, Roles: []string{"Reader"}}, standing, who)
	var place string
	require.NoError(t, c.db.QueryRowContext(context.Background(), `SELECT payload->>'organizationRole' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`,
		"v1:identity:groupMembership:acct-self-"+memqlengine.BareShortId(person.ID)).Scan(&place), who)
	assert.Equal(t, "viewer", place, who)
}

func TestTheOwnerAndAManagerInviteAMember(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	accepts := func(who string) {
		t.Helper()
		letter := c.mail[len(c.mail)-1]
		assert.Equal(t, c.address(who), letter.To)
		assert.Equal(t, "member", letter.AccountRole, "what the letter calls it")
		code := tokenFromInvitationURL(t, letter.LinkURL)
		offer, err := page.Read(c.system, code)
		require.NoError(t, err, who)
		assert.Equal(t, auth.AccountMember, offer.Role, "what the page calls it")
		_, err = page.Accept(c.system, code, "203.0.113.7")
		require.NoError(t, err, who)
		c.isAMemberWithTheirRole(t, who)
	}
	n := 0
	for _, by := range []string{"owner", "manager"} {
		for _, word := range []string{"", "member", "viewer"} {
			n++
			who := fmt.Sprintf("invited-%d", n)
			asks := adminops.PersonInvitation{Email: c.address(who), Role: word, AccountId: "self", RoleIds: []string{c.role}}
			checked := c.admin.CheckInvitation(c.in(t, by, nil), asks)
			require.True(t, checked.OK, "%s asks with %q: %s", by, word, checked.ErrorMessage)
			invited := c.admin.InvitePerson(c.in(t, by, nil), asks)
			require.True(t, invited.OK, "%s invites with %q: %s", by, word, invited.ErrorMessage)
			accepts(who)
		}
		for _, word := range []string{"", "user"} {
			n++
			who, request := fmt.Sprintf("asked-%d", n), fmt.Sprintf("request-%d-%s", n, c.stamp)
			require.NoError(t, c.store.CreateAccessRequest(c.system, request, c.address(who), "", "", 0, "", "", ""))
			approved := c.admin.ReviewAccessRequest(c.in(t, by, nil), adminops.AccessRequestReview{RequestID: request, Decision: "approve", Role: word, RoleIds: []string{c.role}})
			require.True(t, approved.OK, "%s approves with %q: %s", by, word, approved.ErrorMessage)
			accepts(who)
		}
	}
}

func TestNobodyElseInvitesAndNobodyIsInvitedAsMore(t *testing.T) {
	c := newPlacesTeam(t)
	request := "request-" + c.stamp
	require.NoError(t, c.store.CreateAccessRequest(c.system, request, c.address("waits"), "", "", 0, "", "", ""))
	ways := map[string]func(ctx context.Context, role string) adminops.Result{
		"InvitePerson": func(ctx context.Context, role string) adminops.Result {
			return c.admin.InvitePerson(ctx, adminops.PersonInvitation{Email: c.address("nobody"), Role: role, AccountId: "self", RoleIds: []string{c.role}})
		},
		"CheckInvitation": func(ctx context.Context, role string) adminops.Result {
			return c.admin.CheckInvitation(ctx, adminops.PersonInvitation{Email: c.address("nobody"), Role: role, AccountId: "self", RoleIds: []string{c.role}})
		},
		"IssueUserInvitation": func(ctx context.Context, role string) adminops.Result {
			return c.admin.IssueUserInvitation(ctx, adminops.UserInvitation{Email: c.address("nobody"), Role: role, AccountId: "self", AccountRole: role, RoleIds: []string{c.role}})
		},
		"an access request": func(ctx context.Context, role string) adminops.Result {
			return c.admin.ReviewAccessRequest(ctx, adminops.AccessRequestReview{RequestID: request, Decision: "approve", Role: role, AccountId: "self", AccountRole: role, RoleIds: []string{c.role}})
		},
	}
	var before int
	count := `SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation'`
	require.NoError(t, c.db.QueryRowContext(t.Context(), count).Scan(&before))
	assistant := func(who string) context.Context {
		return auth.ContextWithAssistantSession(c.in(t, who, map[string]any{"class": "assistant"}), auth.AssistantCaller{UserID: c.id(who), Account: "self", Label: "An assistant", Approval: "approved"})
	}
	for way, invite := range ways {
		for _, who := range []string{"member", "former"} {
			assert.False(t, invite(c.in(t, who, nil), "member").OK, "%s by %s", way, who)
		}
		for _, who := range []string{"owner", "manager"} {
			for name, ctx := range map[string]context.Context{
				"a badge":      c.in(t, who, map[string]any{"class": auth.ForwardedClassBadge}),
				"a token":      c.in(t, who, map[string]any{"pat_id": "token"}),
				"an assistant": assistant(who),
			} {
				res := invite(ctx, "member")
				assert.False(t, res.OK, "%s by %s of the %s", way, name, who)
			}
			for _, word := range []string{"owner", "manager", "admin", "developer", "support-lead"} {
				res := invite(c.in(t, who, nil), word)
				assert.False(t, res.OK, "%s by the %s as %s", way, who, word)
				assert.Equal(t, "under_permissions", res.Reason, "%s by the %s as %s", way, who, word)
			}
		}
	}
	var after int
	require.NoError(t, c.db.QueryRowContext(t.Context(), count).Scan(&after))
	assert.Equal(t, before, after)
	assert.Empty(t, c.mail)
	row, err := c.store.ReadAccessRequest(c.system, request)
	require.NoError(t, err)
	assert.Equal(t, "pending", row.Status)
}

// AN INVITATION FROM BEFORE THAT NAMES A TITLE IS OVER, and so is one that says nothing of the
// place it is for, or that brings no role of the team: it lets nobody in, writes nothing, and
// says to ask for a new one. One with roles of the team and of somebody who may do no more than
// a member is good while whoever invited may. Where roles decide each is good as it was.
func TestAnInvitationFromBeforeThatNamesATitleIsOver(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	type names struct{ role, place string }
	n := 0
	invited := func(by string, as names) (who, token string) {
		t.Helper()
		n++
		who, token = fmt.Sprintf("older-%d", n), fmt.Sprintf("older-%d-%s", n, c.stamp)
		place := ""
		if as.place != "" {
			place = fmt.Sprintf(`, accountRole: %q`, as.place)
		}
		_, err := c.eng.Execute(auth.ContextWithInternalOrigin(c.system), fmt.Sprintf(
			`mutation createUserInvitation(invitationId: %q, email: %q, tokenHash: %q, expiresAt: %q, inviterId: %q, inviterName: "I", role: %q, accountId: "self"%s)`,
			token, c.address(who), invitation.Hash(token), time.Now().Add(time.Hour).UTC().Format(time.RFC3339), c.id(by), as.role, place))
		require.NoError(t, err)
		return who, token
	}
	isOver := func(by string, as names) {
		t.Helper()
		who, token := invited(by, as)
		said := fmt.Sprintf("%+v by the %s", as, by)
		_, err := page.Read(c.system, token)
		if as.place != "" {
			_, err = invitation.Accept(c.system, page.AcceptDeps, token, "")
			require.ErrorIs(t, err, identity.ErrInvitationLapsed, said)
			require.ErrorContains(t, err, "ask for a new one", said)
		}
		_, err = page.Accept(c.system, token, "203.0.113.7")
		require.Error(t, err, said)
		person, err := c.store.LookupUserByEmail(c.system, c.address(who))
		require.NoError(t, err)
		assert.Nil(t, person, said)
		row, err := c.store.LookupInvitationById(c.system, token)
		require.NoError(t, err)
		assert.Equal(t, "pending", row.Status, said)
	}
	for _, by := range []string{"owner", "manager"} {
		for _, as := range []names{{"owner", "owner"}, {"admin", "admin"}, {"developer", "developer"}, {"support-lead", "member"}, {"admin", "member"},
			{"viewer", "developer"}, {"viewer", ""}, {"user", ""}, {"admin", ""}} {
			isOver(by, as)
		}
		for _, as := range []names{{"user", "member"}, {"viewer", "viewer"}, {"writer", "member"}, {"", "member"}} {
			isOver(by, as)
			who, token := invited(by, as)
			_, err := c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{roleIds}', jsonb_build_array(?::text)) WHERE id = ?`, c.role, "v1:identity:invitation:"+token)
			require.NoError(t, err)
			_, err = invitation.Accept(c.system, page.AcceptDeps, token, "")
			require.NoError(t, err, "%+v by the %s", as, by)
			c.isAMemberWithTheirRole(t, who)
		}
	}
	isOver("former", names{"user", "member"}) // who may invite nobody any more

	t.Cleanup(auth.SetPlacesDecide(false))
	for _, as := range []names{{"viewer", ""}, {"developer", "developer"}} {
		who, token := invited("owner", as)
		_, err := invitation.Accept(c.system, page.AcceptDeps, token, "")
		require.NoError(t, err, "%+v, where roles decide", as)
		person, err := c.store.LookupUserByEmail(c.system, c.address(who))
		require.NoError(t, err)
		assert.Equal(t, as.role, person.Role)
	}
}

func TestLettersAboutAccessRequestsGoToTheOwnerAndTheManagers(t *testing.T) {
	c := newPlacesTeam(t)
	require.NoError(t, c.store.DirectDB().PingContext(t.Context()))
	sent := func() (to []string) {
		_, err := c.db.ExecContext(t.Context(), `DELETE FROM memql_access_request_notices`)
		require.NoError(t, err)
		require.NoError(t, c.store.NotifyAccessRequests(c.system, identity.Config{}, func(_ context.Context, address string) error {
			if strings.HasSuffix(address, "-"+c.stamp+"@team.test") {
				to = append(to, address)
			}
			return nil
		}))
		return to
	}
	// More people than one page of the read has.
	for i := range 60 {
		who := fmt.Sprintf("many-%d", i)
		require.NoError(t, authtest.FromBefore(func() error {
			return c.store.CreateUserOnFirstLogin(c.system, c.id(who), who, c.address(who), "viewer", false, identity.UserProfileSeed{})
		}))
	}
	assert.ElementsMatch(t, []string{c.address("owner"), c.address("manager")}, sent())
	t.Cleanup(auth.SetPlacesDecide(false))
	assert.ElementsMatch(t, []string{c.address("owner"), c.address("former")}, sent())
}

// signInNode emails what the node that was asked cannot.
type signInNode struct {
	*identity.Store
	mailed []identity.InvitationLetter
}

func (n *signInNode) CanLeaveApprovalLink() error { return nil }

func (n *signInNode) MailInvitation(_ context.Context, letter identity.InvitationLetter) error {
	n.mailed = append(n.mailed, letter)
	return nil
}

func TestWherePlacesDecideTheSignInNodeEmailsAMember(t *testing.T) {
	c := newPlacesTeam(t)
	node := &signInNode{Store: c.store}
	c.admin.SendInvitationEmail, c.admin.Letters = nil, node
	for i, by := range []string{"owner", "manager"} {
		who := "emailed-" + by
		res := c.admin.InvitePerson(c.in(t, by, nil), adminops.PersonInvitation{Email: c.address(who), Role: "member", AccountId: "self", RoleIds: []string{c.role}})
		require.True(t, res.OK, "%s: %s", by, res.ErrorMessage)
		assert.Equal(t, "email", res.InvitationGiven)
		require.Len(t, node.mailed, i+1)
		assert.Equal(t, c.address(who), node.mailed[i].For)
		assert.Equal(t, "member", node.mailed[i].Role, "the word that people read")
	}
}

// AN INVITATION BRINGS THE ROLES THAT ITS INVITER CHOSE, and says them wherever it is read: to
// whoever is invited, to whoever invites, and in the log.
func TestAnInvitationSaysItsRoles(t *testing.T) {
	c := newPlacesTeam(t)
	page := c.opened(t, identity.Config{})
	sender := c.makes(t, "Letter writer", "letters/send")
	asks := func(who string, roles ...string) adminops.PersonInvitation {
		return adminops.PersonInvitation{Email: c.address(who), AccountId: "self", RoleIds: roles}
	}
	for reason, roles := range map[string][]string{"role_missing": nil, "role_unknown": {c.role, "not-here"}} {
		for _, by := range []string{"owner", "manager"} {
			for _, asked := range []func(context.Context, adminops.PersonInvitation) adminops.Result{c.admin.CheckInvitation, c.admin.InvitePerson} {
				res := asked(c.in(t, by, nil), asks("nobody", roles...))
				assert.Equal(t, []any{false, reason}, []any{res.OK, res.Reason}, by)
			}
			request := fmt.Sprintf("%s-%s-%s", reason, by, c.stamp)
			require.NoError(t, c.store.CreateAccessRequest(c.system, request, c.address("asks-"+reason+by), "", "", 0, "", "", ""))
			res := c.admin.ReviewAccessRequest(c.in(t, by, nil), adminops.AccessRequestReview{RequestID: request, Decision: "approve", RoleIds: roles})
			assert.Equal(t, []any{false, reason}, []any{res.OK, res.Reason}, by)
		}
	}
	require.Empty(t, c.mail)

	named := func(roles []memqlengine.TeamRole) (names []string) {
		for _, role := range roles {
			names = append(names, role.Name)
		}
		return names
	}
	both := []string{"Letter writer", "Reader"}
	checked := c.admin.CheckInvitation(c.in(t, "manager", nil), asks("kit", c.role, sender))
	require.True(t, checked.OK, checked.ErrorMessage)
	assert.Equal(t, both, named(checked.InvitationRoles))
	assert.Equal(t, []string{"letters/see", "letters/send"}, checked.InvitationRoles[0].Permissions)
	made := c.admin.InvitePerson(c.in(t, "manager", nil), asks("kit", c.role, "v1:rbac:permissionSet:"+sender, sender))
	require.True(t, made.OK, made.ErrorMessage)
	assert.Equal(t, both, named(made.InvitationRoles))

	require.Len(t, c.mail, 1)
	assert.Equal(t, []any{"", "member", both}, []any{c.mail[0].Role, c.mail[0].AccountRole, c.mail[0].Roles})
	code := tokenFromInvitationURL(t, c.mail[0].LinkURL)
	offer, err := page.Read(c.system, code)
	require.NoError(t, err)
	assert.Equal(t, both, offer.Roles)
	assert.Equal(t, auth.AccountMember, offer.Role)

	for _, query := range []string{`pendingUserInvitations(search: "` + c.address("kit") + `")`, `accounts.invitationsForAccount(accountId: "self")`} {
		listed, err := c.eng.Execute(c.in(t, "owner", nil), "query "+query)
		require.NoError(t, err)
		rows := slices.DeleteFunc(memqlengine.MaterializeRows(listed), func(row map[string]any) bool { return row["inviteeEmail"] != c.address("kit") })
		require.Len(t, rows, 1, query)
		assert.ElementsMatch(t, []any{c.role, sender}, rows[0]["roleIds"])
		assert.NotContains(t, rows[0], "tokenHash")
	}
	stored, err := c.store.LookupInvitationById(c.system, made.InvitationID)
	require.NoError(t, err)
	assert.Equal(t, []any{"viewer", "viewer", "self", "pending", c.id("manager"), c.address("manager")},
		[]any{stored.Role, stored.AccountRole, stored.AccountId, stored.Status, stored.InviterId, stored.InviterName})

	// They are the roles of the day: one has another name, and one is not here any more.
	owner := memqlengine.BareShortId(c.id("owner"))
	change := func(does, role, name string, holds ...string) {
		t.Helper()
		asked := memqlengine.RoleChange{Does: does, Role: role, Name: name, Permissions: holds}
		seen, err := c.eng.CheckRoles(c.system, owner, asked)
		require.NoError(t, err)
		asked.Revision = seen.Revision
		_, err = c.eng.ChangeRoles(c.system, owner, asked)
		require.NoError(t, err)
	}
	change(memqlengine.RoleSaved, sender, "Writer", "letters/send")
	change(memqlengine.RoleDeleted, c.role, "")
	offer, err = page.Read(c.system, code)
	require.NoError(t, err)
	assert.Equal(t, []string{"Writer"}, offer.Roles)
}

// approvedOnce is an approval that a person gave for an invitation. Something can happen while
// it is used up.
type approvedOnce struct {
	row   identity.ApprovalRequestRow
	while func()
}

func (a *approvedOnce) LookupApprovalRequestById(context.Context, string) (*identity.ApprovalRequestRow, error) {
	row := a.row
	return &row, nil
}
func (a *approvedOnce) UseApprovalRequest(context.Context, *identity.ApprovalRequestRow, time.Time) error {
	a.while()
	return nil
}
func (*approvedOnce) CanLeaveApprovalLink() error { return nil }
func (*approvedOnce) LeaveApprovalLink(context.Context, *identity.ApprovalRequestRow, identity.ApprovalLink) error {
	return nil
}

// WHAT IS SENT IS WHAT THE PERSON READ. A role that is changed at the last moment, after what
// they approved was compared with it, goes out in no invitation.
func TestARoleThatChangesUnderAnApprovalIsNotSent(t *testing.T) {
	c := newPlacesTeam(t)
	owner := memqlengine.BareShortId(c.id("owner"))
	changes := func(name string, holds ...string) func() {
		return func() {
			asked := memqlengine.RoleChange{Does: memqlengine.RoleSaved, Role: c.role, Name: name, Permissions: holds}
			seen, err := c.eng.CheckRoles(c.system, owner, asked)
			require.NoError(t, err)
			asked.Revision = seen.Revision
			_, err = c.eng.ChangeRoles(c.system, owner, asked)
			require.NoError(t, err)
		}
	}
	for i, tc := range []struct {
		while func()
		sent  bool
	}{{func() {}, true}, {changes("Reader", "letters/see", "letters/send"), false}, {changes("Another", "letters/see", "letters/send"), false}, {changes("Another", "letters/see"), false}} {
		who := fmt.Sprintf("under-approval-%d", i)
		roles, err := c.eng.InvitationRoles(c.system, owner, c.address(who), []string{c.role})
		require.NoError(t, err)
		c.admin.Approvals = &approvedOnce{while: tc.while, row: identity.ApprovalRequestRow{ID: "v1:identity:approvalRequest:q1", Says: "Invite " + c.address(who), Details: adminops.RolesForApproval(roles),
			UserId: c.id("owner"), SessionId: "s1", Account: "self", State: identity.ApprovalTaken, ReaderHash: "x", ExpiresAt: time.Now().Add(time.Minute)}}
		c.mail = nil
		ctx := auth.ContextWithAssistantSession(c.in(t, "owner", nil), auth.AssistantCaller{UserID: c.id("owner"), SessionID: "s1", Label: "An assistant", Account: "self", Approval: "q1"})
		res := c.admin.InvitePerson(ctx, adminops.PersonInvitation{Email: c.address(who), AccountId: "self", RoleIds: []string{c.role}})
		var stored int
		require.NoError(t, c.db.QueryRowContext(t.Context(), `SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation' AND payload->>'inviteeEmail' = ?`, c.address(who)).Scan(&stored))
		if tc.sent {
			require.True(t, res.OK, res.ErrorMessage)
			assert.Equal(t, []int{1, 1}, []int{len(c.mail), stored}, who)
			continue
		}
		assert.Equal(t, []any{false, "approval_for_another"}, []any{res.OK, res.Reason}, who)
		assert.Equal(t, []int{0, 0}, []int{len(c.mail), stored}, who)
	}
}

// A role that is deleted while somebody is invited with it is not in their invitation, or is
// not deleted.
func TestARoleIsNotDeletedUnderAnInvitation(t *testing.T) {
	c := newPlacesTeam(t)
	owner := memqlengine.BareShortId(c.id("owner"))
	for i := range 12 {
		role := c.makes(t, fmt.Sprintf("Short-lived %d", i), "letters/see")
		gone := memqlengine.RoleChange{Does: memqlengine.RoleDeleted, Role: role}
		seen, err := c.eng.CheckRoles(c.system, owner, gone)
		require.NoError(t, err)
		gone.Revision = seen.Revision
		id := fmt.Sprintf("race-%d-%s", i, c.stamp)
		deleted := make(chan error)
		go func() {
			_, err := c.eng.ChangeRoles(c.system, owner, gone)
			deleted <- err
		}()
		_, invited := c.eng.Invite(c.system, owner, memqlengine.NewInvitation{ID: id, Email: c.address(id), TokenHash: invitation.Hash(id), InviterName: "O", ExpiresAt: time.Now().Add(time.Hour), Roles: []string{role}})
		if err := <-deleted; err == nil {
			require.ErrorContains(t, invited, "role_unknown")
		} else {
			require.ErrorContains(t, err, "roles_look_again")
			require.NoError(t, invited)
		}
	}
}

// An address has one open invitation at a time. Whoever invites it once more is told so, on
// every way there is, and nothing is sent. When the first one is called off or has ended, there
// is another.
func TestAnAddressIsInvitedOnceAtATime(t *testing.T) {
	c := newPlacesTeam(t)
	address := c.address("twice")
	asks := adminops.PersonInvitation{Email: address, AccountId: "self", RoleIds: []string{c.role}}
	invites := func() adminops.Result {
		t.Helper()
		res := c.admin.InvitePerson(c.in(t, "owner", nil), asks)
		require.True(t, res.OK, res.ErrorMessage)
		return res
	}
	first := invites()
	request := "twice-" + c.stamp
	require.NoError(t, c.store.CreateAccessRequest(c.system, request, address, "", "", 0, "", "", ""))
	again := asks
	again.Email = strings.ToUpper(address)
	for _, by := range []string{"owner", "manager"} {
		ctx := c.in(t, by, nil)
		for way, res := range map[string]adminops.Result{
			"CheckInvitation":     c.admin.CheckInvitation(ctx, again),
			"InvitePerson":        c.admin.InvitePerson(ctx, again),
			"IssueUserInvitation": c.admin.IssueUserInvitation(ctx, adminops.UserInvitation{Email: address, AccountId: "self", RoleIds: []string{c.role}}),
			"an access request":   c.admin.ReviewAccessRequest(ctx, adminops.AccessRequestReview{RequestID: request, Decision: "approve", RoleIds: []string{c.role}}),
		} {
			assert.Equal(t, []any{false, "address_invited"}, []any{res.OK, res.Reason}, "%s by the %s: %s", way, by, res.ErrorMessage)
		}
	}
	assert.Len(t, c.mail, 1)

	off := c.admin.CallOffInvitation(c.in(t, "manager", nil), first.InvitationID)
	require.True(t, off.OK, off.ErrorMessage)
	second := invites()
	_, err := c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = payload || '{"expiresAt": "2026-01-01T00:00:00Z"}' WHERE concept = 'v1:identity:invitation' AND id LIKE ?`, "%"+memqlengine.BareShortId(second.InvitationID))
	require.NoError(t, err)
	invites()

	// At the same moment one of them is told.
	owner := memqlengine.BareShortId(c.id("owner"))
	told := make(chan error, 4)
	for i := range cap(told) {
		id := fmt.Sprintf("at-once-%d-%s", i, c.stamp)
		go func() {
			_, err := c.eng.Invite(c.system, owner, memqlengine.NewInvitation{ID: id, Email: c.address("at-once"), TokenHash: invitation.Hash(id), InviterName: "O", ExpiresAt: time.Now().Add(time.Hour), Roles: []string{c.role}})
			told <- err
		}()
	}
	invited := 0
	for range cap(told) {
		if err := <-told; err == nil {
			invited++
		} else {
			assert.ErrorContains(t, err, "address_invited")
		}
	}
	assert.Equal(t, 1, invited)
}

// One that nobody can accept stands in nobody's way, and ends when there is another: from before
// invitations brought a role, or with a role that is not there any more.
func TestAnInvitationThatNobodyCanAcceptMakesWay(t *testing.T) {
	c := newPlacesTeam(t)
	open := func(address string) (ids []string) {
		t.Helper()
		require.NoError(t, c.db.NewRaw(`SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation' ORDER BY id, "createdAt" DESC) newest
			WHERE payload->>'inviteeEmail' = ? AND payload->>'status' = 'pending' AND payload->>'active' = 'true'`, address).Scan(t.Context(), &ids))
		return ids
	}
	for name, was := range map[string]string{
		"before":     `payload - 'roleIds'`,
		"no-role":    `payload || '{"roleIds": []}'`,
		"role-gone":  `payload || '{"roleIds": ["gone"]}'`,
		"as-another": `payload || '{"inviteeRole": "admin", "accountRole": "admin"}'`,
	} {
		t.Run(name, func(t *testing.T) {
			asks := adminops.PersonInvitation{Email: c.address(name), AccountId: "self", RoleIds: []string{c.role}}
			first := c.admin.InvitePerson(c.in(t, "owner", nil), asks)
			require.True(t, first.OK, first.ErrorMessage)
			old := "v1:identity:invitation:" + memqlengine.BareShortId(first.InvitationID)
			_, err := c.db.ExecContext(t.Context(), `UPDATE "MemoryNodes" SET payload = `+was+` WHERE id = ?`, old)
			require.NoError(t, err)

			checked := c.admin.CheckInvitation(c.in(t, "manager", nil), asks)
			require.True(t, checked.OK, checked.ErrorMessage)
			assert.Equal(t, []string{old}, open(asks.Email), "a question ends nothing")
			second := c.admin.InvitePerson(c.in(t, "manager", nil), asks)
			require.True(t, second.OK, second.ErrorMessage)
			assert.Equal(t, []string{"v1:identity:invitation:" + memqlengine.BareShortId(second.InvitationID)}, open(asks.Email))
			var status, replacedBy string
			require.NoError(t, c.db.QueryRowContext(t.Context(), `SELECT payload->>'status' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`, old).Scan(&status))
			assert.Equal(t, "dismissed", status)
			require.NoError(t, c.db.QueryRowContext(t.Context(), `SELECT payload->'detail'->>'replacedBy' FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = 'user_invitation_revoked' AND payload->>'targetId' = ?`,
				memqlengine.BareShortId(old)).Scan(&replacedBy))
			assert.Equal(t, memqlengine.BareShortId(second.InvitationID), replacedBy)
			assert.Equal(t, "address_invited", c.admin.InvitePerson(c.in(t, "owner", nil), asks).Reason)
		})
	}
}
