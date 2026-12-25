package invitation_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// NOBODY COMES IN BY SOMEBODY WHOM ONLY A LINK LET IN. A client's developer or administrator
// who came by a link asks whether they may invite somebody, and invites them, through the app
// and through the administrators' own page. They are told why not, and nothing is written.
// Once they have shown their address they invite, as before.
func TestWhoeverCameByALinkInvitesNobody(t *testing.T) {
	for _, role := range []auth.AccountRole{auth.AccountDeveloper, auth.AccountAdmin} {
		t.Run(string(role), func(t *testing.T) {
			c := issueInvitation(t, "guest", role)
			page := c.opened(t, identity.Config{})
			accepted, err := page.Accept(c.system, c.token, "203.0.113.7")
			require.NoError(t, err)
			them, err := c.store.LookupUserById(c.system, accepted.UserId)
			require.NoError(t, err)
			require.True(t, them.AddressNotShown())

			link := ""
			svc, err := adminops.New(&adminops.Service{
				Engine: c.eng, Audit: &identity.SlogAuditLogger{Logger: discardLogger()}, Logger: discardLogger(), Holders: c.store, InvitationPage: true,
				IdentityBaseURL:     func(context.Context) string { return "https://identity.example.test" },
				SendInvitationEmail: func(_ context.Context, m adminops.InvitationEmail) error { link = m.LinkURL; return nil },
			})
			require.NoError(t, err)
			claims := map[string]any{"class": "user", "sub": them.ID}
			asThem := auth.ContextWithClaims(auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
				UserId: them.ID, PrimaryEmail: c.invitee, Role: auth.Role(them.Role),
			}), auth.BuildTokenInfo(claims)), claims)
			second := adminops.PersonInvitation{Email: "second-" + c.invitee, Role: "member", AccountId: c.account}
			before := c.versions(t)
			for what, answers := range map[string]func() adminops.Result{
				"the app asks": func() adminops.Result { return svc.CheckInvitation(asThem, second) },
				"the app":      func() adminops.Result { return svc.InvitePerson(asThem, second) },
				"the administrators' page": func() adminops.Result {
					return svc.IssueUserInvitation(asThem, adminops.UserInvitation{Email: second.Email, AccountId: c.account, AccountRole: "member"})
				},
			} {
				res := answers()
				require.Equal(t, []any{false, int32(adminops.CodeFailedPrecondition), "address_not_shown"}, []any{res.OK, res.Code, res.Reason}, "%s: %s", what, res.ErrorMessage)
			}
			require.Equal(t, before, c.versions(t))
			require.Empty(t, link)

			_, err = c.eng.AddressShown(c.system, accepted.UserId, memqlengine.AddressShownBy{Address: c.invitee, How: "letter"})
			require.NoError(t, err)
			invited := svc.InvitePerson(asThem, second)
			require.True(t, invited.OK, invited.ErrorMessage)
			t.Cleanup(func() {
				_, err := c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, "v1:identity:invitation:"+invited.InvitationID)
				require.NoError(t, err)
			})
			require.NotEmpty(t, link)
		})
	}
}
