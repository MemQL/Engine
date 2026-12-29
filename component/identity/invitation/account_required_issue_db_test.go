package invitation_test

// account_required_issue_db_test.go -- every invitation names its account,
// against a REAL engine.
//
// The rules are adminops' and their unit tests drive an engine double
// (component/identity/adminops, account_required_test.go). A double answers
// the roster and the groups as a case sets them; what only real rows can show
// is that the People tab's invitation, which names its account by carrying the
// account's own group, reaches the roster of the right account as its inviter,
// passes the group check against the group row as the engine stores it (its
// account in the accounts domain's canonical spelling), and lands on the
// invitation row with the account and the role in it.

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/invitation"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

func TestAClientsOwnerInvitesThroughTheAccountsOwnGroup(t *testing.T) {
	eng, db := realEngine(t)
	store := &identity.Store{Engine: eng, Logger: discardLogger()}
	system := identity.ContextWithSystemCredentialActor(context.Background())

	// Digits only: the ids below go through short-id canonicalization.
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	owner, account := "e1-client-owner-"+stamp, "e1-acme-"+stamp
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(system, owner, owner, owner+"@example.test", "viewer", false, identity.UserProfileSeed{})
	}))
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, "v1:identity:user:"+owner)
		require.NoError(t, err)
	})
	// acme, owned by its own person: a viewer of the cluster, whose whole
	// authority in acme is the ownership acme gives them.
	dbtest.SeedClientAccount(t, db.DB, account, "Acme", owner)

	svc, err := adminops.New(&adminops.Service{
		Engine:          eng,
		Audit:           &identity.SlogAuditLogger{Logger: discardLogger()},
		Logger:          discardLogger(),
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" },
	})
	require.NoError(t, err)
	asOwner := auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + owner, PrimaryEmail: owner + "@example.test", Role: auth.Role("viewer"),
	}), &auth.TokenInfo{Subject: "v1:identity:user:" + owner})

	issue := func(t *testing.T, in adminops.UserInvitation) *identity.InvitationRow {
		t.Helper()
		issued := svc.IssueUserInvitation(asOwner, in)
		require.True(t, issued.OK, "code=%d %s", issued.Code, issued.ErrorMessage)
		row, err := store.LookupInvitationByTokenHash(system, invitation.Hash(tokenFromInvitationURL(t, issued.InvitationURL)))
		require.NoError(t, err)
		require.NotNil(t, row, "the issued invitation is not there")
		t.Cleanup(func() {
			_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, row.ID)
			require.NoError(t, err)
		})
		return row
	}

	t.Run("the account's own group alone", func(t *testing.T) {
		row := issue(t, adminops.UserInvitation{Email: "e1-viewer-" + stamp + "@example.test", Role: "viewer", GroupIds: []string{"acct-" + account}})

		require.Equal(t, account, row.AccountId, "the account its own group names")
		require.Equal(t, "viewer", row.AccountRole)
		require.Equal(t, "viewer", row.Role)
		require.Equal(t, []string{"acct-" + account}, row.GroupIds)
		require.Equal(t, "v1:identity:user:"+owner, row.InviterId)
	})
	t.Run("the account named, a role below its owner's", func(t *testing.T) {
		row := issue(t, adminops.UserInvitation{Email: "e1-developer-" + stamp + "@example.test", AccountId: account, AccountRole: "developer"})

		require.Equal(t, account, row.AccountId)
		require.Equal(t, "developer", row.AccountRole, "only an account's owner gives Developer, and this inviter is acme's")
		require.Equal(t, []string{"acct-" + account}, row.GroupIds, "the account's own group is added")
	})
	t.Run("no account", func(t *testing.T) {
		refused := svc.IssueUserInvitation(asOwner, adminops.UserInvitation{Email: "e1-nowhere-" + stamp + "@example.test", Role: "viewer"})

		require.False(t, refused.OK)
		require.Equal(t, int32(adminops.CodeInvalidArgument), refused.Code, refused.ErrorMessage)
		require.Equal(t, "identity admin: choose the account this person joins", refused.ErrorMessage)
	})
}

// whileAGroupIsRead is an engine whose database fails, while a group is asked for by its id,
// every statement that has the text of unread in it.
type whileAGroupIsRead struct {
	*memqlengine.MemQLEngine
	unread string
	asked  atomic.Bool
}

func (e *whileAGroupIsRead) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	e.asked.Store(e.unread != "" && strings.HasPrefix(query, "query groupById("))
	defer e.asked.Store(false)
	return e.MemQLEngine.Execute(ctx, query)
}

func (e *whileAGroupIsRead) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if e.asked.Load() && strings.Contains(q.Query, e.unread) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*whileAGroupIsRead) AfterQuery(context.Context, *bun.QueryEvent) {}

// lastEvent keeps the last event of the audit log.
type lastEvent struct{ identity.AuditEvent }

func (l *lastEvent) Log(_ context.Context, ev identity.AuditEvent) { l.AuditEvent = ev }

// A GROUP THAT COULD NOT BE READ IS NOT ONE THAT DOES NOT EXIST. Whoever invites is shown a
// group where they are in its account and may read what that account has. While either cannot
// be read, or the group itself, they are told that it is so, and to try again: nobody is
// invited, and the event records a failure. Then the same invitation goes out.
func TestAnInvitationWhoseGroupCouldNotBeReadSaysSo(t *testing.T) {
	eng, db := realEngine(t)
	grants, memberships := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	eng.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(grants); auth.SetMembershipSource(memberships) })
	reads := &whileAGroupIsRead{MemQLEngine: eng}
	db.AddQueryHook(reads)

	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	owner, account := "e2-client-owner-"+stamp, "e2-acme-"+stamp
	store := &identity.Store{Engine: eng, Logger: discardLogger()}
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(identity.ContextWithSystemCredentialActor(context.Background()),
			owner, owner, owner+"@example.test", "viewer", false, identity.UserProfileSeed{})
	}))
	dbtest.SeedClientAccount(t, db.DB, account, "Acme", owner)
	invited := func(email string) bool {
		t.Helper()
		there, err := db.NewSelect().TableExpr(`"MemoryNodes"`).Where(`payload->>'inviteeEmail' = ?`, email).Exists(context.Background())
		require.NoError(t, err)
		return there
	}
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ? OR payload->>'inviteeEmail' LIKE ?`,
			"v1:identity:user:"+owner, "e2-new-%"+stamp+"@example.test")
		require.NoError(t, err)
	})

	event := &lastEvent{}
	svc, err := adminops.New(&adminops.Service{
		Engine: reads, Audit: event, Logger: discardLogger(),
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" },
	})
	require.NoError(t, err)
	asOwner := auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + owner, PrimaryEmail: owner + "@example.test", Role: auth.Role("viewer"),
	}), &auth.TokenInfo{Subject: "v1:identity:user:" + owner})

	for what, statement := range map[string]string{
		"rights":   "'v1:rbac:grant'",
		"accounts": "'v1:identity:groupMembership'",
		"group":    "'v1:identity:group'",
	} {
		t.Run(what, func(t *testing.T) {
			in := adminops.UserInvitation{Email: "e2-new-" + what + "-" + stamp + "@example.test", AccountId: account, AccountRole: "viewer"}

			reads.unread = statement
			unread := svc.IssueUserInvitation(asOwner, in)
			reads.unread = ""
			require.False(t, unread.OK)
			require.Equal(t, "identity admin: the group could not be read just now, so nobody was invited; try again", unread.ErrorMessage)
			require.Equal(t, int32(adminops.CodeUnavailable), unread.Code)
			require.Equal(t, []any{identity.AuditOutcomeFailure, "group_read_failed"}, []any{event.Outcome, event.FailureReason})
			require.False(t, invited(in.Email))

			issued := svc.IssueUserInvitation(asOwner, in)
			require.True(t, issued.OK, "code=%d %s", issued.Code, issued.ErrorMessage)
			require.True(t, invited(in.Email))
		})
	}
}
