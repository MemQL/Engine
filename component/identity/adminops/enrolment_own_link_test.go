package adminops

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// enrolment_own_link_test.go -- a link for oneself adds a passkey to one's own account,
// so it is given out right after signing in (identity.MayAddAnotherPasskey, whose own
// cases are in component/identity). A link for somebody else is the caller's decision
// about that person, and how the caller signed in has nothing to do with it.

const ownSession = "v1:identity:authSession:the-session"

// ownLinkEngine is roledEngine for a caller who has a passkey, and who opened the
// session with it at signedIn.
type ownLinkEngine struct {
	roledEngine
	signedIn   time.Time
	unreadable string // the construct whose reads fail
	byALink    bool   // the link of an invitation let the caller in, and their address was not shown yet
	asked      []string
}

func (e *ownLinkEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	e.asked = append(e.asked, q)
	switch {
	case e.unreadable != "" && strings.Contains(q, " "+e.unreadable+"("):
		return nil, errTestEngine
	case strings.Contains(q, " signInIdentitiesForUser("):
		return shapedRows(map[string]any{"id": "v1:identity:identity:phone", "userId": "v1:identity:user:caller", "identityType": "passkey", "active": true}), nil
	case strings.Contains(q, " authSessionByIdSystem("):
		return bundleOf(map[string]any{"id": ownSession, "userId": "v1:identity:user:caller", "subject": "v1:identity:user:caller",
			"identityId": "v1:identity:identity:phone", "firstAuthenticatedAt": e.signedIn.UTC().Format(time.RFC3339Nano)}), nil
	case e.byALink && strings.Contains(q, " userByIdSystem("):
		return bundleOf(map[string]any{"id": e.targetID, "primaryEmail": "target@example.test", "role": e.targetRole, "active": true, "letInBy": "an-invitation"}), nil
	}
	return e.roledEngine.Execute(ctx, q)
}

// sent is how many statements named a construct, or the kind of one.
func (e *ownLinkEngine) sent(construct string) (n int) {
	for _, q := range e.asked {
		if strings.Contains(q, construct) {
			n++
		}
	}
	return n
}

// asksForALink is the owner asking for a link for a person, from a session.
func asksForALink(t *testing.T, engine *ownLinkEngine, session, person string) (Result, *capturingAudit) {
	t.Helper()
	engine.targetRole, engine.targetID = "owner", "v1:identity:user:"+strings.TrimPrefix(person, "v1:identity:user:")
	audit := &capturingAudit{}
	svc, err := New(&Service{Engine: engine, Audit: audit,
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" }})
	require.NoError(t, err)
	return svc.IssueEnrolmentLink(ContextWithSessionId(ctxAs(auth.RoleOwner), session), EnrolmentLink{UserId: person}), audit
}

func TestALinkForOneselfIsGivenRightAfterSigningIn(t *testing.T) {
	for name, tc := range map[string]struct {
		session string
		ago     time.Duration
		given   bool
	}{
		"a minute after a touch":                             {ownSession, time.Minute, true},
		"six minutes after a touch":                          {ownSession, 6 * time.Minute, false},
		"with no session, as with a personal access token":   {"", time.Minute, false},
		"with a session that is blank, which is none either": {"  ", time.Minute, false},
	} {
		for _, person := range []string{"v1:identity:user:caller", "caller"} {
			t.Run(name+", as "+person, func(t *testing.T) {
				engine := &ownLinkEngine{signedIn: time.Now().Add(-tc.ago)}
				res, audit := asksForALink(t, engine, tc.session, person)
				require.Len(t, audit.events, 1)
				event := audit.events[0]
				require.Equal(t, []string{"enrolment_link_issued", person}, []string{event.Action, event.TargetId})
				if tc.given {
					require.True(t, res.OK, res.ErrorMessage)
					require.Regexp(t, `^https://os\.example\.test/identity/enroll#code=mql_enr_[A-Za-z0-9_-]{43}$`, res.EnrolmentURL)
					require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
					require.Equal(t, 1, engine.sent("mutation "))
					return
				}
				require.Equal(t, []any{false, int32(CodePermissionDenied), "fresh_sign_in_required", ""}, []any{res.OK, res.Code, res.Reason, res.EnrolmentURL})
				require.Equal(t, "identity admin: sign in again with a passkey you have, or with a sign-in letter, and add the new one within five minutes", res.ErrorMessage)
				require.Equal(t, []any{identity.AuditOutcomeBlocked, "fresh_sign_in_required"}, []any{event.Outcome, event.FailureReason})
				require.Zero(t, engine.sent("mutation "), "a link was written that nobody was given")
			})
		}
	}
}

// A LINK FOR SOMEBODY ELSE asks nothing about a sign-in: neither the caller's session
// nor anybody's passkeys are read for it.
func TestALinkForSomebodyElseGoesByNoSignIn(t *testing.T) {
	for _, session := range []string{ownSession, ""} {
		engine := &ownLinkEngine{signedIn: time.Now().Add(-24 * time.Hour)}
		res, _ := asksForALink(t, engine, session, "v1:identity:user:target")
		require.True(t, res.OK, res.ErrorMessage)
		require.NotEmpty(t, res.EnrolmentURL)
		require.Zero(t, engine.sent("signInIdentitiesForUser")+engine.sent("authSessionByIdSystem"))
	}
}

// WHAT CANNOT BE READ GIVES NO LINK, AND REFUSES NOBODY. The caller is told to try
// again, under a code of its own, and the trail says that it failed and not that
// somebody was stopped.
func TestALinkForOneselfThatCannotBeCheckedIsNotRefused(t *testing.T) {
	for _, construct := range []string{"signInIdentitiesForUser", "authSessionByIdSystem"} {
		t.Run(construct, func(t *testing.T) {
			engine := &ownLinkEngine{signedIn: time.Now(), unreadable: construct}
			res, audit := asksForALink(t, engine, ownSession, "v1:identity:user:caller")
			require.Equal(t, []any{false, int32(CodeUnavailable), "session_check_unavailable", ""}, []any{res.OK, res.Code, res.Reason, res.EnrolmentURL})
			require.Equal(t, "identity admin: the session could not be checked just now; try again", res.ErrorMessage)
			require.Len(t, audit.events, 1)
			require.Equal(t, []any{identity.AuditOutcomeFailure, "session_check_unavailable"}, []any{audit.events[0].Outcome, audit.events[0].FailureReason})
			require.Zero(t, engine.sent("mutation "))
		})
	}
}

// WHOEVER CAME BY A LINK IS TOLD WHAT TO DO FIRST. They get no link for themselves until
// their address was shown (component/memql, address_not_shown.go), however they signed in. A
// refusal that asks for a new touch would send them to one that changes nothing.
func TestALinkForOneselfWaitsForTheAddressToBeShown(t *testing.T) {
	for _, ago := range []time.Duration{time.Minute, time.Hour} {
		engine := &ownLinkEngine{signedIn: time.Now().Add(-ago), byALink: true}
		res, audit := asksForALink(t, engine, ownSession, "v1:identity:user:caller")
		refusal := memqlengine.ErrOwnAddressNotShown
		require.Equal(t, []any{false, refusal.Status, refusal.Code, ""}, []any{res.OK, res.Code, res.Reason, res.EnrolmentURL}, "signed in %s ago", ago)
		require.Equal(t, "identity admin: "+refusal.Sentence, res.ErrorMessage)
		require.Len(t, audit.events, 1)
		require.Equal(t, []any{"enrolment_link_issued", identity.AuditOutcomeBlocked, refusal.Code}, []any{audit.events[0].Action, audit.events[0].Outcome, audit.events[0].FailureReason})
		require.Zero(t, engine.sent("mutation "))
	}
}
