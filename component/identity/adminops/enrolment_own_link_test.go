package adminops

import (
	"cmp"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// enrolment_own_link_test.go -- a link for oneself adds a passkey to one's own account, and
// so does one's own recovery key, a day later at the most. So each is given out right after
// signing in (identity.MayAddAnotherPasskey, whose own cases are in component/identity). One
// for somebody else is the caller's decision about that person, and how the caller signed in
// has nothing to do with it.

// waysToAPasskey are the two: how one is asked for, and what is given out.
var waysToAPasskey = []struct {
	action string
	ask    func(svc *Service, ctx context.Context, person string) Result
	given  func(Result) string
	looks  string
	writes int
}{
	{"enrolment_link_issued", func(svc *Service, ctx context.Context, person string) Result {
		return svc.IssueEnrolmentLink(ctx, EnrolmentLink{UserId: person})
	}, func(res Result) string { return res.EnrolmentURL }, `^https://os\.example\.test/identity/enroll#code=mql_enr_[A-Za-z0-9_-]{43}$`, 1},
	{"recovery_key_rotated", func(svc *Service, ctx context.Context, person string) Result {
		return svc.RotateRecoveryKey(ctx, person)
	}, func(res Result) string { return res.RecoveryKey }, `^mql_rec_[A-Za-z0-9_-]{43}$`, 2},
}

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
	case strings.Contains(q, " activeUsers("):
		return bundleOf(map[string]any{"id": "v1:identity:user:caller", "role": "owner", "active": true}), nil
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

// asks is the owner asking for a way in for a person, from a session.
func asks(t *testing.T, ask func(*Service, context.Context, string) Result, engine *ownLinkEngine, session, person string) (Result, *capturingAudit) {
	t.Helper()
	engine.targetRole, engine.targetID = "owner", "v1:identity:user:"+strings.TrimPrefix(cmp.Or(person, "caller"), "v1:identity:user:")
	audit := &capturingAudit{}
	svc, err := New(&Service{Engine: engine, Audit: audit,
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" }})
	require.NoError(t, err)
	return ask(svc, ContextWithSessionId(ctxAs(auth.RoleOwner), session), person), audit
}

func TestAWayInForOneselfIsGivenRightAfterSigningIn(t *testing.T) {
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
		for _, way := range waysToAPasskey {
			for _, person := range []string{"v1:identity:user:caller", "caller", ""} {
				if person == "" && way.action != "recovery_key_rotated" {
					continue // a link always names its person, and a key is the only owner's when it does not
				}
				t.Run(way.action+", "+name+", as "+person, func(t *testing.T) {
					engine := &ownLinkEngine{signedIn: time.Now().Add(-tc.ago)}
					res, audit := asks(t, way.ask, engine, tc.session, person)
					require.Len(t, audit.events, 1)
					event := audit.events[0]
					require.Equal(t, []string{way.action, "caller"}, []string{event.Action, memqlengine.BareShortId(event.TargetId)})
					if tc.given {
						require.True(t, res.OK, res.ErrorMessage)
						require.Regexp(t, way.looks, way.given(res))
						require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
						require.Equal(t, way.writes, engine.sent("mutation "))
						return
					}
					require.Equal(t, []any{false, int32(CodePermissionDenied), "fresh_sign_in_required", ""}, []any{res.OK, res.Code, res.Reason, way.given(res)})
					require.Equal(t, "identity admin: sign in again with a passkey you have, or with a sign-in letter, and try this again within five minutes", res.ErrorMessage)
					require.Equal(t, []any{identity.AuditOutcomeBlocked, "fresh_sign_in_required"}, []any{event.Outcome, event.FailureReason})
					require.Zero(t, engine.sent("mutation "), "one was written that nobody was given")
				})
			}
		}
	}
}

// ONE FOR SOMEBODY ELSE asks nothing about a sign-in: neither the caller's session nor
// anybody's passkeys are read for it.
func TestAWayInForSomebodyElseGoesByNoSignIn(t *testing.T) {
	for _, way := range waysToAPasskey {
		for _, session := range []string{ownSession, ""} {
			engine := &ownLinkEngine{signedIn: time.Now().Add(-24 * time.Hour)}
			res, _ := asks(t, way.ask, engine, session, "v1:identity:user:target")
			require.True(t, res.OK, res.ErrorMessage)
			require.NotEmpty(t, way.given(res))
			require.Zero(t, engine.sent("signInIdentitiesForUser")+engine.sent("authSessionByIdSystem"))
		}
	}
}

// WHAT CANNOT BE READ GIVES NOTHING, AND REFUSES NOBODY. The caller is told to try again,
// under a code of its own, and the trail says that it failed and not that somebody was
// stopped.
func TestAWayInForOneselfThatCannotBeCheckedIsNotRefused(t *testing.T) {
	for _, way := range waysToAPasskey {
		for _, construct := range []string{"signInIdentitiesForUser", "authSessionByIdSystem"} {
			t.Run(way.action+", "+construct, func(t *testing.T) {
				engine := &ownLinkEngine{signedIn: time.Now(), unreadable: construct}
				res, audit := asks(t, way.ask, engine, ownSession, "v1:identity:user:caller")
				require.Equal(t, []any{false, int32(CodeUnavailable), "session_check_unavailable", ""}, []any{res.OK, res.Code, res.Reason, way.given(res)})
				require.Equal(t, "identity admin: the session could not be checked just now; try again", res.ErrorMessage)
				require.Len(t, audit.events, 1)
				require.Equal(t, []any{identity.AuditOutcomeFailure, "session_check_unavailable"}, []any{audit.events[0].Outcome, audit.events[0].FailureReason})
				require.Zero(t, engine.sent("mutation "))
			})
		}
	}
}

// WHOEVER CAME BY A LINK IS TOLD WHAT TO DO FIRST. They get neither for themselves until their
// address was shown (component/memql, address_not_shown.go), however they signed in. A
// refusal that asks for a new touch would send them to one that changes nothing.
func TestAWayInForOneselfWaitsForTheAddressToBeShown(t *testing.T) {
	for _, way := range waysToAPasskey {
		for _, ago := range []time.Duration{time.Minute, time.Hour} {
			engine := &ownLinkEngine{signedIn: time.Now().Add(-ago), byALink: true}
			res, audit := asks(t, way.ask, engine, ownSession, "v1:identity:user:caller")
			refusal := memqlengine.ErrOwnAddressNotShown
			require.Equal(t, []any{false, refusal.Status, refusal.Code, ""}, []any{res.OK, res.Code, res.Reason, way.given(res)}, "%s, signed in %s ago", way.action, ago)
			require.Equal(t, "identity admin: "+refusal.Sentence, res.ErrorMessage)
			require.Len(t, audit.events, 1)
			require.Equal(t, []any{way.action, identity.AuditOutcomeBlocked, refusal.Code}, []any{audit.events[0].Action, audit.events[0].Outcome, audit.events[0].FailureReason})
			require.Zero(t, engine.sent("mutation "))
		}
	}
}
