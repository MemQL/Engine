package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/invitation"
)

// letsIn stands in for the rules of an invitation (component/identity/invitation, page.go),
// which its own tests hold to a real engine.
type letsIn struct {
	accepted invitation.AcceptResult
	err      error
	codes    []string
	from     string
	ended    error
}

func (l *letsIn) Accept(ctx context.Context, code, sourceIP string) (invitation.AcceptResult, error) {
	l.codes, l.from, l.ended = append(l.codes, code), sourceIP, ctx.Err()
	return l.accepted, l.err
}

const invitationCode = invitation.TokenPrefix + "the-code-of-a-link"

// atInvitation is a person at the page of their invitation.
func atInvitation(t *testing.T, rules *letsIn) *connecting {
	t.Helper()
	c := newConnecting(t, acme)
	c.node.Invitations = rules
	return c
}

func (c *connecting) accepts() *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/invitation/accept", map[string]string{"code": invitationCode})
}

// ACCEPTING GIVES THE PAGE WHAT ADDS THE FIRST PASSKEY, and signs nobody in: there is no
// cookie, no session and no token. The trail says who came in by which invitation, and
// neither it nor the log holds a code.
func TestAcceptingAnInvitationGivesWhatAddsAPasskey(t *testing.T) {
	rules := &letsIn{accepted: invitation.AcceptResult{UserId: "v1:identity:user:u1", EnrolmentCode: "mql_enr_the-first-passkey", Email: "kit@example.test", InvitationId: "v1:identity:invitation:i1"}}
	c := atInvitation(t, rules)
	rec := c.accepts()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"success": true, "enrolmentCode": "mql_enr_the-first-passkey", "email": "kit@example.test"}`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	setsNoCookie(t, "an invitation", rec)
	require.Equal(t, []string{invitationCode}, rules.codes)
	require.NotEmpty(t, rules.from, "the code that adds the passkey says where it was asked for")

	event := c.lastEvent()
	require.Equal(t, "user_registered", event.Action)
	require.Equal(t, identity.AuditCategoryIdentity, event.Category)
	require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
	require.Equal(t, []string{"user", "v1:identity:user:u1", "kit@example.test"}, []string{event.TargetType, event.TargetId, event.TargetEmail})
	require.Equal(t, map[string]any{"invitationId": "v1:identity:invitation:i1", "by": "invitation_page"}, event.Detail)
	c.keepsCodesOffTheTrail()
}

// Whoever goes on with the link that let them in gets another code, and the trail does not say
// that they came in twice.
func TestGoingOnWithAnInvitationRegistersNobody(t *testing.T) {
	c := atInvitation(t, &letsIn{accepted: invitation.AcceptResult{UserId: "v1:identity:user:u1", EnrolmentCode: "mql_enr_the-first-passkey", Email: "kit@example.test", InvitationId: "v1:identity:invitation:i1", Again: true}})
	rec := c.accepts()
	require.JSONEq(t, `{"success": true, "enrolmentCode": "mql_enr_the-first-passkey", "email": "kit@example.test"}`, rec.Body.String())
	event := c.lastEvent()
	require.Equal(t, []any{"invitation_gone_on_with", identity.AuditOutcomeSuccess, "v1:identity:user:u1"}, []any{event.Action, event.Outcome, event.TargetId})
	require.Equal(t, "v1:identity:invitation:i1", event.Detail["invitationId"])
	c.keepsCodesOffTheTrail()
}

func (c *connecting) keepsCodesOffTheTrail() {
	c.t.Helper()
	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(c.t, err)
	for _, told := range []string{c.log.buf.String(), string(events)} {
		require.NotContains(c.t, told, "the-code-of-a-link")
		require.NotContains(c.t, told, "the-first-passkey")
	}
}

// EVERY LINK THAT LETS NOBODY IN GETS ONE ANSWER. The trail has the reason and which
// invitation it was, when there was one. It names neither the code nor the address.
func TestEveryInvitationThatIsOverGetsOneAnswer(t *testing.T) {
	bodies := map[string]bool{}
	for _, reason := range []string{"unknown_or_used", "lapsed", "address_in_use", "account_suspended"} {
		c := atInvitation(t, &letsIn{err: &invitation.Refused{Reason: reason, InvitationId: "v1:identity:invitation:i1"}})
		rec := c.accepts()
		answered(t, rec, http.StatusNotFound, codedShape, "invitation_over", "")
		var says map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &says))
		delete(says, "errorId")
		body, err := json.Marshal(says)
		require.NoError(t, err)
		bodies[string(body)] = true

		event := c.lastEvent()
		require.Equal(t, []string{"invitation_refused", reason}, []string{event.Action, event.FailureReason})
		require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
		require.Equal(t, []string{"invitation", "v1:identity:invitation:i1", ""}, []string{event.TargetType, event.TargetId, event.TargetEmail})
		c.keepsCodesOffTheTrail()
	}
	require.Len(t, bodies, 1, "the answers differ: %v", bodies)

	c := atInvitation(t, &letsIn{err: errors.New("the rows cannot be read")})
	rec := c.accepts()
	answered(t, rec, http.StatusInternalServerError, codedShape, "lookup_failed", "the rows cannot be read")
	require.NotContains(t, rec.Body.String(), "rows cannot")
	require.Equal(t, identity.AuditOutcomeFailure, c.lastEvent().Outcome)
	c.keepsCodesOffTheTrail()
}

// Whoever closes the page right after they pressed "Accept" is let in all the same, and not
// left half made.
func TestAcceptingGoesOnWhenThePageIsClosed(t *testing.T) {
	rules := &letsIn{}
	c := atInvitation(t, rules)
	r := httptest.NewRequest(http.MethodPost, instancePage+"/invitation/accept", strings.NewReader(`{"code": "x"}`))
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	c.send(r.WithContext(ctx))
	require.Len(t, rules.codes, 1)
	require.NoError(t, rules.ended)
}

// It is held to TLS, to an instance that has its owner and to a budget of its own for each
// address, and is there only where there is a page for it.
func TestAcceptingIsGuarded(t *testing.T) {
	rules := &letsIn{err: &invitation.Refused{Reason: "unknown_or_used"}}
	c := atInvitation(t, rules)
	c.page = "http://identity.example.test"
	answered(t, c.accepts(), http.StatusForbidden, codedShape, "insecure_transport", "")
	c.page = instancePage
	c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
	require.Equal(t, http.StatusForbidden, c.accepts().Code, "an instance without its owner")
	c.node.FirstOwner = nil
	require.Empty(t, rules.codes)

	mux := http.NewServeMux()
	c.node.Mount(mux)
	accept := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, instancePage+"/invitation/accept", strings.NewReader(`{"code": "guess"}`)))
		return w
	}
	// Each lets somebody in who then adds a passkey, in two requests of a budget that the
	// address has as well.
	most := defaultPasskeyRegisterPerHour / 2
	for range most {
		require.Equal(t, http.StatusNotFound, accept().Code)
	}
	limited := accept()
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
	require.Len(t, rules.codes, most)

	c.node.Invitations = nil
	require.Equal(t, http.StatusNotFound, c.accepts().Code)
	require.Len(t, rules.codes, most)
}

// AN ADDRESS LETS IN AS MANY AS IT CAN ADD PASSKEYS FOR, whatever the operator set for these.
func TestAnAddressAcceptsNoMoreThanItCanFinish(t *testing.T) {
	for set, most := range map[string]int{"": 30, "8": 4, "1": 1, "none": 30} {
		t.Setenv(envPasskeyRegisterPerHour, set)
		require.Equal(t, most, acceptedPerHour(), set)
	}
}
