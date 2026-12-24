package memql

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
)

// app_run_standing_test.go -- the stream of an app's run, which acts for a person.
//
// What its token says of itself is that person's id and the run's label. It names no
// session and has no counter, and it lasts for hours. So what is asked about it is the
// person: whether they are active, and whether their role is the one the stream acts with.

// appRunToken is what an app's run for the fixture's person comes with.
func (f *streamStandingFixture) appRunToken(t *testing.T) string {
	t.Helper()
	return f.appRunTokenFor(t, streamStandingUser)
}

func (f *streamStandingFixture) appRunTokenFor(t *testing.T, person string) string {
	t.Helper()
	token, _, err := f.iss.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{Subject: person, Label: "app-session:run-1"}, time.Now().UTC())
	require.NoError(t, err)
	return token
}

// onAppRun is a session on a stream that the interceptor let in with an app's token.
func (f *streamStandingFixture) onAppRun(t *testing.T, token string, resolver *auth.IdentityResolver) (*streamSession, *captureStream) {
	t.Helper()
	admitted := &captureHandler{}
	require.NoError(t, NewServiceAccountStreamInterceptor(fallthroughInterceptor, f.v, nil)(nil, streamWithAuthHeader("Bearer "+token), theStream, admitted.handle))
	claims, _ := auth.ClaimsFromContext(admitted.gotCtx)
	require.Equal(t, "system", claims["role"], "a machine's claims stand in for the token's own")
	sess, sent := newSessionForRotate(&service{verifier: f.v, identityResolver: resolver})
	sent.ctx = admitted.gotCtx
	return sess, sent
}

// ExecuteShaped is the person's row, for whoever resolves the role that a caller acts with.
func (r *streamRows) ExecuteShaped(context.Context, string) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, active := r.epochs[streamStandingUser]; !active || r.unreadable != nil {
		return nil, r.unreadable
	}
	return map[string]any{"role": r.role}, nil
}

// whatTheirRowSays resolves a caller from one person's row. What is on it by then is a role,
// an error, or nil where nobody active has it. A stream reads the row when it opens. Whoever
// reads it again wants what is stored, and not an answer that this node kept.
func whatTheirRowSays(t *testing.T, row *any) *auth.IdentityResolver {
	reads := 0
	return auth.NewIdentityResolver(auth.QueryRunnerFunc(func(ctx context.Context, _ string) (any, error) {
		reads++
		assert.True(t, reads == 1 || memqlengine.FreshReadFromContext(ctx), "it may be an answer that this node kept")
		switch now := (*row).(type) {
		case string:
			return map[string]any{"role": now}, nil
		case error:
			return nil, now
		}
		return nil, nil
	}), nil)
}

// AN APP'S RUN IS LET IN FOR SOMEBODY WHO MAY STILL ACT. A service account acts for nobody
// who could be suspended, and nobody is asked about it.
func TestAnAppsRunIsLetInWhileItsPersonIsActive(t *testing.T) {
	d := newDoorServer(t)
	network, run := d.network(t), "Bearer "+d.appRunToken(t)
	machine, _, err := d.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate"}, time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, greeted(t, network, run))
	require.NoError(t, greeted(t, network, "Bearer "+machine))
	for _, tc := range []struct {
		name    string
		arrange func(*streamRows)
		code    codes.Code
		reason  string
		counted [2]string
	}{
		{"its person is suspended", func(r *streamRows) { delete(r.epochs, streamStandingUser) }, codes.Unauthenticated, "account_not_active", [2]string{metrics.ReasonPersonInactive, metrics.CodeUnauthenticated}},
		{"their row cannot be read", func(r *streamRows) { r.unreadable = errors.New("statement timeout") }, codes.Unavailable, "session_check_unavailable", [2]string{metrics.ReasonRevocationCheckError, metrics.CodeUnavailable}},
	} {
		d.rows.set(asBefore)
		d.rows.set(tc.arrange)
		before := metrics.AuthRejectValue(metrics.SurfaceGRPC, tc.counted[0], tc.counted[1])
		code, reason := refusedAs(t, network, run)
		assert.Equal(t, tc.code, code, tc.name)
		assert.Equal(t, tc.reason, reason, tc.name)
		assert.Equal(t, before+1, metrics.AuthRejectValue(metrics.SurfaceGRPC, tc.counted[0], tc.counted[1]), tc.name)
		require.NoError(t, greeted(t, network, "Bearer "+machine), "a service account, and %s", tc.name)
	}
	assert.Zero(t, d.rows.reads(), "a session was asked about, and neither of the two has one")
}

// ITS STREAM ENDS WHEN THEY MAY NOT, or not as it does. Nothing is sent on it here.
func TestAnAppsRunEndsWithWhatItsPersonMayDo(t *testing.T) {
	running := &serviceRef{}
	d := newDoorServer(t, func(srv *Server) {
		srv.serviceRef = running
		srv.SetStandingRecheckInterval(20 * time.Millisecond)
	})
	running.svc.identityResolver = auth.NewIdentityResolver(d.rows, nil)
	network := d.network(t)
	for name, tc := range map[string]struct {
		change func(*streamRows)
		reason string
	}{
		"they are suspended":        {func(r *streamRows) { delete(r.epochs, streamStandingUser) }, "account_not_active"},
		"they are given less to do": {func(r *streamRows) { r.role = "reader" }, "token_revoked"},
	} {
		t.Run(name, func(t *testing.T) {
			d.rows.set(asBefore)
			stream, err := openAs(t, network, "Bearer "+d.appRunToken(t))
			require.NoError(t, err)
			require.NoError(t, stream.Send(everyMessage()["my_access"]))
			answer, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, "admin", answer.GetMyAccessResult().GetRole(), "what it acts with")
			before := d.rows.peopleRead()
			require.Eventually(t, func() bool { return d.rows.peopleRead() >= before+3 }, generous, time.Millisecond, "nobody asks about them")
			require.NoError(t, hello(stream), "it ended while they may act")

			d.rows.set(tc.change)
			answer, err = stream.Recv()
			require.Nil(t, answer)
			publicStreamStatus(t, err, codes.Unauthenticated, tc.reason)
		})
	}
}

// WHAT IS ASKED ABOUT IT, and what is said of each answer. A row that cannot be read says
// nothing about anybody.
func TestAnAppsRunActsWithTheRoleItsPersonHas(t *testing.T) {
	f := newStreamStandingFixture(t)
	for _, tc := range []struct {
		name        string
		role        any // what is on the person's row by then: a role, nobody, or an error
		says        error
		unavailable bool
	}{
		{name: "the same role", role: "admin"},
		{name: "a lower one", role: "reader", says: verifier.ErrTokenSuperseded},
		{name: "a higher one", role: "owner", says: verifier.ErrTokenSuperseded},
		{name: "nobody who is active", says: verifier.ErrPersonInactive},
		{name: "a row that cannot be read", role: errors.New("statement timeout"), unavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := any("admin")
			sess, sent := f.onAppRun(t, f.appRunToken(t), whatTheirRowSays(t, &role))
			ac := sess.ensureAccess(sent.Context())
			require.Equal(t, auth.RoleAdmin, ac.Role, "it acts as its person")
			request := sess.bindCaller(sent.Context(), ac)
			require.NoError(t, auth.CredentialStands(request))

			role = tc.role
			for where, err := range map[string]error{"the stream": sess.standingOfCurrentCredential(sent.Context()), "a request": auth.CredentialStands(request)} {
				if tc.unavailable {
					assert.Equal(t, codes.Unavailable, status.Code(verifier.StandingStatus(err)), "%s: %v", where, err)
					assert.False(t, verifier.StandingRefused(err), "%s: %v", where, err)
					continue
				}
				assert.ErrorIs(t, err, tc.says, where)
			}
		})
	}

	// A token may name its person by the bare id. A role is found by the whole one, so such a
	// run has none of theirs, and there is nothing to compare.
	t.Run("named by the bare id", func(t *testing.T) {
		bare, role := memqlengine.BareShortId(streamStandingUser), any("admin")
		f.rows.set(func(r *streamRows) { r.epochs[bare] = 0 })
		sess, sent := f.onAppRun(t, f.appRunTokenFor(t, bare), whatTheirRowSays(t, &role))
		ac := sess.ensureAccess(sent.Context())
		require.Equal(t, auth.RoleReader, ac.Role)
		request := sess.bindCaller(sent.Context(), ac)
		assert.NoError(t, sess.standingOfCurrentCredential(sent.Context()))
		assert.NoError(t, auth.CredentialStands(request))

		f.rows.set(func(r *streamRows) { delete(r.epochs, bare) })
		assert.ErrorIs(t, sess.standingOfCurrentCredential(sent.Context()), verifier.ErrPersonInactive)
		assert.ErrorIs(t, auth.CredentialStands(request), verifier.ErrPersonInactive)
	})
}
