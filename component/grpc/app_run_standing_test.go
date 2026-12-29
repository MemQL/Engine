package memql

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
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

// serviceAccountToken is what a machine comes with that runs for nobody.
func (f *streamStandingFixture) serviceAccountToken(t *testing.T) string {
	t.Helper()
	token, _, err := f.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate"}, time.Now().UTC())
	require.NoError(t, err)
	return token
}

// onAppRun is a session on a stream that the interceptor let in with an app's token, or
// with a service account's.
func (f *streamStandingFixture) onAppRun(t *testing.T, token string, resolver *auth.IdentityResolver) (*streamSession, *captureStream) {
	t.Helper()
	admitted := &captureHandler{}
	require.NoError(t, NewServiceAccountStreamInterceptor(fallthroughInterceptor, f.v, nil)(nil, streamWithAuthHeader("Bearer "+token), theStream, admitted.handle))
	claims, _ := auth.ClaimsFromContext(admitted.gotCtx)
	assert.NotContains(t, claims, "role", "which role it has is not the token's to say")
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
	return aRowOf(r.role), nil
}

// aRowOf is the row of somebody active with a role. Where places decide an admin is a Manager,
// and whoever is less is a member.
func aRowOf(role string) map[string]any {
	row := map[string]any{"role": role, "active": true}
	if auth.PlacesDecide() && role == "admin" {
		row["place"] = "manager"
	}
	return row
}

// actsAs is the role that somebody with this row acts with.
func actsAs(role string) auth.Role { return auth.StoredRole(aRowOf(role)) }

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
			return aRowOf(now), nil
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
	authtest.BothWays(t, anAppsRunEndsWithWhatItsPersonMayDo)
}

func anAppsRunEndsWithWhatItsPersonMayDo(t *testing.T) {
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
			require.EqualValues(t, actsAs("admin"), answer.GetMyAccessResult().GetRole(), "what it acts with")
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
	authtest.BothWays(t, anAppsRunActsWithTheRoleItsPersonHas)
}

func anAppsRunActsWithTheRoleItsPersonHas(t *testing.T) {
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
			require.Equal(t, actsAs("admin"), ac.Role, "it acts as its person")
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

	// They are suspended after they were found active, and before their role is read.
	t.Run("suspended meanwhile", func(t *testing.T) {
		role, suspends := "admin", false
		sess, sent := f.onAppRun(t, f.appRunToken(t), auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			if suspends {
				f.rows.set(func(r *streamRows) { delete(r.epochs, streamStandingUser) })
			}
			return aRowOf(role), nil
		}), nil))
		require.NotNil(t, sess.ensureAccess(sent.Context()))
		role, suspends = "reader", true
		assert.ErrorIs(t, sess.standingOfCurrentCredential(sent.Context()), verifier.ErrPersonInactive)
		f.rows.set(asBefore)
	})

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

// aPersonsRow resolves a caller from one person's row, which is a payload, nobody or an
// error.
func aPersonsRow(row any) *auth.IdentityResolver {
	return auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
		if err, failed := row.(error); failed {
			return nil, err
		}
		return row, nil
	}), nil)
}

// WHO WROTE IT. What an app's run stores names its person as their own session does: by the
// address on their row, and by their id where there is no address to read. A service account
// has no person and goes by a name of its own.
func TestWhatAnAppsRunStoresNamesItsPerson(t *testing.T) {
	authtest.BothWays(t, whatAnAppsRunStoresNamesItsPerson)
}

func whatAnAppsRunStoresNamesItsPerson(t *testing.T) {
	f := newStreamStandingFixture(t)
	const address = "somebody@example.test"
	bare := memqlengine.BareShortId(streamStandingUser)
	for name, tc := range map[string]struct {
		token string
		row   any
		wrote string
	}{
		"its person has an address":   {f.appRunToken(t), map[string]any{"role": "admin", "primaryEmail": address, "active": true}, address},
		"its person has none":         {f.appRunToken(t), map[string]any{"role": "admin", "active": true}, streamStandingUser},
		"their row could not be read": {f.appRunToken(t), errors.New("statement timeout"), streamStandingUser},
		"named by the bare id":        {f.appRunTokenFor(t, bare), map[string]any{"role": "admin", "primaryEmail": address, "active": true}, bare},
		"a service account":           {f.serviceAccountToken(t), nil, "service-account@memql.internal"},
	} {
		t.Run(name, func(t *testing.T) {
			f.rows.set(func(r *streamRows) { r.epochs[bare] = 0 })
			sess, sent := f.onAppRun(t, tc.token, aPersonsRow(tc.row))
			request, _ := sess.callerContext()
			assert.Equal(t, tc.wrote, auth.ActorFromContext(request))

			is, _ := auth.ClaimsFromContext(request)
			opened, _ := auth.ClaimsFromContext(sent.Context())
			for _, claim := range []string{"sub", "class", "label"} {
				assert.NotEmpty(t, is[claim], claim)
				assert.Equal(t, opened[claim], is[claim], claim)
			}
			assert.NotContains(t, is, "role")
		})
	}
}

// ON ANOTHER NODE an app's run is what it is here. A call that this node passes on says with
// what kind of credential it came and until when that is good. So whoever carries it out
// refuses the program the same, with the same sentence, writes the same name under what it
// stores, and does nothing more for it once its token has ended. It starts no work that goes
// on without it.
func TestAnAppsRunIsOneOnTheNodeThatCarriesItsCallOut(t *testing.T) {
	authtest.BothWays(t, anAppsRunIsOneOnTheNodeThatCarriesItsCallOut)
}

func anAppsRunIsOneOnTheNodeThatCarriesItsCallOut(t *testing.T) {
	f := newStreamStandingFixture(t)
	sess, _ := f.onAppRun(t, f.appRunToken(t), aPersonsRow(map[string]any{"role": "owner", "active": true, "primaryEmail": "somebody@example.test"}))
	here, _ := sess.callerContext()

	says, _ := auth.ForwardedAuthorityFromContext(here)
	actor, err := auth.VerifyForwardedAuthority(says, time.Now())
	require.NoError(t, err)
	there := auth.BindForwardedContext(context.Background(), says.Principal().Claims, actor, says)
	require.True(t, actor.IsClusterOwner(), "it acts with its person's role")

	const sentence = "a program that runs for a person acts for them and does not decide who may do what"
	for where, ctx := range map[string]context.Context{"here": here, "there": there} {
		refused := auth.MayChangeAuthority(ctx)
		assert.True(t, auth.IsPersonSessionRequired(refused), "%s: %v", where, refused)
		assert.ErrorContains(t, refused, sentence, where)
		assert.Equal(t, "somebody@example.test", auth.ActorFromContext(ctx), "%s: who wrote it", where)
		_, err := auth.CaptureExecutionAuthority(ctx)
		assert.Error(t, err, "%s: work that goes on without it", where)
	}

	ends := sess.currentCredential().ExpiresAt.Add(verifier.TokenLeeway)
	_, err = auth.VerifyForwardedAuthority(says, ends.Add(-time.Second))
	assert.NoError(t, err)
	_, err = auth.VerifyForwardedAuthority(says, ends)
	assert.ErrorIs(t, err, auth.ErrForwardAuthorityExpired)
}

// THE END OF A PROGRAM'S STREAM IS TOLD AND COUNTED as the refusal of a new one is, whose
// token has ended too. This test comes before the next one, whose streams end while others
// run.
func TestTheEndOfAProgramsStreamIsCounted(t *testing.T) {
	f := newStreamStandingFixture(t)
	counted := func() float64 {
		return metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonInvalidToken, metrics.CodeUnauthenticated)
	}
	const lasts = time.Hour
	refused := status.Error(codes.Unauthenticated, verifier.GenericRejectMessage).Error()
	for class, issue := range map[string]func(identity.ServiceAccountIssueInput, time.Time) (string, time.Time, error){
		verifier.ClassAppSession: f.iss.IssueAppSessionAccessToken, verifier.ClassServiceAccount: f.iss.IssueServiceAccountAccessToken,
	} {
		t.Run(class, func(t *testing.T) {
			opens := func(issued time.Time) (context.Context, error) {
				token, _, err := issue(identity.ServiceAccountIssueInput{Subject: streamStandingUser, Label: "gate", TTLOverride: lasts}, issued)
				require.NoError(t, err)
				served := &captureHandler{}
				err = NewServiceAccountStreamInterceptor(verifier.StreamInterceptor(f.v, nil), f.v, nil)(nil, streamWithAuthHeader("Bearer "+token), theStream, served.handle)
				return served.gotCtx, err
			}
			now := time.Now().UTC()
			open, err := opens(now)
			require.NoError(t, err)
			credential, _ := verifier.VerifiedFromContext(open)
			require.Equal(t, class, credential.Class)
			credential.ExpiresAt = now.Add(-verifier.TokenLeeway)
			open, hangUp := context.WithCancel(open)
			defer hangUp()

			before := counted()
			assert.EqualError(t, awaitEnd(t, runStream(&service{verifier: f.v, standingInterval: math.MaxInt64}, &captureStream{ctx: open}), generous), refused)
			assert.Equal(t, before+1, counted(), "a stream that ended")
			_, err = opens(now.Add(-verifier.TokenLeeway - lasts))
			assert.EqualError(t, err, refused)
			assert.Equal(t, before+2, counted(), "and one that did not open")
		})
	}
}

// A PROGRAM'S STREAM ENDS WITH ITS TOKEN.
//
// The open stream of an app's run, or of a service account, takes no other token, so the
// one that it was opened with says how long it lasts. Once that one opens no stream any
// more, the open one is over too, and is told what a new one is told. The node sees to it
// by its own clock: nothing is sent here, no row can be read, and the node asks nothing else
// about an open stream. A person renews their token, and their stream goes on.
//
// The streams open here, and what became of them is looked at when the tests after this one
// have ended. So they have time to open, and nobody waits for them to end.
func TestAProgramsStreamEndsWithItsToken(t *testing.T) {
	d := newDoorServer(t, func(srv *Server) { srv.SetStandingRecheckInterval(math.MaxInt64) })
	network := d.network(t)
	// The tokens have ended, and are taken for another eleven or twelve seconds.
	const lasts = time.Hour
	over := time.Now().UTC().Add(12 * time.Second).Truncate(time.Second)
	issued := over.Add(-verifier.TokenLeeway - lasts)
	run, _, err := d.iss.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{Subject: streamStandingUser, Label: "app-session:run-1", TTLOverride: lasts}, issued)
	require.NoError(t, err)
	machine, _, err := d.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate", TTLOverride: lasts}, issued)
	require.NoError(t, err)
	person, _, err := d.iss.IssueAccessToken(identity.IssueInput{UserId: streamStandingUser, SessionId: streamStandingSession, Role: "admin", TTLOverride: lasts}, issued)
	require.NoError(t, err)

	ctx, hangUp := context.WithCancel(context.Background())
	t.Cleanup(hangUp)
	served := func(token string) memqlv1.MemqlService_StreamClient {
		stream, err := network.Stream(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token))
		require.NoError(t, err)
		require.NoError(t, hello(stream), "its token was taken")
		return stream
	}
	type ending struct {
		whose string
		at    time.Time
		says  error
	}
	theirs, endings := served(person), make(chan ending, 2)
	programs := map[string]string{"an app's run": run, "a service account": machine}
	for whose, token := range programs {
		stream := served(token)
		go func() {
			_, err := stream.Recv()
			endings <- ending{whose, time.Now(), err}
		}()
	}
	d.rows.set(func(r *streamRows) { r.unreadable = errors.New("statement timeout") })

	t.Parallel() // the tests after this one go on
	time.Sleep(time.Until(over))
	for range programs {
		select {
		case ended := <-endings:
			t.Run(ended.whose, func(t *testing.T) {
				assert.WithinRange(t, ended.at, over, over.Add(generous), "it lasts as long as its token is taken")
				publicStreamStatus(t, ended.says, codes.Unauthenticated, "")
				code, reason := refusedAs(t, network, "Bearer "+programs[ended.whose])
				assert.Equal(t, codes.Unauthenticated, code, "a new stream")
				assert.Empty(t, reason, "a new stream")
			})
		case <-time.After(generous):
			t.Fatal("a program's stream goes on without its token")
		}
	}
	assert.NoError(t, hello(theirs), "their own stream ended")
}

// IT IS SO FOR THESE TWO AND FOR NOBODY ELSE. About every other credential the rows are
// asked and nothing more, also when the token that it came with ended long ago.
func TestOnlyAProgramsStreamGoesByTheEndOfItsToken(t *testing.T) {
	f := newStreamStandingFixture(t)
	sess, sent := f.sessionOn(t, f.token(t, 0))
	now := time.Now()
	for class, ends := range map[string]bool{
		verifier.ClassAppSession: true, verifier.ClassServiceAccount: true,
		"": false, verifier.ClassUser: false, verifier.ClassAssistant: false, verifier.ClassNode: false, identity.ClassBadge: false, auth.RoleTestClass: false,
	} {
		stands := func(end time.Time) error {
			return sess.standingOf(sent.Context(), &verifier.VerifiedClaims{
				UserId: streamStandingUser, SessionId: streamStandingSession, Source: verifier.SourceJWT, Class: class, ExpiresAt: end}, nil)
		}
		assert.NoError(t, stands(now.Add(time.Minute-verifier.TokenLeeway)), "%q: while its token is taken", class)
		for _, end := range []time.Time{now.Add(-verifier.TokenLeeway), now.Add(-24 * time.Hour), {}} {
			if err := stands(end); ends {
				assert.ErrorIs(t, err, verifier.ErrTokenExpired, "%q: %s", class, end)
			} else {
				assert.NoError(t, err, "%q: %s", class, end)
			}
		}
	}

	// The person's own stream, which the node asks about again and again here.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	admitted, _ := verifier.VerifiedFromContext(sent.Context())
	theirs := *admitted
	theirs.ExpiresAt = now.Add(-24 * time.Hour)
	done := runStream(&service{verifier: f.v, standingInterval: 20 * time.Millisecond}, &captureStream{ctx: verifier.AttachToContext(ctx, &theirs)})
	staysOpenUntilRead(t, f.rows, f.rows.reads()+3, done)
}
