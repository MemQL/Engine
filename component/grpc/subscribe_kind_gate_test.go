package memql

// Non-graph subscription kinds are owner/admin-only (memql#4311).
//
// TELEMETRY, MESSAGE and AI_STREAM carry node-level events with no row
// owner to decide by, so the fan-out row gate has nothing to ask about
// them -- there is no row. ALL (`#`) is worse than either: it includes
// every graph topic AND every node-level one. They are decided against the
// one thing they do have, the caller's role: when a subscription is taken,
// and for each event by the role the stream has then.

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

func subscribeAs(t *testing.T, role auth.Role, kind memqlv1.SubscriptionKind) (*streamSession, *recordingClientStream) {
	t.Helper()
	return subscribeAsLogging(t, role, kind, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// subscribeAsLogging is subscribeAs writing the node's log to logger, where a
// refusal's sentence is.
func subscribeAsLogging(t *testing.T, role auth.Role, kind memqlv1.SubscriptionKind, logger *slog.Logger) (*streamSession, *recordingClientStream) {
	t.Helper()
	rec := newRecordingClientStream(context.Background())
	svc := &service{logger: logger}
	s := newTestStreamSession(svc, rec)
	s.accessMu.Lock()
	s.access = &auth.AccessContext{UserId: "u1", Role: role}
	s.accessLoaded = true
	s.accessMu.Unlock()

	err := s.handleSubscribe(
		&memqlv1.MemqlClientMessage{MessageId: "m1"},
		&memqlv1.SubscribeMsg{SubscriptionId: "sub-1", Kind: kind},
	)
	require.NoError(t, err, "a refusal is a developer error, not a reason to tear the stream down")
	return s, rec
}

func subscriptionOutcome(t *testing.T, rec *recordingClientStream) (kind string, message string) {
	t.Helper()
	for _, m := range rec.snapshot() {
		ev := m.GetEvent()
		if ev == nil {
			continue
		}
		fields := ev.GetPayload().GetFields()
		if s := fields["status"]; s != nil {
			kind = s.GetStringValue()
		}
		if s := fields["message"]; s != nil {
			message = s.GetStringValue()
		}
	}
	return kind, message
}

func subscriptionCount(s *streamSession) int {
	n := 0
	s.subscriptions.Range(func(any, any) bool { n++; return true })
	return n
}

// A reader is refused every non-graph kind, and no subscription is left
// behind -- a refusal that still registers the bus subscription refuses
// nothing at all.
func TestNonGraphSubscriptionKindsAreRefusedBelowAdmin(t *testing.T) {
	kinds := map[string]memqlv1.SubscriptionKind{
		"ALL":       memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL,
		"TELEMETRY": memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_TELEMETRY,
		"MESSAGE":   memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_MESSAGE,
	}
	for name, kind := range kinds {
		for _, role := range []auth.Role{auth.RoleReader, auth.RoleWriter, auth.RoleDeveloper} {
			t.Run(name+"/"+string(role), func(t *testing.T) {
				log := &logLines{}
				s, rec := subscribeAsLogging(t, role, kind, log.logger())
				status, _ := subscriptionOutcome(t, rec)
				require.Equal(t, "error", status,
					"%s subscribed to %s and was not refused. These kinds carry node-level events "+
						"with no row owner to gate on, and ALL includes every graph topic.", role, name)
				// The code is the event's own field and the reason is on the
				// node's log under its reference; the message is
				// the fixed one.
				ref := subscriptionError(t, rec, codes.PermissionDenied)
				loggedOnce(t, log, ref, "INFO", "restricted to the owner and admin roles")
				require.Zero(t, subscriptionCount(s),
					"the subscription was registered anyway, so the refusal refused nothing")
			})
		}
	}
}

// Owner and admin keep them -- the cockpit is an operator console.
func TestNonGraphSubscriptionKindsAreAllowedForOwnerAndAdmin(t *testing.T) {
	authtest.BothWays(t, nonGraphSubscriptionKindsAreAllowedForOwnerAndAdmin)
}

func nonGraphSubscriptionKindsAreAllowedForOwnerAndAdmin(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleOwner, actsAs("admin")} {
		t.Run(string(role), func(t *testing.T) {
			s, rec := subscribeAs(t, role, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL)
			status, _ := subscriptionOutcome(t, rec)
			require.Equal(t, "subscribed", status, "%s was refused an ALL subscription", role)
			require.Equal(t, 1, subscriptionCount(s))
		})
	}
}

// GRAPH_EVENTS is unaffected for every role: it is gated per-row at
// fan-out instead (memql#4309), which is a finer answer than a role check
// and the one the read path already gives.
func TestGraphSubscriptionsAreUnaffectedByTheKindGate(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleReader, auth.RoleWriter} {
		t.Run(string(role), func(t *testing.T) {
			s, rec := subscribeAs(t, role, memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS)
			status, _ := subscriptionOutcome(t, rec)
			require.Equal(t, "subscribed", status,
				"a %s was refused a GRAPH_EVENTS subscription; graph events are gated per row at "+
					"fan-out, not by role", role)
			require.Equal(t, 1, subscriptionCount(s))
		})
	}
}

// A stream that has resolved NO identity holds no role, so it cannot hold
// owner or admin. Fail closed (memql#2801: a missing AccessContext denies).
func TestNonGraphSubscriptionIsRefusedForAnUnresolvedStream(t *testing.T) {
	rec := newRecordingClientStream(context.Background())
	svc := &service{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s := newTestStreamSession(svc, rec)

	require.NoError(t, s.handleSubscribe(
		&memqlv1.MemqlClientMessage{MessageId: "m1"},
		&memqlv1.SubscribeMsg{SubscriptionId: "sub-1", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL},
	))
	status, _ := subscriptionOutcome(t, rec)
	require.Equal(t, "error", status, "a stream with no resolved access context was granted ALL")
	require.Zero(t, subscriptionCount(s))
}

// REGRESSION: the gate must resolve the identity, not read whatever has
// been resolved so far.
//
// handleMessage does not call ensureAccess before dispatching, so a stream
// whose FIRST message is a Subscribe has s.access == nil. A gate reading
// currentAccess() there refuses a legitimate owner -- for the ORDER they
// sent their messages in, which is not an authorization fact about them.
// The first version of this gate did exactly that, and every test above
// missed it because they all pre-populate s.access.
func TestNonGraphSubscriptionResolvesTheIdentityRatherThanReadingIt(t *testing.T) {
	authtest.RolesDecide(t)
	rec := newRecordingClientStream(
		auth.ContextWithClaims(context.Background(), map[string]any{
			"sub": "u1", "email": "owner@example.com", "role": "owner",
		}),
	)
	svc := &service{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s := newTestStreamSession(svc, rec)
	// Deliberately NOT pre-populating s.access: this is a stream that has
	// dispatched nothing yet, which is the state handleMessage leaves it in.

	require.NoError(t, s.handleSubscribe(
		&memqlv1.MemqlClientMessage{MessageId: "m1"},
		&memqlv1.SubscribeMsg{SubscriptionId: "sub-1", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL},
	))

	status, message := subscriptionOutcome(t, rec)
	require.Equal(t, "subscribed", status,
		"an owner whose FIRST stream message was the subscribe was refused (%s). The role is a "+
			"fact about the caller, not about which message they sent first.", message)
	require.Equal(t, 1, subscriptionCount(s))
}

// AN EVENT THAT IS NO ROW has no kind to say who is told of it, so it goes to
// whoever is the owner or an administrator at that moment. A subscription to one is
// taken from them alone, as the tests above say, and it lives on when the stream is
// given another token, for the role its person has by then or for somebody else. What
// it brings goes by the role the stream has now.
func TestAnEventThatIsNoRowGoesToWhoeverIsAnAdministratorNow(t *testing.T) {
	authtest.BothWays(t, anEventThatIsNoRowGoesToWhoeverIsAnAdministratorNow)
}

func anEventThatIsNoRowGoesToWhoeverIsAnAdministratorNow(t *testing.T) {
	if auth.PlacesDecide() {
		authtest.EverybodyIs(t, auth.PlaceMember) // what they may do their row says, below
	}
	issue, v := newRotateAuthFixture(t)
	happened := []events.Event{
		{Topic: "telemetry.channel.fill", Kind: events.KindTelemetry, Payload: map[string]any{"channel": "engine", "depth": 3}},
		{Topic: events.TopicSessionOpened, Kind: events.KindSessionOpened, Payload: map[string]any{"email": "somebody@example.test"}},
		{Topic: "graph.rebuilt", Payload: map[string]any{"concept": "v1:identity:user"}},
	}
	for _, kind := range []memqlv1.SubscriptionKind{
		memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL,
		memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_DOMAIN_EVENTS,
		memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_UNSPECIFIED,
	} {
		t.Run(kind.String(), func(t *testing.T) {
			rec := newRecordingClientStream(context.Background())
			svc, now := &service{logger: testLogger(), verifier: v}, ""
			if auth.PlacesDecide() { // there their row says it, and not their token
				svc.identityResolver = auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) { return aRowOf(now), nil }), nil)
			}
			s := newTestStreamSession(svc, rec)
			told := func() int {
				before := len(notificationsOf(t, rec))
				for _, event := range happened {
					s.handleBusEvent(event)
				}
				return len(notificationsOf(t, rec)) - before
			}
			becomes := func(role auth.Role) {
				now = string(role)
				require.NoError(t, s.handleRotateAuth(&memqlv1.MemqlClientMessage{MessageId: "rotate"},
					&memqlv1.RotateAuthMsg{AccessToken: issue("v1:identity:user:ana", "ana@example.test", string(role))}))
				if auth.PlacesDecide() {
					role = actsAs(now)
				}
				require.Equal(t, role, s.currentAccess().Role)
			}

			becomes(auth.RoleAdmin)
			require.NoError(t, s.handleSubscribe(&memqlv1.MemqlClientMessage{MessageId: "subscribe"},
				&memqlv1.SubscribeMsg{SubscriptionId: "sub-1", Kind: kind, Filter: "#"}))
			require.Equal(t, 1, subscriptionCount(s))
			require.Equal(t, len(happened), told(), "an administrator was not told")
			for _, role := range []auth.Role{auth.RoleDeveloper, auth.RoleWriter, auth.RoleReader} {
				becomes(role)
				require.Zero(t, told(), "somebody who is a %s now was told what is for whoever runs the node", role)
			}
			becomes(auth.RoleOwner)
			require.Equal(t, len(happened), told(), "the owner was not told")
		})
	}
}
