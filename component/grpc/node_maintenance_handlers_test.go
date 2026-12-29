package memql

// Tests for handleNodeMaintenance -- the owner/admin-gated operator
// maintenance trigger (memql#1270). They prove (1) the auth gate rejects a
// non-owner/admin caller, (2) an owner/admin caller funnels into the wired
// drain handler (the same #1269 mechanism), (3) a node with no maintenance
// entrypoint reports unavailable, and (4) an unknown action is rejected.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/publicerror"
)

// fakeMaintenanceHandler records BeginDrain calls so the tests can assert
// the trigger reached the lifecycle driver.
type fakeMaintenanceHandler struct {
	mu             sync.Mutex
	nodeID         string
	state          string
	beginCalls     int
	beginReasons   []string
	alreadyDrained bool // when true, BeginDrain returns false (already under way)
}

func (f *fakeMaintenanceHandler) NodeID() string       { return f.nodeID }
func (f *fakeMaintenanceHandler) CurrentState() string { return f.state }
func (f *fakeMaintenanceHandler) BeginDrain(reason string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beginCalls++
	f.beginReasons = append(f.beginReasons, reason)
	return !f.alreadyDrained
}

// newMaintenanceSession builds a streamSession with a pre-seeded
// AccessContext (so the owner/admin gate resolves without a DB) and the
// supplied maintenance handler.
func newMaintenanceSession(t *testing.T, role auth.Role, h NodeMaintenanceHandler) (*streamSession, *captureStream) {
	t.Helper()
	cs := newCaptureStream(t)
	svc := &service{
		logger:                 slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		nodeMaintenanceHandler: h,
	}
	s := &streamSession{
		service: svc,
		stream:  cs,
		logger:  svc.logger,
		access:  &auth.AccessContext{UserId: "u1", Role: role},
	}
	s.accessLoaded = true // short-circuit ensureAccess to the seeded access
	return s, cs
}

func maintenanceResult(t *testing.T, cs *captureStream) *memqlv1.NodeMaintenanceResult {
	t.Helper()
	msg := cs.lastSent()
	require.NotNil(t, msg, "handler must send a reply")
	res := msg.GetNodeMaintenanceResult()
	require.NotNil(t, res, "reply must be a NodeMaintenanceResult")
	return res
}

func dispatchMaintenance(s *streamSession, action, reason string) error {
	env := &memqlv1.MemqlClientMessage{
		MessageId: "m1",
		Payload: &memqlv1.MemqlClientMessage_NodeMaintenance{
			NodeMaintenance: &memqlv1.NodeMaintenanceMsg{
				RequestId: "r1",
				Action:    action,
				Reason:    reason,
			},
		},
	}
	return s.handleNodeMaintenance(env, env.GetNodeMaintenance())
}

// TestNodeMaintenance_OwnerTriggersDrain: an owner funnels into BeginDrain
// and gets ok=true with the node id + state echoed.
func TestNodeMaintenance_OwnerTriggersDrain(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "draining"}
	s, cs := newMaintenanceSession(t, auth.RoleOwner, h)

	require.NoError(t, dispatchMaintenance(s, "drain", "manual roll"))

	res := maintenanceResult(t, cs)
	assert.True(t, res.GetOk(), "owner drain must be accepted")
	assert.False(t, res.GetAlreadyDraining())
	assert.Equal(t, "bff-2", res.GetNodeId())
	assert.Equal(t, "draining", res.GetState())
	assert.Equal(t, 1, h.beginCalls, "the trigger must funnel into BeginDrain exactly once")
	assert.Equal(t, []string{"manual roll"}, h.beginReasons)
}

// TestNodeMaintenance_AdminTriggersDrain: admin is also allowed (the gate
// is owner OR admin).
func TestNodeMaintenance_AdminTriggersDrain(t *testing.T) {
	authtest.BothWays(t, nodeMaintenance_AdminTriggersDrain)
}

func nodeMaintenance_AdminTriggersDrain(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "identity-1", state: "draining"}
	s, cs := newMaintenanceSession(t, actsAs("admin"), h)

	require.NoError(t, dispatchMaintenance(s, "drain", ""))

	res := maintenanceResult(t, cs)
	assert.True(t, res.GetOk(), "admin drain must be accepted")
	assert.Equal(t, 1, h.beginCalls)
}

// TestNodeMaintenance_NonAdminRejected: a writer/reader is rejected with
// permission_denied and the drain is NEVER triggered (no open endpoint).
// The reply says the fixed message; the caller's role is on the line under
// its reference.
func TestNodeMaintenance_NonAdminRejected(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleWriter, auth.RoleReader} {
		t.Run(string(role), func(t *testing.T) {
			h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "ready"}
			s, cs := newMaintenanceSession(t, role, h)
			log := &logLines{}
			s.logger = log.logger()

			require.NoError(t, dispatchMaintenance(s, "drain", "sneaky"))

			res := maintenanceResult(t, cs)
			assert.False(t, res.GetOk(), "non-admin must be rejected")
			assert.Equal(t, "permission_denied", res.GetErrorCode())
			assert.Equal(t, 0, h.beginCalls, "a rejected caller must NEVER reach the drain")
			assert.Equal(t, publicerror.Message, res.GetErrorMessage())
			require.True(t, publicerror.IsRef(res.GetErrorId()), "error_id = %q", res.GetErrorId())
			line := loggedOnce(t, log, res.GetErrorId(), "INFO")
			assert.Contains(t, line["message"], fmt.Sprintf("role is %q", role))
		})
	}
}

// TestNodeMaintenance_AsksForTheRoleOfTheMoment: the stream acts with the
// role its person had when it opened, and a node that was drained is out of
// service until it is started again. So the role is read once more, and a
// row that cannot be read drains nothing.
func TestNodeMaintenance_AsksForTheRoleOfTheMoment(t *testing.T) {
	authtest.BothWays(t, nodeMaintenance_AsksForTheRoleOfTheMoment)
}

func nodeMaintenance_AsksForTheRoleOfTheMoment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		now   any // what the person's row says by then: a role, nobody, or an error
		drain bool
		code  string
		level string
		says  string
	}{
		{name: "an owner still", now: "owner", drain: true},
		{name: "an admin by now", now: "admin", drain: true},
		{name: "a reader by now", now: "reader", code: "permission_denied", level: "INFO", says: fmt.Sprintf(`role is \"%s\"`, actsAs("reader"))},
		{name: "nobody who is active", code: "permission_denied", level: "INFO", says: "account not active"},
		{name: "a row that cannot be read", now: errors.New("statement timeout"), code: "lookup_failed", level: "ERROR", says: "statement timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, log := &fakeMaintenanceHandler{nodeID: "bff-2", state: "ready"}, &logLines{}
			f, row := newStreamStandingFixture(t), any("owner")
			s, cs := f.sessionOn(t, f.token(t, 0))
			s.logger, s.service.nodeMaintenanceHandler, s.service.identityResolver = log.logger(), h, whatTheirRowSays(t, &row)
			require.Equal(t, auth.RoleOwner, s.ensureAccess(cs.Context()).Role)

			row = tc.now
			require.NoError(t, dispatchMaintenance(s, "drain", "manual roll"))
			res := maintenanceResult(t, cs)
			assert.Equal(t, tc.drain, res.GetOk())
			assert.Equal(t, tc.drain, h.beginCalls > 0, "the node drains")
			assert.Equal(t, tc.code, res.GetErrorCode())
			if !tc.drain {
				loggedOnce(t, log, res.GetErrorId(), tc.level, tc.says)
			}
		})
	}

	// Neither came with a credential that names a row to read.
	for _, who := range []string{auth.OperatorSubject, "v1:identity:user:on-a-node-without-a-verifier"} {
		t.Run(who, func(t *testing.T) {
			h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "draining"}
			s, cs := newMaintenanceSession(t, auth.RoleOwner, h)
			s.access.UserId = who
			s.service.identityResolver = auth.NewIdentityResolver(auth.QueryRunnerFunc(func(context.Context, string) (any, error) {
				return nil, errors.New("nobody is to ask")
			}), nil)
			require.NoError(t, dispatchMaintenance(s, "drain", ""))
			assert.True(t, maintenanceResult(t, cs).GetOk())
		})
	}
}

// TestNodeMaintenance_NoAccessRejected: a missing AccessContext fails
// closed.
func TestNodeMaintenance_NoAccessRejected(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "ready"}
	cs := newCaptureStream(t)
	svc := &service{
		logger:                 slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		nodeMaintenanceHandler: h,
	}
	s := &streamSession{service: svc, stream: cs, logger: svc.logger}
	s.accessLoaded = true // access stays nil -> fail closed

	require.NoError(t, dispatchMaintenance(s, "drain", ""))
	res := maintenanceResult(t, cs)
	assert.False(t, res.GetOk())
	assert.Equal(t, "permission_denied", res.GetErrorCode())
	assert.Equal(t, 0, h.beginCalls)
}

// TestNodeMaintenance_AlreadyDraining: a second operator call (or a SIGTERM
// race) is reported as already_draining, ok=true.
func TestNodeMaintenance_AlreadyDraining(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "draining", alreadyDrained: true}
	s, cs := newMaintenanceSession(t, auth.RoleOwner, h)

	require.NoError(t, dispatchMaintenance(s, "drain", ""))

	res := maintenanceResult(t, cs)
	assert.True(t, res.GetOk(), "already-draining is a no-op success")
	assert.True(t, res.GetAlreadyDraining())
}

// TestNodeMaintenance_UnavailableWhenUnwired: a node with no maintenance
// entrypoint (non-mesh binary) reports unavailable even for an owner.
func TestNodeMaintenance_UnavailableWhenUnwired(t *testing.T) {
	s, cs := newMaintenanceSession(t, auth.RoleOwner, nil)

	require.NoError(t, dispatchMaintenance(s, "drain", ""))

	res := maintenanceResult(t, cs)
	assert.False(t, res.GetOk())
	assert.Equal(t, "unavailable", res.GetErrorCode())
}

// TestNodeMaintenance_UnknownActionRejected: only "drain" is supported.
func TestNodeMaintenance_UnknownActionRejected(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "ready"}
	s, cs := newMaintenanceSession(t, auth.RoleOwner, h)

	require.NoError(t, dispatchMaintenance(s, "explode", ""))

	res := maintenanceResult(t, cs)
	assert.False(t, res.GetOk())
	assert.Equal(t, "bad_request", res.GetErrorCode())
	assert.Equal(t, 0, h.beginCalls)
}

// TestNodeMaintenance_DefaultsToDrain: an empty action defaults to "drain"
// (the only action), so the trigger still funnels through.
func TestNodeMaintenance_DefaultsToDrain(t *testing.T) {
	h := &fakeMaintenanceHandler{nodeID: "bff-2", state: "draining"}
	s, cs := newMaintenanceSession(t, auth.RoleOwner, h)

	require.NoError(t, dispatchMaintenance(s, "", "boot"))

	res := maintenanceResult(t, cs)
	assert.True(t, res.GetOk())
	assert.Equal(t, 1, h.beginCalls)
}
