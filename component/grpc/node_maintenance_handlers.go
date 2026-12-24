package memql

import (
	"fmt"
	"strings"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
)

// NodeMaintenanceHandler is the narrow port the operator maintenance
// trigger (memql#1270) drives. The node's wiring supplies an implementation
// that funnels into the IDENTICAL graceful-drain sequence the SIGTERM path
// runs (memql#1269) rather than re-implementing any drain logic here.
// component/grpc can't import the process or component/node's lifecycle, so
// the wiring layer satisfies this interface.
//
// Implementations must be safe for concurrent use and idempotent:
// BeginDrain may race a SIGTERM or a second operator call, and both must
// converge on the one drain already under way.
type NodeMaintenanceHandler interface {
	// NodeID returns the local node's id so the reply confirms which node
	// drained.
	NodeID() string
	// CurrentState returns the node's lifecycle state (lowercase:
	// starting/ready/draining/stopped/unknown).
	CurrentState() string
	// BeginDrain triggers the operator-initiated graceful drain, returning
	// true if THIS call initiated it and false if the node was already
	// draining (a no-op success).
	BeginDrain(reason string) bool
}

// SetNodeMaintenanceHandler installs the operator-maintenance lifecycle
// driver (memql#1270). Wired on mesh binaries during cluster bootstrap;
// non-mesh binaries leave it nil and the NodeMaintenance handler reports
// "unavailable". It updates both the Server field (picked up by the next
// service construction in Run) and the live service reference (so a
// post-Run install still takes effect).
func (s *Server) SetNodeMaintenanceHandler(h NodeMaintenanceHandler) {
	if s == nil {
		return
	}
	s.nodeMaintenanceHandler = h
	if s.serviceRef != nil && s.serviceRef.svc != nil {
		s.serviceRef.svc.nodeMaintenanceHandler = h
	}
}

// handleNodeMaintenance is the owner/admin-gated landing for the on-demand
// operator maintenance trigger (memql#1270, memql#1259).
// It puts THIS node into maintenance/Draining on command by funneling into
// the SAME drain mechanism the SIGTERM path uses -- there is no
// separate drain code path. Flow:
//
//  1. Read the caller's role as it is at this moment and reject anyone who is
//     not a cluster owner or admin (never an open endpoint).
//  2. Validate the action ("drain" is the only v1 action; Draining is a
//     forward-only lifecycle edge, so there is no "undrain").
//  3. Call the wired NodeMaintenanceHandler.BeginDrain, which triggers the
//     process's operator drain: the identical Draining -> drain-delay ->
//     in-flight-wait -> Stopped -> Stop-sweep sequence #1269 runs on
//     SIGTERM.
//  4. Reply with ok + the node id + the post-trigger lifecycle state so a
//     rollout can confirm + sequence.
func (s *streamSession) handleNodeMaintenance(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.NodeMaintenanceMsg) error {
	requestId := ""
	if msg != nil {
		requestId = msg.GetRequestId()
	}
	correlate := envelope.GetMessageId()

	send := func(result *memqlv1.NodeMaintenanceResult) error {
		result.RequestId = requestId
		return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_NodeMaintenanceResult{
				NodeMaintenanceResult: result,
			},
		})
	}

	// Owner/admin gate, on the role that the caller has now and not on the one
	// their stream opened with: a drained node is out of service until it is
	// started again. Fail closed when the role is missing, below admin, or
	// cannot be read.
	ctx := s.stream.Context()
	ac, err := s.accessNow(ctx, s.currentCredential(), s.ensureAccess(ctx))
	if err != nil {
		code := "permission_denied"
		if !verifier.StandingRefused(err) {
			code = "lookup_failed"
		}
		return send(&memqlv1.NodeMaintenanceResult{
			ErrorCode:    code,
			ErrorMessage: "node maintenance: nothing was done: " + verifier.DescribeStanding(err),
		})
	}
	if !isOwnerOrAdmin(ac) {
		role := ""
		if ac != nil {
			role = string(ac.Role)
		}
		// The caller is told the code; the sentence and the role are on the
		// log line under the reply's error_id (publicReply).
		return send(&memqlv1.NodeMaintenanceResult{
			Ok:           false,
			ErrorCode:    "permission_denied",
			ErrorMessage: fmt.Sprintf("node maintenance requires a cluster owner or admin; the caller's role is %q", role),
		})
	}

	// Unavailable when this binary has no maintenance entrypoint (non-mesh
	// builds, or a node whose lifecycle wasn't wired).
	h := s.service.nodeMaintenanceHandler
	if h == nil {
		return send(&memqlv1.NodeMaintenanceResult{
			Ok:           false,
			ErrorCode:    "unavailable",
			ErrorMessage: "this node has no maintenance entrypoint (non-mesh binary)",
		})
	}

	action := strings.TrimSpace(strings.ToLower(msg.GetAction()))
	if action == "" {
		action = "drain"
	}
	if action != "drain" {
		return send(&memqlv1.NodeMaintenanceResult{
			Ok:           false,
			NodeId:       h.NodeID(),
			State:        h.CurrentState(),
			ErrorCode:    "bad_request",
			ErrorMessage: "unknown action " + action + " (only \"drain\" is supported)",
		})
	}

	reason := strings.TrimSpace(msg.GetReason())
	if s.logger != nil {
		s.logger.Warn("operator maintenance drain accepted",
			"node_id", h.NodeID(), "reason", reason, "request_id", requestId)
	}

	initiated := h.BeginDrain(reason)

	return send(&memqlv1.NodeMaintenanceResult{
		Ok:              true,
		AlreadyDraining: !initiated,
		NodeId:          h.NodeID(),
		State:           h.CurrentState(),
	})
}
