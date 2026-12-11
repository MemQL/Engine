package node

import (
	"io"
	"log/slog"
	"time"

	nodev1 "github.com/MemQL/Engine/component/node/gen"
	"github.com/MemQL/Engine/core/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// nodeService implements the NodeService gRPC server.
type nodeService struct {
	nodev1.UnimplementedNodeServiceServer

	logger      *slog.Logger
	identity    *Identity
	peerManager *PeerManager
}

// Stream handles a bidirectional streaming connection from a peer node.
func (s *nodeService) Stream(stream nodev1.NodeService_StreamServer) error {
	// First message must be NodeHello
	firstMsg, err := stream.Recv()
	if err != nil {
		return err
	}

	hello := firstMsg.GetNodeHello()
	if hello == nil {
		return stream.Send(&nodev1.NodeServerMessage{
			MessageId: id.NewShortId(),
			Payload: &nodev1.NodeServerMessage_NodeShutdown{
				NodeShutdown: &nodev1.NodeShutdown{
					Reason:       "first message must be NodeHello",
					GraceSeconds: 0,
				},
			},
		})
	}

	peerId := hello.NodeId
	peerType := hello.NodeType

	// Cross-check NodeHello against the verified node-class token's
	// binding (#105). When the auth interceptor is installed, every
	// stream carries a (node id, node type) binding extracted
	// from the JWT's `node_id` / `node_type` claims; the NodeHello
	// the peer announces must match. A token minted for nodeId=A
	// cannot drive a stream that NodeHello's as nodeId=B. When the
	// interceptor isn't wired the binding is absent and we accept
	// whatever the peer claims (legacy behavior).
	if boundId, boundType, ok := NodeBindingFromContext(stream.Context()); ok {
		if peerId != boundId || peerType != boundType {
			s.logger.Warn("node hello rejected: token binding mismatch",
				"hello_id", peerId,
				"hello_type", peerType,
				"bound_id", boundId,
				"bound_type", boundType,
			)
			return stream.Send(&nodev1.NodeServerMessage{
				MessageId: id.NewShortId(),
				Payload: &nodev1.NodeServerMessage_NodeShutdown{
					NodeShutdown: &nodev1.NodeShutdown{
						Reason:       "NodeHello.NodeId / NodeType does not match the verified token's binding",
						GraceSeconds: 0,
					},
				},
			})
		}
	}

	s.logger.Info("peer connected",
		"peer_id", peerId,
		"peer_type", peerType,
		"peer_address", hello.Address,
		"peer_version", hello.Version,
	)

	// Serialize every outbound Send on this stream. Heartbeats and the
	// stream's other replies share it; concurrent Send is undefined in gRPC
	// and presents as context.Canceled mesh flaps.
	out := serializeStream(stream)

	// Register the peer. This is a direct inbound stream, so the peer is
	// monitored for liveness: this node's checkLiveness will trip
	// degraded/offline if heartbeats stop arriving.
	peerInfo := &nodev1.PeerInfo{
		NodeId:       peerId,
		NodeType:     peerType,
		Address:      hello.Address,
		Health:       nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY,
		Capabilities: hello.Capabilities,
		Labels:       hello.Labels,
	}
	s.peerManager.RegisterMonitored(peerInfo)

	// THE PUSH HALF OF THIS STREAM (memql#5338). Until this existed the
	// server side only ever answered -- heartbeats, the welcome, forward
	// replies -- so a node that nobody dials heard no broadcast at all.
	// Registered BEFORE the welcome goes out, so by the time the peer binds its
	// own side of the stream this side can already push; drained only AFTER the
	// welcome is sent, so the handshake reply is always the first message and
	// anything queued in between waits in the outbox. Released when the receive
	// loop below ends, and only this stream (compare-and-delete), so a late end
	// cannot release the replacement a reconnect put in its place.
	inbound := newInboundStream(peerId, out.Send, s.logger)
	s.peerManager.attachInbound(peerId, inbound)
	defer func() {
		s.peerManager.detachInbound(peerId, inbound)
		inbound.close()
	}()

	// Send NodeWelcome with the server's own identity + peer table.
	// NodeWelcome.node_id is the SERVER's ID -- the client already
	// knows its own, but it needs the server's so it can register the
	// server as a peer (see parent_connector / worker_dialer's
	// NodeWelcome handling).
	welcome := &nodev1.NodeServerMessage{
		MessageId:   id.NewShortId(),
		CorrelateTo: firstMsg.MessageId,
		Payload: &nodev1.NodeServerMessage_NodeWelcome{
			NodeWelcome: &nodev1.NodeWelcome{
				NodeId:   s.identity.ID,
				NodeType: string(s.identity.Type),
				Peers:    s.peerManager.PeerInfoList(),
			},
		},
	}
	if err := out.Send(welcome); err != nil {
		// NodeWelcome failed before the peer was fully integrated. This is
		// the only case where immediate Remove is correct: the handshake
		// never completed, so other peers don't know about this one yet.
		s.peerManager.Remove(peerId)
		return err
	}

	go inbound.run()

	// Announce the new peer to existing peers via PeerIntroduction
	s.broadcastPeerIntroduction([]*nodev1.PeerInfo{peerInfo}, false)

	// Per-stream heartbeat: keeps the child's read-liveness watchdog fed
	// (memql#1388). Must share out's Send mutex with every forward reply.
	stopHB := make(chan struct{})
	defer close(stopHB)
	go s.serverHeartbeatLoop(out, stopHB)

	// Enter bidirectional message loop.
	//
	// On stream exit we deliberately do NOT Remove the peer and do NOT
	// broadcast a PeerIntroduction(removal=true). Transient stream drops
	// (network hiccup, gRPC keepalive timeout, client restart) are
	// indistinguishable from real departures at this point, and eagerly
	// removing on every drop creates three concrete problems:
	//
	//  1. The peer entry vanishes from THIS node's routing table, so any
	//     event forwarded via AllPeers()/ByType() during the reconnect
	//     window silently skips the peer. Observed live: events a child
	//     emitted never reached the BFF when the child's ParentConnector
	//     stream flapped, even though the BFF's own outbound connection
	//     to the child was fine -- the BFF had removed its entry for the
	//     child based on the inbound drop.
	//  2. The PeerIntroduction(removal=true) broadcast cascades the same
	//     deletion to every sibling, so a transient drop ripples through
	//     the mesh and every node loses its routing entry until the peer
	//     finishes reconnecting.
	//  3. If BFF has an independent outbound connection to the dropped
	//     peer (worker_dialer), that connection stays alive but unusable
	//     because the peer entry is gone.
	//
	// Correct behavior: leave the entry. The liveness checker (peer.go
	// checkLiveness) owns the "really gone" decision and will transition
	// the peer to OFFLINE + remove it after offlineTimeout if heartbeats
	// stop arriving -- or, for a peer whose last heartbeat said DRAINING or
	// STOPPED, remove it with no transition at all. That's the single
	// authoritative source of truth for peer lifecycle, instead of every
	// transient stream exit racing it.
	defer func() {
		s.logger.Info("peer disconnected",
			"peer_id", peerId,
			"peer_type", peerType,
			"note", "entry retained; liveness checker owns eventual removal",
		)
	}()

	for {
		msg, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		s.handleMessage(peerId, msg, out)
	}
}

// serverHeartbeatLoop emits a NodeServerMessage{Heartbeat} on the
// configured interval for the lifetime of a peer stream. Returns when
// stop is closed (the outer Stream handler returns) or the send fails.
// Send errors are tolerated -- the client-side recv will see the same
// error and trigger its own reconnect.
func (s *nodeService) serverHeartbeatLoop(stream nodev1.NodeService_StreamServer, stop <-chan struct{}) {
	interval := s.peerManager.HeartbeatInterval()
	if interval <= 0 {
		return
	}
	// Send one immediately so the peer's LastSeen is refreshed on
	// NodeWelcome and every interval thereafter.
	if err := stream.Send(buildServerHeartbeat(s.selfHealth())); err != nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := stream.Send(buildServerHeartbeat(s.selfHealth())); err != nil {
				return
			}
		}
	}
}

// selfHealth returns this node's self-asserted lifecycle health for gossip
// (memql#1268). Defaults to HEALTHY when no PeerManager/lifecycle is wired so
// the server heartbeat keeps its pre-lifecycle behaviour.
func (s *nodeService) selfHealth() nodev1.NodeHealthStatus {
	if s.peerManager == nil {
		return nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY
	}
	if lc := s.peerManager.Lifecycle(); lc != nil {
		return lc.Health()
	}
	return nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY
}

// buildServerHeartbeat constructs a NodeServerMessage{Heartbeat} for the
// server-side heartbeat ticker. Mirrors buildHeartbeatMessage but with
// the server-direction envelope type. health carries this node's
// self-asserted lifecycle health (memql#1268).
func buildServerHeartbeat(health nodev1.NodeHealthStatus) *nodev1.NodeServerMessage {
	if health == nodev1.NodeHealthStatus_NODE_HEALTH_UNSPECIFIED {
		health = nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY
	}
	return &nodev1.NodeServerMessage{
		MessageId: id.NewShortId(),
		Payload: &nodev1.NodeServerMessage_Heartbeat{
			Heartbeat: &nodev1.NodeHeartbeat{
				Ts:     timestamppb.New(time.Now()),
				Health: health,
			},
		},
	}
}

// handleMessage dispatches an incoming message by payload type.
func (s *nodeService) handleMessage(peerId string, msg *nodev1.NodeClientMessage, stream nodev1.NodeService_StreamServer) {
	switch payload := msg.Payload.(type) {

	case *nodev1.NodeClientMessage_Heartbeat:
		s.handleHeartbeat(peerId, payload.Heartbeat)

	case *nodev1.NodeClientMessage_PeerIntro:
		s.handlePeerIntroduction(payload.PeerIntro)

	case *nodev1.NodeClientMessage_SpawnRequest:
		s.handleSpawnRequest(peerId, payload.SpawnRequest, stream)

	case *nodev1.NodeClientMessage_EventForward:
		s.handleEventForward(peerId, payload.EventForward)

	case *nodev1.NodeClientMessage_CapabilityQuery:
		s.handleCapabilityQuery(peerId, payload.CapabilityQuery, stream)

	default:
		s.logger.Debug("unhandled message type from peer",
			"peer_id", peerId,
			"message_id", msg.MessageId,
		)
	}
}

// handleHeartbeat updates the peer's liveness timestamp and health status.
// TouchPeer handles the DEGRADED/CONNECTING -> HEALTHY transition; any
// other peer-reported status (e.g. DRAINING) goes through UpdatePeerHealth
// so the transition fires through the StatusChangeHandler.
func (s *nodeService) handleHeartbeat(peerId string, hb *nodev1.NodeHeartbeat) {
	s.peerManager.TouchPeer(peerId)
	s.peerManager.UpdatePeerHealth(peerId, hb.Health)
}

// handlePeerIntroduction processes a peer table update from another node.
func (s *nodeService) handlePeerIntroduction(intro *nodev1.PeerIntroduction) {
	for _, peer := range intro.Peers {
		if peer.NodeId == s.identity.ID {
			continue // skip self
		}
		if intro.Removal {
			s.peerManager.Remove(peer.NodeId)
		} else {
			s.peerManager.Register(peer)
		}
	}
}

// handleSpawnRequest responds to a spawn request with an unsupported error.
// Spawn requests are no longer handled; container lifecycle is managed externally.
func (s *nodeService) handleSpawnRequest(peerId string, req *nodev1.SpawnRequest, stream nodev1.NodeService_StreamServer) {
	s.logger.Warn("spawn request not supported",
		"peer_id", peerId,
		"request_id", req.RequestId,
		"node_type", req.NodeType,
	)

	_ = stream.Send(&nodev1.NodeServerMessage{
		MessageId:   id.NewShortId(),
		CorrelateTo: req.RequestId,
		Payload: &nodev1.NodeServerMessage_SpawnResult{
			SpawnResult: &nodev1.SpawnResult{
				RequestId: req.RequestId,
				Success:   false,
				Error:     "spawn requests are not supported",
			},
		},
	})
}

// handleEventForward hands an event a peer sent up this stream to the
// bridge's one arrival path (PeerManager.receiveEvent -> ReceiveForward), which
// publishes it on the local bus once and relays it once (memql#5338).
//
// Without that handoff cross-node subscribers on this node never fire -- the
// event arrives in the networking layer and stops there. That was the
// concrete cause of a subscriber that never ran for an event its node had
// received.
//
// There is no ack. Nothing ever read one, in either direction, and once a
// stream carries events both ways an ack costs exactly what an event costs.
func (s *nodeService) handleEventForward(peerId string, evt *nodev1.EventForward) {
	s.logger.Debug("event forwarded from peer",
		"peer_id", peerId,
		"event_id", evt.GetEventId(),
		"topic", evt.GetTopic(),
		"hops", evt.GetHops(),
	)
	s.peerManager.receiveEvent(evt, peerId)
}

// handleCapabilityQuery responds to a capability lookup request.
func (s *nodeService) handleCapabilityQuery(peerId string, query *nodev1.CapabilityQuery, stream nodev1.NodeService_StreamServer) {
	peers := s.peerManager.ByCapability(query.CapabilityName)

	resp := &nodev1.CapabilityResponse{
		RequestId: query.RequestId,
		Available: len(peers) > 0,
	}

	if len(peers) > 0 {
		resp.NodeId = peers[0].Info.NodeId
		resp.Address = peers[0].Info.Address
	}

	_ = stream.Send(&nodev1.NodeServerMessage{
		MessageId:   id.NewShortId(),
		CorrelateTo: query.RequestId,
		Payload: &nodev1.NodeServerMessage_CapabilityResponse{
			CapabilityResponse: resp,
		},
	})
}

// broadcastPeerIntroduction sends a PeerIntroduction to all connected child nodes.
func (s *nodeService) broadcastPeerIntroduction(peers []*nodev1.PeerInfo, removal bool) {
	// This will be enhanced in later phases to broadcast to all connected peers
	_ = &nodev1.PeerIntroduction{
		Peers:   peers,
		Removal: removal,
	}
}

// buildHeartbeatMessage constructs a NodeHeartbeat envelope for the given
// health status, stamped with the current time. Used by the connection's
// heartbeat loop to enqueue heartbeats on the existing send channel.
func buildHeartbeatMessage(health nodev1.NodeHealthStatus) *nodev1.NodeClientMessage {
	return &nodev1.NodeClientMessage{
		MessageId: id.NewShortId(),
		Payload: &nodev1.NodeClientMessage_Heartbeat{
			Heartbeat: &nodev1.NodeHeartbeat{
				Ts:     timestamppb.New(time.Now()),
				Health: health,
			},
		},
	}
}
