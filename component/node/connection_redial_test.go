package node

import (
	"context"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	nodev1 "github.com/MemQL/Engine/component/node/gen"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// oneStreamNodeService takes the second stream it is asked for, says one thing on it and
// ends it. It refuses every other, as a node that is not ready does.
type oneStreamNodeService struct {
	nodev1.UnimplementedNodeServiceServer
	asked atomic.Int64
}

func (s *oneStreamNodeService) Stream(stream nodev1.NodeService_StreamServer) error {
	if s.asked.Add(1) != 2 {
		return status.Error(codes.Unavailable, "not ready")
	}
	if _, err := stream.Recv(); err != nil {
		return err
	}
	return stream.Send(buildServerHeartbeat(nodev1.NodeHealthStatus_NODE_HEALTH_HEALTHY))
}

// A peer that does not answer is dialled again after a wait that doubles each time. The
// wait is for a peer that does not answer: after a stream that it took, it begins at its
// shortest again, and not where the dials before that stream had come to.
func TestPeerConnection_TheWaitBeginsAnewAfterAStreamThatThePeerTook(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	nodev1.RegisterNodeServiceServer(grpcSrv, &oneStreamNodeService{})
	served := make(chan struct{})
	go func() {
		_ = grpcSrv.Serve(listener)
		close(served)
	}()
	defer func() {
		grpcSrv.Stop()
		<-served
	}()

	logger, lines := newRecordingLogger()
	pc := newPeerConnection(testIdentity(), "peer", listener.Addr().String(), logger)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		_ = pc.Connect(ctx, nil)
		close(ended)
	}()
	defer func() {
		cancel()
		<-ended
	}()

	var waits []time.Duration
	for deadline := time.Now().Add(30 * time.Second); len(waits) < 3 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		waits = waits[:0]
		for _, line := range lines() {
			if wait, ok := line.attrs["backoff"]; ok {
				waits = append(waits, wait.Duration())
			}
		}
	}
	if want := []time.Duration{initialBackoff, initialBackoff, 2 * initialBackoff}; !slices.Equal(waits, want) {
		t.Fatalf("it waited %v after a refusal, a stream that was taken and a refusal, want %v", waits, want)
	}
}
