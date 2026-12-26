package node_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/node"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
)

// A server that nobody gave a check for its callers admits none of them.
func TestTheNodePortWithoutACheckRefusesEveryStream(t *testing.T) {
	conn, _ := runningNodePort(t)
	for _, ctx := range []context.Context{t.Context(), metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer something")} {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		stream, err := nodev1.NewNodeServiceClient(conn).Stream(ctx)
		require.NoError(t, err)
		answer, err := stream.Recv()
		require.Equal(t, codes.Unavailable, status.Code(err), "%v %v", answer, err)
	}
}

// The check of the port stands in front of streams. So each method there is one, and what
// is not in this list is served to nobody: no health check and no reflection.
func TestTheNodePortServesOneStreamAndNothingElse(t *testing.T) {
	conn, server := runningNodePort(t)
	services := server.ServicesForTest()
	require.Len(t, services, 1, "%v", services)
	require.Equal(t, []grpc.MethodInfo{{Name: "Stream", IsClientStream: true, IsServerStream: true}}, services[nodev1.NodeService_ServiceDesc.ServiceName].Methods)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, method := range []string{"/grpc.health.v1.Health/Check", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"} {
		err := conn.Invoke(ctx, method, &nodev1.NodeHeartbeat{}, &nodev1.NodeHeartbeat{})
		require.Equal(t, codes.Unimplemented, status.Code(err), "%s: %v", method, err)
	}
}

// runningNodePort is a node's server for other nodes, with nothing set on it, and a line to it.
func runningNodePort(t *testing.T) (*grpc.ClientConn, *node.NodeServer) {
	t.Helper()
	t.Setenv("MEMQL_NODE_SERVICE_ADDRESS", "127.0.0.1:0")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	self := node.NewIdentity("test")
	server := node.NewNodeServer(self, node.NewPeerManager(self, logger), logger)
	server.Start(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Stop(ctx)
	})
	select {
	case <-server.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("the node server did not become ready")
	}
	conn, err := grpc.NewClient(server.BoundAddrForTest(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, server
}
