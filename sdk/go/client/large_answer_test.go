package client

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/grpclimits"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

// The server sends an answer of up to grpclimits.MaxMessageBytes. gRPC's own
// default lets a client receive 4 MiB, so an answer between the two was a read
// error that ended the client's stream, and every call on it after.

// answeringServer greets and answers every query with one row holding value,
// over a real gRPC transport: the limit under test is the transport's.
type answeringServer struct {
	memqlv1.UnimplementedMemqlServiceServer
	value string
}

func (s answeringServer) Stream(stream memqlv1.MemqlService_StreamServer) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		reply := &memqlv1.MemqlServerMessage{CorrelateTo: msg.GetMessageId()}
		switch {
		case msg.GetClientHello() != nil:
			reply.Payload = &memqlv1.MemqlServerMessage_ServerHello{ServerHello: &memqlv1.ServerHello{}}
		case msg.GetExecuteQuery() != nil:
			row, err := structpb.NewStruct(map[string]any{"id": "variable-id", "name": "LARGE", "value": s.value})
			if err != nil {
				return err
			}
			reply.Payload = &memqlv1.MemqlServerMessage_QueryResult{QueryResult: &memqlv1.QueryResultChunk{
				Result: &memqlv1.Result{Data: []*structpb.Value{structpb.NewStructValue(row)}},
				Done:   true,
			}}
		default:
			continue
		}
		if err := stream.Send(reply); err != nil {
			return err
		}
	}
}

func TestConnect_ReceivesAnswersUpToTheServersLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(grpclimits.MaxMessageBytes), grpc.MaxSendMsgSize(grpclimits.MaxMessageBytes))
	// Well over gRPC's 4 MiB default, with room under the limit for the envelope.
	value := strings.Repeat("x", grpclimits.MaxMessageBytes-1<<20)
	memqlv1.RegisterMemqlServiceServer(server, answeringServer{value: value})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := Connect(ctx, ConnectConfig{Endpoint: listener.Addr().String()})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(conn.Close)

	queries := NewQueryClient(conn.Dispatcher())
	// The second call shows the stream outlived the first answer.
	for call := 1; call <= 2; call++ {
		result, err := queries.GlobalVariable(ctx, GlobalVariableArgs{Name: "LARGE"})
		if err != nil {
			t.Fatalf("call %d: an answer of %d bytes, inside the server's limit, did not arrive: %v", call, len(value), err)
		}
		if row := result.Single(); row == nil || row["value"] != value {
			t.Fatalf("call %d: the answer arrived damaged", call)
		}
	}
}
