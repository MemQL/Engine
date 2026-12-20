package memql

import (
	"encoding/json"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type cursorService struct {
	memqlv1.UnimplementedMemqlServiceServer
}

func (*cursorService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		exec := msg.GetExecuteQuery()
		if exec == nil {
			continue
		}
		value := "first"
		meta := &memqlv1.ResultMeta{ServerId: "internal", HasMore: true, Cursor: "next_2"}
		if exec.GetCursor() == "next_2" {
			value = "second"
			meta.HasMore = false
			meta.Cursor = ""
		}
		return stream.Send(&memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_QueryResult{
			QueryResult: &memqlv1.QueryResultChunk{RequestId: exec.GetRequestId(), Result: &memqlv1.Result{Data: []*structpb.Value{structpb.NewStringValue(value)}, Meta: meta}, Done: true},
		}})
	}
}

func TestGatewayCarriesOnlyThePageContinuation(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	memqlv1.RegisterMemqlServiceServer(server, &cursorService{})
	go func() { _ = server.Serve(lis) }()
	defer server.Stop()
	gateway, err := NewGateway(GatewayOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Endpoint: lis.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	handler := gateway.Middleware()(http.NotFoundHandler())
	for _, tc := range []struct{ body, want string }{
		{`{"query":"list"}`, `{"result":{"data":["first"],"meta":{"cursor":"next_2","hasMore":true}}}`},
		{`{"query":"list","cursor":"next_2"}`, `{"result":{"data":["second"]}}`},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, GatewayPath, strings.NewReader(tc.body)))
		var result any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		got, _ := json.Marshal(result)
		if string(got) != tc.want {
			t.Errorf("page response %s, want %s", got, tc.want)
		}
	}
}
