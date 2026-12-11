package memql

// The HTTP gateway (POST /memql/query). Its own failures answer with
// their status and {"error": <the fixed message>, "error_id": <reference>}, the
// reference of the line it logged. A failure the server ended the stream with
// carries the server's reference, which the gateway relays without minting or
// logging a second. A QueryError is the server's answer and passes as it was
// sent.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/publicerror"
)

// gatewayService ends every stream with err after the hello, or answers the
// query with a QueryError when err is nil.
type gatewayService struct {
	memqlv1.UnimplementedMemqlServiceServer
	err        error
	queryError *memqlv1.QueryError
}

func (s *gatewayService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		exec := msg.GetExecuteQuery()
		if exec == nil {
			continue
		}
		if s.err != nil {
			return s.err
		}
		return stream.Send(&memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_QueryError{
			QueryError: &memqlv1.QueryErrorMsg{RequestId: exec.GetRequestId(), Error: s.queryError},
		}})
	}
}

// startGateway serves a gateway in front of svc, behind the server chain's
// public layer as the node serves it, and returns its URL.
func startGateway(t *testing.T, svc memqlv1.MemqlServiceServer, serverLog, gatewayLog *logLines) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.StreamInterceptor(withPublicErrors(nil, serverLog.logger())))
	memqlv1.RegisterMemqlServiceServer(server, svc)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	return startGatewayAt(t, lis.Addr().String(), gatewayLog)
}

func startGatewayAt(t *testing.T, endpoint string, gatewayLog *logLines) string {
	t.Helper()
	gateway, err := NewGateway(GatewayOptions{Logger: gatewayLog.logger(), Endpoint: endpoint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	app := httptest.NewServer(gateway.Middleware()(http.NotFoundHandler()))
	t.Cleanup(app.Close)
	return app.URL
}

// postQuery posts body, with a made-up reference in a header, and returns the
// status and the decoded body.
func postQuery(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+GatewayPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Request-Id", callerRef)
	req.Header.Set("X-Error-Id", callerRef)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("the body is not JSON: %q", raw)
	}
	// The parser quotes only the start of what it could not read, so the
	// sentinel is looked for by its first word.
	if strings.Contains(string(raw), "SENTINEL") {
		t.Errorf("the body carries what went wrong: %s", raw)
	}
	return resp.StatusCode, out
}

// gatewayFailure checks a gateway failure's body is exactly the fixed message
// and a reference, and returns the reference.
func gatewayFailure(t *testing.T, status int, body map[string]any, wantStatus int) string {
	t.Helper()
	if status != wantStatus {
		t.Errorf("status = %d, want %d", status, wantStatus)
	}
	ref, _ := body["error_id"].(string)
	if len(body) != 2 || body["error"] != publicerror.Message || !publicRef.MatchString(ref) || ref == callerRef {
		t.Fatalf("body = %v, want the fixed message and a reference", body)
	}
	return ref
}

func TestTheGatewaysOwnRefusalSaysTheFixedMessage(t *testing.T) {
	t.Run("a body that is not a request", func(t *testing.T) {
		serverLog, gatewayLog := &logLines{}, &logLines{}
		url := startGateway(t, &gatewayService{}, serverLog, gatewayLog)
		status, body := postQuery(t, url, `{"query": `+rawSentinel)
		ref := gatewayFailure(t, status, body, http.StatusBadRequest)
		loggedOnce(t, gatewayLog, ref, "INFO", GatewayPath, "syntax error", "SENTINEL")
	})
	t.Run("an empty query", func(t *testing.T) {
		serverLog, gatewayLog := &logLines{}, &logLines{}
		url := startGateway(t, &gatewayService{}, serverLog, gatewayLog)
		status, body := postQuery(t, url, `{"query": "  "}`)
		ref := gatewayFailure(t, status, body, http.StatusBadRequest)
		loggedOnce(t, gatewayLog, ref, "INFO", "query cannot be empty")
	})
}

// The server ended the stream: its code, mapped to a status, and its reference,
// relayed. The gateway logs nothing under it; the server's line is the one.
func TestTheGatewayRelaysTheServersReference(t *testing.T) {
	serverLog, gatewayLog := &logLines{}, &logLines{}
	url := startGateway(t, &gatewayService{err: status.Error(codes.PermissionDenied, rawSentinel)}, serverLog, gatewayLog)
	code, body := postQuery(t, url, `{"query": "q"}`)
	ref := gatewayFailure(t, code, body, http.StatusForbidden)
	loggedOnce(t, serverLog, ref, "INFO", rawSentinel)
	if lines := gatewayLog.under(t, ref); len(lines) != 0 {
		t.Errorf("the gateway logged %d lines under the server's reference: %v", len(lines), lines)
	}
}

// A failure that carries no reference of the server's -- the gateway could not
// reach it -- is the gateway's own: it mints a reference and logs what the
// connection ran into.
func TestTheGatewayMintsAReferenceForAFailureOfItsOwn(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := lis.Addr().String()
	_ = lis.Close()
	gatewayLog := &logLines{}
	url := startGatewayAt(t, endpoint, gatewayLog)
	code, body := postQuery(t, url, `{"query": "q"}`)
	ref := gatewayFailure(t, code, body, http.StatusServiceUnavailable)
	line := loggedOnce(t, gatewayLog, ref, "ERROR")
	if line["grpc_code"] != codes.Unavailable.String() || line["message"] == "" {
		t.Errorf("the line does not say what the connection ran into: %v", line)
	}
}

// A QueryError is the server's answer to the query, already public: it passes
// as the server sent it.
func TestTheGatewayRelaysAQueryErrorAsItWasSent(t *testing.T) {
	ref := publicerror.NewRef()
	serverLog, gatewayLog := &logLines{}, &logLines{}
	url := startGateway(t, &gatewayService{queryError: &memqlv1.QueryError{
		Code: "InvalidArgument", Message: publicerror.Message, Metadata: map[string]string{"errorId": ref, "code": "SYNTAX_ERROR"},
	}}, serverLog, gatewayLog)
	code, body := postQuery(t, url, `{"query": "q"}`)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	raw, _ := json.Marshal(body)
	want := `{"errors":[{"code":"InvalidArgument","message":"` + publicerror.Message + `","metadata":{"code":"SYNTAX_ERROR","errorId":"` + ref + `"}}]}`
	if string(raw) != want {
		t.Errorf("body = %s\nwant %s", raw, want)
	}
	if gatewayLog.text() != "" {
		t.Errorf("the gateway logged a relayed answer: %s", gatewayLog.text())
	}
}
