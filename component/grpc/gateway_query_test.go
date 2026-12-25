package memql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/grpclimits"
	"github.com/MemQL/Engine/core/publicerror"
)

// gateway_query_test.go -- one query for a caller inside the process
// (Gateway.Query): the exchange POST /memql/query makes, handed back as values.

// scriptedService answers every query as answer says, and counts the streams
// that are open.
type scriptedService struct {
	memqlv1.UnimplementedMemqlServiceServer
	answer func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error
	open   atomic.Int32
}

func (s *scriptedService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	s.open.Add(1)
	defer s.open.Add(-1)
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if query := message.GetExecuteQuery(); query != nil {
			if err := s.answer(stream, query); err != nil {
				return err
			}
		}
	}
}

// resultOf is the message that answers query with result.
func resultOf(query *memqlv1.ExecuteQueryMsg, result *memqlv1.Result) *memqlv1.MemqlServerMessage {
	return &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_QueryResult{
		QueryResult: &memqlv1.QueryResultChunk{RequestId: query.GetRequestId(), Result: result, Done: true},
	}}
}

// errorOf is the message that answers query with a failure.
func errorOf(query *memqlv1.ExecuteQueryMsg, failure *memqlv1.QueryError) *memqlv1.MemqlServerMessage {
	return &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_QueryError{
		QueryError: &memqlv1.QueryErrorMsg{RequestId: query.GetRequestId(), Error: failure},
	}}
}

// gatewayTo is a gateway in front of svc, on the door's line, behind the
// server's public layer.
func gatewayTo(t *testing.T, svc memqlv1.MemqlServiceServer, log *logLines, limit time.Duration) *Gateway {
	t.Helper()
	line := newDoorLine()
	server := grpc.NewServer(grpc.StreamInterceptor(withPublicErrors(nil, testLogger())),
		grpc.MaxSendMsgSize(grpclimits.MaxMessageBytes), grpc.MaxRecvMsgSize(grpclimits.MaxMessageBytes))
	memqlv1.RegisterMemqlServiceServer(server, svc)
	go func() { _ = server.Serve(line) }()
	t.Cleanup(server.Stop)
	srv := NewServer("", testLogger())
	srv.door.Store(line)
	gateway, err := NewGateway(GatewayOptions{Logger: log.logger(), Endpoint: "passthrough:///door", DialOpts: srv.DoorDialOptions(), RequestTimeout: limit})
	require.NoError(t, err)
	t.Cleanup(gateway.Close)
	return gateway
}

// posted is what POST /memql/query answers a query with.
func posted(t *testing.T, gateway *Gateway, query, cursor string) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": query, "cursor": cursor})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	gateway.Middleware()(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodPost, GatewayPath, bytes.NewReader(body)))
	return w.Code, w.Body.String()
}

func value(t *testing.T, v any) *structpb.Value {
	t.Helper()
	out, err := structpb.NewValue(v)
	require.NoError(t, err)
	return out
}

// THE SAME ROWS AS THE ROUTE. What a caller inside the process is handed is
// what the route's JSON holds.
func TestQueryAnswersWithTheRowsOfTheRoute(t *testing.T) {
	object := func(v map[string]any) *structpb.Struct { return value(t, v).GetStructValue() }
	results := map[string]*memqlv1.Result{
		"rows": {Data: []*structpb.Value{value(t, map[string]any{"id": "n1", "n": 2.5, "of": []any{"a"}}), value(t, map[string]any{"id": "n2"})},
			Meta: &memqlv1.ResultMeta{HasMore: true, Cursor: "next_2", ServerId: "internal"}},
		"written": {Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Id: "n3", Concept: "v1:notes:note", Payload: object(map[string]any{"title": "three"})}}, RootIds: []string{"n3"}}},
		"scalars": {Data: []*structpb.Value{value(t, "one"), value(t, 2.0), value(t, []any{"a", "b"})}},
		"nothing": {},
	}
	gateway := gatewayTo(t, &scriptedService{answer: func(stream memqlv1.MemqlService_StreamServer, query *memqlv1.ExecuteQueryMsg) error {
		return stream.Send(resultOf(query, results[query.GetQuery()]))
	}}, &logLines{}, 0)

	for query, want := range map[string]QueryAnswer{
		"rows":    {Data: []map[string]any{{"id": "n1", "n": 2.5, "of": []any{"a"}}, {"id": "n2"}}, HasMore: true, Cursor: "next_2"},
		"written": {Data: []map[string]any{{"id": "n3", "concept": "v1:notes:note", "payload": map[string]any{"title": "three"}}}},
		// A row is an object, so an answer that is none is given a name.
		"scalars": {Data: []map[string]any{{"value": "one"}, {"value": 2.0}, {"value": []any{"a", "b"}}}},
		"nothing": {},
	} {
		got, err := gateway.Query(context.Background(), "Bearer t", query, "")
		require.NoError(t, err, query)
		assert.Equal(t, want, got, query)

		code, body := posted(t, gateway, query, "")
		require.Equal(t, http.StatusOK, code)
		var route struct {
			Result struct {
				Data   []any
				Bundle struct{ Nodes []map[string]any }
				Meta   struct {
					HasMore bool
					Cursor  string
				}
			}
		}
		require.NoError(t, json.Unmarshal([]byte(body), &route))
		assert.Equal(t, route.Result.Meta.HasMore, got.HasMore, query)
		assert.Equal(t, route.Result.Meta.Cursor, got.Cursor, query)
		switch query {
		case "rows":
			for i, row := range route.Result.Data {
				assert.Equal(t, row, any(got.Data[i]))
			}
		case "written":
			assert.Equal(t, route.Result.Bundle.Nodes, got.Data)
		}
	}
}

// A call goes out as the caller whose credential it is given, with the page it
// asks for, and with nothing else.
func TestQuerySendsTheCredentialAndTheCursorItIsGiven(t *testing.T) {
	var sent metadata.MD
	var asked *memqlv1.ExecuteQueryMsg
	gateway := gatewayTo(t, &scriptedService{answer: func(stream memqlv1.MemqlService_StreamServer, query *memqlv1.ExecuteQueryMsg) error {
		sent, _ = metadata.FromIncomingContext(stream.Context())
		asked = query
		return stream.Send(resultOf(query, &memqlv1.Result{}))
	}}, &logLines{}, 0)

	elsewhere := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer another's", "x-other", "1")
	_, err := gateway.Query(elsewhere, " Bearer mine ", "query notes()", "next_2")
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer mine"}, sent.Get("authorization"))
	assert.Empty(t, sent.Get("x-other"))
	assert.Equal(t, "query notes()", asked.GetQuery())
	assert.Equal(t, "next_2", asked.GetCursor())

	_, err = gateway.Query(elsewhere, "", "query notes()", "")
	require.NoError(t, err)
	assert.Empty(t, sent.Get("authorization"), "a query with no credential went out with the one of its context")

	// Which approval it runs with is said by QueryApproved alone.
	elsewhere = metadata.AppendToOutgoingContext(elsewhere, approvalMetadata, "another's")
	_, err = gateway.Query(elsewhere, "Bearer mine", "query notes()", "")
	require.NoError(t, err)
	assert.Empty(t, sent.Get(approvalMetadata), "a query went out with the approval of its context")
	_, err = gateway.QueryApproved(elsewhere, "Bearer mine", "asked-1", "query notes()", "")
	require.NoError(t, err)
	assert.Equal(t, []string{"asked-1"}, sent.Get(approvalMetadata))
}

// A FAILURE IS A CODE, A STATUS AND A REFERENCE, however the server gave it:
// as the answer to the query, or by ending the stream.
func TestAQueryThatFailsSaysOnlyItsCodeItsStatusAndItsReference(t *testing.T) {
	ref := publicerror.NewRef()
	answered := func(code codes.Code, protocol string) func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error {
		return func(stream memqlv1.MemqlService_StreamServer, query *memqlv1.ExecuteQueryMsg) error {
			public := map[string]string{errorIdKey: ref}
			if protocol != "" {
				public["code"] = protocol
			}
			return stream.Send(errorOf(query, &memqlv1.QueryError{Code: code.String(), Message: publicerror.Message, Metadata: public}))
		}
	}
	ended := func(err error) func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error {
		return func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error { return err }
	}
	for _, tc := range []struct {
		name   string
		answer func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error
		code   string
		status int
	}{
		{"refused for a capability", answered(codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld), "capability_not_held", http.StatusForbidden},
		{"refused for a role", answered(codes.PermissionDenied, ""), "PermissionDenied", http.StatusForbidden},
		{"wrong", answered(codes.InvalidArgument, "INVALID_ARGUMENT"), "INVALID_ARGUMENT", http.StatusBadRequest},
		{"failed", answered(codes.Internal, ""), "Internal", http.StatusInternalServerError},
		{"too large", answered(codes.ResourceExhausted, "RESULT_TOO_LARGE"), "RESULT_TOO_LARGE", http.StatusInternalServerError},
		{"ended for the credential", ended(verifier.StandingStatus(verifier.ErrSessionRevoked)), "session_revoked", http.StatusUnauthorized},
		{"ended with a sentence", ended(status.Error(codes.Internal, rawSentinel)), "Internal", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &logLines{}
			gateway := gatewayTo(t, &scriptedService{answer: tc.answer}, log, 0)
			got, err := gateway.Query(context.Background(), "Bearer t", "q", "")
			assert.Equal(t, QueryAnswer{}, got)
			var refused *QueryRefusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, tc.code, refused.Code)
			assert.Equal(t, tc.status, refused.Status)
			assert.True(t, publicerror.IsRef(refused.Reference), refused.Reference)
			assert.Contains(t, err.Error(), refused.Reference)
			assert.NotContains(t, err.Error(), "SENTINEL")
			assert.Empty(t, log.text(), "the server logged this failure; the gateway logged it again")
		})
	}
}

// A QUERY THAT NEVER RAN AND ONE NOBODY KNOWS THE END OF ARE TOLD APART. The
// first may be made again. The second may have written, so it is never
// Unavailable. Either is on the gateway's log, under the reference it gives.
func TestAQueryNobodyAnsweredSaysWhetherItMayHaveRun(t *testing.T) {
	failsAs := func(t *testing.T, gateway *Gateway, log *logLines, code string, status int) {
		t.Helper()
		_, err := gateway.Query(context.Background(), "Bearer t", "q", "")
		var refused *QueryRefusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, code, refused.Code)
		assert.Equal(t, status, refused.Status)
		loggedOnce(t, log, refused.Reference, "ERROR")
	}
	t.Run("there is no server", func(t *testing.T) {
		log := &logLines{}
		gateway, err := NewGateway(GatewayOptions{Logger: log.logger(), Endpoint: "passthrough:///door", DialOpts: NewServer("", nil).DoorDialOptions()})
		require.NoError(t, err)
		t.Cleanup(gateway.Close)
		failsAs(t, gateway, log, "Unavailable", http.StatusServiceUnavailable)
	})
	// The route answers this one 200 with an empty body. A caller that is told
	// so would take a change nobody confirmed for one that was made.
	t.Run("the server ended the stream without an answer", func(t *testing.T) {
		log := &logLines{}
		failsAs(t, gatewayTo(t, &silentService{}, log, 0), log, "Unknown", http.StatusInternalServerError)
	})
	t.Run("the server ended the stream in the middle of one", func(t *testing.T) {
		log := &logLines{}
		failsAs(t, gatewayTo(t, &silentService{first: true}, log, 0), log, "Unknown", http.StatusInternalServerError)
	})
	// It could not check any more that the credential stands. The log line is
	// the server's own, and so is the reference.
	t.Run("the server gave the stream up while it ran", func(t *testing.T) {
		log := &logLines{}
		svc := &scriptedService{answer: func(memqlv1.MemqlService_StreamServer, *memqlv1.ExecuteQueryMsg) error {
			return verifier.StandingStatus(errors.New("the sessions could not be read"))
		}}
		_, err := gatewayTo(t, svc, log, 0).Query(context.Background(), "Bearer t", "q", "")
		var refused *QueryRefusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, "Unknown", refused.Code)
		assert.Equal(t, http.StatusInternalServerError, refused.Status)
		assert.True(t, publicerror.IsRef(refused.Reference), refused.Reference)
		assert.Empty(t, log.text())
	})
	t.Run("the connection broke while it ran", func(t *testing.T) {
		log := &logLines{}
		gateway := &Gateway{logger: log.logger(), client: &scriptedClient{why: status.Error(codes.Unavailable, "error reading from server: EOF")}}
		failsAs(t, gateway, log, "Unknown", http.StatusInternalServerError)
	})
}

// silentService ends every stream cleanly at its query, with the first part of
// an answer or with none.
type silentService struct {
	memqlv1.UnimplementedMemqlServiceServer
	first bool
}

func (s *silentService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	for {
		message, err := stream.Recv()
		if err != nil {
			return err
		}
		if query := message.GetExecuteQuery(); query != nil {
			if s.first {
				part := resultOf(query, &memqlv1.Result{Data: []*structpb.Value{structpb.NewStringValue("part")}})
				part.GetQueryResult().Done = false
				return stream.Send(part)
			}
			return nil
		}
	}
}

// scriptedClient is a stream whose sends answer sent, and which answers the
// query with failure or, without one, ends with why: the moments a real stream
// meets only by chance.
type scriptedClient struct {
	memqlv1.MemqlServiceClient
	grpc.ClientStream
	sent, why error
	failure   *memqlv1.QueryError
	asked     *memqlv1.ExecuteQueryMsg
}

func (c *scriptedClient) Stream(context.Context, ...grpc.CallOption) (memqlv1.MemqlService_StreamClient, error) {
	return c, nil
}

func (c *scriptedClient) Send(message *memqlv1.MemqlClientMessage) error {
	c.asked = message.GetExecuteQuery()
	return c.sent
}

func (c *scriptedClient) Recv() (*memqlv1.MemqlServerMessage, error) {
	if c.failure != nil {
		return errorOf(c.asked, c.failure), nil
	}
	return nil, c.why
}

func (*scriptedClient) CloseSend() error { return nil }

// A server may end the stream before the query is sent on it. gRPC answers that
// send io.EOF, which says nothing, and says why on the next receive. The route
// learns it as a caller inside the process does.
func TestAQueryLearnsWhyItsStreamWasRefused(t *testing.T) {
	ref := publicerror.NewRef()
	gateway := &Gateway{logger: testLogger(), requestTimeout: time.Minute, client: &scriptedClient{
		sent: io.EOF, why: publicStatus(codes.Unauthenticated, "token_revoked", ref)}}
	_, err := gateway.Query(context.Background(), "Bearer t", "q", "")
	var refused *QueryRefusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "token_revoked", refused.Code)
	assert.Equal(t, http.StatusUnauthorized, refused.Status)
	code, body := posted(t, gateway, "q", "")
	assert.Equal(t, http.StatusUnauthorized, code, body)
	assert.Contains(t, body, ref)

	// One that ended it with no reason has not answered the query either.
	gateway.client = &scriptedClient{sent: io.EOF, why: io.EOF}
	code, body = posted(t, gateway, "q", "")
	assert.Equal(t, http.StatusInternalServerError, code, body)
}

// lateContext is a context whose deadline has passed and which has not said so
// yet: its timer is a moment behind the server's.
type lateContext struct{ context.Context }

func (lateContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// The server watches the caller's deadline too, and may tell of it first. That
// is still the caller's own end, and not a server that refused.
func TestADeadlineTheServerNoticedFirstIsTheCallersOwn(t *testing.T) {
	late := lateContext{context.Background()}
	var refused *QueryRefusal
	for name, client := range map[string]*scriptedClient{
		"ending the stream":   {why: publicStatus(codes.DeadlineExceeded, "", publicerror.NewRef())},
		"answering the query": {failure: &memqlv1.QueryError{Code: codes.DeadlineExceeded.String()}},
	} {
		_, err := (&Gateway{logger: testLogger(), client: client}).Query(late, "Bearer t", "q", "")
		require.ErrorIs(t, err, context.DeadlineExceeded, name)
		assert.False(t, errors.As(err, &refused), "%s: %v", name, err)
	}

	// A refusal that came in time says more than that the time is over: the
	// query did not run.
	_, err := (&Gateway{logger: testLogger(), client: &scriptedClient{failure: &memqlv1.QueryError{Code: codes.PermissionDenied.String()}}}).Query(late, "Bearer t", "q", "")
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusForbidden, refused.Status)
}

// A QUERY LEAVES NO STREAM OPEN, whatever came of it. This server holds a
// stream until it is ended from the other side.
func TestAQueryLeavesNoStreamOpen(t *testing.T) {
	answers := map[string]func(*memqlv1.ExecuteQueryMsg) *memqlv1.MemqlServerMessage{
		"an answer with more pages": func(query *memqlv1.ExecuteQueryMsg) *memqlv1.MemqlServerMessage {
			return resultOf(query, &memqlv1.Result{Meta: &memqlv1.ResultMeta{HasMore: true, Cursor: "next_2"}})
		},
		"a refusal": func(query *memqlv1.ExecuteQueryMsg) *memqlv1.MemqlServerMessage {
			return errorOf(query, &memqlv1.QueryError{Code: codes.PermissionDenied.String()})
		},
	}
	svc := &scriptedService{answer: func(stream memqlv1.MemqlService_StreamServer, query *memqlv1.ExecuteQueryMsg) error {
		if err := stream.Send(answers[query.GetQuery()](query)); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	}}
	gateway := gatewayTo(t, svc, &logLines{}, 0)
	for name := range answers {
		_, err := gateway.Query(context.Background(), "Bearer t", name, "")
		assert.Equal(t, name == "a refusal", err != nil, "%v", err)
		require.Eventually(t, func() bool { return svc.open.Load() == 0 }, generous, time.Millisecond, name)
	}
}

// A QUERY ENDS WHEN ITS CALLER DOES, and until then it has the caller's time:
// the limit of the route is not its own.
func TestAQueryHasItsCallersTime(t *testing.T) {
	var mu sync.Mutex
	working, release := make(chan struct{}, 1), make(chan struct{})
	svc := &scriptedService{answer: func(stream memqlv1.MemqlService_StreamServer, query *memqlv1.ExecuteQueryMsg) error {
		working <- struct{}{}
		mu.Lock()
		wait := release
		mu.Unlock()
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-wait:
			return stream.Send(resultOf(query, &memqlv1.Result{Data: []*structpb.Value{structpb.NewStringValue("late")}}))
		}
	}}
	gateway := gatewayTo(t, svc, &logLines{}, 20*time.Millisecond)

	code, _ := posted(t, gateway, "q", "")
	require.Equal(t, http.StatusGatewayTimeout, code, "the route's own limit does not hold")
	<-working
	go func() {
		<-working
		time.Sleep(100 * time.Millisecond)
		close(release)
	}()
	got, err := gateway.Query(context.Background(), "Bearer t", "q", "")
	require.NoError(t, err, "a query ended at the route's limit")
	require.Len(t, got.Data, 1)

	mu.Lock()
	release = make(chan struct{})
	mu.Unlock()
	for name, tc := range map[string]struct {
		caller func() (context.Context, context.CancelFunc)
		want   error
	}{
		"left": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-working; cancel() }()
			return ctx, cancel
		}, context.Canceled},
		"ran out of time": {func() (context.Context, context.CancelFunc) {
			go func() { <-working }()
			return context.WithTimeout(context.Background(), 50*time.Millisecond)
		}, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			log := &logLines{}
			gateway.logger = log.logger()
			ctx, cancel := tc.caller()
			defer cancel()
			_, err := gateway.Query(ctx, "Bearer t", "q", "")
			assert.ErrorIs(t, err, tc.want)
			var refused *QueryRefusal
			assert.False(t, errors.As(err, &refused), "a caller that is gone is told the server refused: %v", err)
			assert.Empty(t, log.text())
			require.Eventually(t, func() bool { return svc.open.Load() == 0 }, generous, time.Millisecond, "the server still works for a caller that is gone")
		})
	}
}

// The line carries what the server may send, not gRPC's 4 MiB default.
func TestAQueryCarriesALargeAnswerOverTheDoorsLine(t *testing.T) {
	const answerBytes = 6 << 20
	gateway := gatewayTo(t, &largeAnswerService{answerBytes: answerBytes}, &logLines{}, 0)
	got, err := gateway.Query(context.Background(), "Bearer t", "large", "")
	require.NoError(t, err)
	require.Len(t, got.Data, 1)
	text, _ := got.Data[0]["value"].(string)
	assert.Equal(t, answerBytes, len(text))
	assert.Empty(t, strings.Trim(text, "a"))
}

// The door's line is a listener, and closes like one.
func TestTheDoorsLineIsClosedOnceAndForAll(t *testing.T) {
	line := newDoorLine()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := line.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	near, err := line.dial(context.Background())
	require.NoError(t, err)
	far := <-accepted
	go func() { _, _ = near.Write([]byte("x")) }()
	_, err = io.ReadFull(far, make([]byte, 1))
	require.NoError(t, err)

	// Nobody accepts any more: a dial waits only as long as its caller does.
	soon, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = line.dial(soon)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	require.NoError(t, line.Close())
	require.NoError(t, line.Close())
	_, err = line.Accept()
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = line.dial(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
}
