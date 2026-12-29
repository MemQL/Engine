package memql

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/publicerror"
)

// assistant_stream_interceptor_test.go -- the door's line, the one way an
// assistant's token opens a stream (assistant_stream_interceptor.go,
// inprocess.go): who is let in on it, what they may send, and in which account
// their calls run.

// assistantToken mints a token of a connection that works for the fixture's
// person in account a2.
func (f *streamStandingFixture) assistantToken(t *testing.T, at time.Time) string {
	t.Helper()
	token, _, err := f.iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: streamStandingUser, SessionId: streamStandingSession, Role: "admin",
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a2",
	}, at)
	require.NoError(t, err)
	return token
}

// doorServer is a running server behind the chain a node with a verifier
// installs.
type doorServer struct {
	*streamStandingFixture
	srv *Server
	log *logLines
}

func newDoorServer(t *testing.T, change ...func(*Server)) *doorServer {
	t.Helper()
	return newStreamStandingFixture(t).served(t, change...)
}

// served is a doorServer that goes by the fixture's keys and rows.
func (f *streamStandingFixture) served(t *testing.T, change ...func(*Server)) *doorServer {
	t.Helper()
	d := &doorServer{streamStandingFixture: f, log: &logLines{}}
	logger := d.log.logger()
	chain := NewAnonymousStreamInterceptor(NewServiceAccountStreamInterceptor(
		NewOperatorAwareStreamInterceptor(verifier.StreamInterceptor(d.v, logger), logger), d.v, logger), true, logger)
	d.srv = NewServer("127.0.0.1:0", logger)
	d.srv.SetStreamInterceptor(NewAssistantStreamInterceptor(chain, d.v, logger))
	d.srv.SetVerifier(d.v)
	for _, c := range change {
		c(d.srv)
	}
	d.start(t)
	t.Cleanup(func() { d.srv.Stop(context.Background()) })
	return d
}

func (d *doorServer) start(t *testing.T) {
	t.Helper()
	d.srv.Start(context.Background())
	select {
	case <-d.srv.Ready():
	case <-time.After(generous):
		t.Fatal("the server did not start")
	}
	require.True(t, d.srv.IsRunning())
}

func dial(t *testing.T, target string, options ...grpc.DialOption) memqlv1.MemqlServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(target, options...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return memqlv1.NewMemqlServiceClient(conn)
}

// network dials the server's address, as anything outside the process does.
func (d *doorServer) network(t *testing.T) memqlv1.MemqlServiceClient {
	t.Helper()
	return dial(t, d.srv.listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// line dials the line inside the process.
func (d *doorServer) line(t *testing.T) memqlv1.MemqlServiceClient {
	t.Helper()
	return dial(t, "passthrough:///door", d.srv.DoorDialOptions()...)
}

// openAs opens a stream that presents authorization, or nothing when it is "".
func openAs(t *testing.T, client memqlv1.MemqlServiceClient, authorization string, options ...grpc.CallOption) (memqlv1.MemqlService_StreamClient, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), generous)
	t.Cleanup(cancel)
	if authorization != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	}
	return client.Stream(ctx, options...)
}

// hello says hello on a stream and waits for the server's.
func hello(stream memqlv1.MemqlService_StreamClient) error {
	// A stream the server has ended already is told by what comes back.
	_ = stream.Send(&memqlv1.MemqlClientMessage{MessageId: "hello", Payload: &memqlv1.MemqlClientMessage_ClientHello{ClientHello: &memqlv1.ClientHello{}}})
	for {
		answer, err := stream.Recv()
		if err != nil {
			return err
		}
		if answer.GetServerHello() != nil {
			return nil
		}
	}
}

// greeted opens a stream as authorization and says hello on it.
func greeted(t *testing.T, client memqlv1.MemqlServiceClient, authorization string, options ...grpc.CallOption) error {
	t.Helper()
	stream, err := openAs(t, client, authorization, options...)
	if err != nil {
		return err
	}
	return hello(stream)
}

// refusedAs is the code and the reason of a stream that was ended before
// anything was sent on it.
func refusedAs(t *testing.T, client memqlv1.MemqlServiceClient, authorization string) (codes.Code, string) {
	t.Helper()
	stream, err := openAs(t, client, authorization)
	require.NoError(t, err)
	answer, err := stream.Recv()
	require.Nil(t, answer, "a refused stream was answered")
	reason, ref := statusReference(status.Convert(err))
	require.True(t, publicerror.IsRef(ref), "%v", err)
	return status.Code(err), reason
}

// ONE TOKEN, TWO WAYS IN. What an assistant's token opens is decided by where
// the stream comes from, and by nothing it says.
func TestAnAssistantIsAdmittedOnlyOnTheDoorsLine(t *testing.T) {
	d := newDoorServer(t)
	token := d.assistantToken(t, time.Now())

	counted := metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
	code, reason := refusedAs(t, d.network(t), "Bearer "+token)
	assert.Equal(t, codes.Unauthenticated, code)
	assert.Equal(t, "caller_class_rejected", reason)
	assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated))
	assert.Zero(t, d.rows.reads(), "a token refused for its kind cost a read")

	require.NoError(t, greeted(t, d.line(t), "Bearer "+token))
	assert.NotContains(t, d.log.text(), token, "the token is on the log")
}

// onTheDoor is the context that what comes on an assistant's stream runs under,
// when the stream itself came with ctx.
func (f *streamStandingFixture) onTheDoor(t *testing.T, ctx context.Context) context.Context {
	t.Helper()
	reached := &captureHandler{}
	in := NewAssistantStreamInterceptor(fallthroughInterceptor, f.v, nil)
	require.NoError(t, in(nil, &fakeServerStream{ctx: ctx}, theStream, reached.handle))
	require.True(t, reached.called)
	return reached.gotCtx
}

// The stream names the connection and holds what was verified of its credential,
// which the watch over open streams asks about. It is no session of the person's
// own.
func TestAnAdmittedAssistantIsNotThePerson(t *testing.T) {
	f := newStreamStandingFixture(t)
	ctx := f.onTheDoor(t, onTheLine("Bearer "+f.assistantToken(t, time.Now())).Context())

	who, ok := auth.AssistantSession(ctx)
	assert.True(t, ok)
	assert.Equal(t, auth.AssistantCaller{UserID: streamStandingUser, SessionID: streamStandingSession, Label: "helper", Account: "a2"}, who)
	credential, ok := verifier.VerifiedFromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, verifier.ClassAssistant, credential.Class)

	resolved := auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: streamStandingUser, Role: auth.RoleAdmin})
	_, err := auth.RequirePersonSession(resolved)
	assert.True(t, auth.IsPersonSessionRequired(err), "%v", err)
}

// What the stream runs knows which request its person approved for it, from the caller
// alone: what else it is told of the stream does not say so.
func TestAnAssistantsCallKnowsItsApproval(t *testing.T) {
	f := newStreamStandingFixture(t)
	came := onTheLine("Bearer " + f.assistantToken(t, time.Now())).Context()
	sent, _ := metadata.FromIncomingContext(came)
	sent.Set(approvalMetadata, "asked-1")
	ctx := f.onTheDoor(t, metadata.NewIncomingContext(came, sent))

	who, _ := auth.AssistantSession(ctx)
	assert.Equal(t, "asked-1", who.Approval)
	left, _ := metadata.FromIncomingContext(ctx)
	assert.Empty(t, left)
}

// NOTHING GIVES THE TOKEN TO AN APP'S CODE, which runs under this context: not
// the context, not the stream that gRPC keeps on it, not an assertion of what
// either of them is, and not reflection.
func TestAnAssistantsCallDoesNotLeadToItsToken(t *testing.T) {
	f := newStreamStandingFixture(t)
	came := onTheLine("Bearer " + f.assistantToken(t, time.Now())).Context()
	under := &transportStream{ctx: came}
	came = grpc.NewContextWithServerTransportStream(came, under)

	// The wrong way to leave it out, twice: a value over the context, and a struct
	// around the stream. The token is still under both, and what this test looks
	// with has to find it there.
	covered := metadata.NewIncomingContext(came, metadata.MD{})
	covered = grpc.NewContextWithServerTransportStream(covered, struct{ grpc.ServerTransportStream }{under})
	require.Subset(t, givesTheToken(covered), []string{"*memql.transportStream", "*context.valueCtx"})

	ctx := f.onTheDoor(t, came)
	assert.Empty(t, givesTheToken(ctx))
	_, open := grpc.ServerTransportStreamFromContext(ctx).(struct{ grpc.ServerTransportStream })
	assert.False(t, open, "an assertion gives the stream that has the token")
}

// givesTheToken are the things, by their types, that give the token of a stream
// to whoever has ctx: contexts, and streams that have one.
func givesTheToken(ctx context.Context) []string {
	var found []string
	for _, thing := range had(ctx) {
		from, _ := thing.(context.Context)
		if stream, ok := thing.(interface{ Context() context.Context }); ok {
			from = stream.Context()
		}
		if from != nil && len(metadata.ValueFromIncomingContext(from, "authorization")) > 0 {
			found = append(found, fmt.Sprintf("%T", thing))
		}
	}
	return found
}

// had is v and all there is to be had from it: the stream gRPC keeps on a
// context, and whatever reflection gives, which is what stands in a field that
// has an exported name.
func had(v any) []any {
	all := []any{v}
	if ctx, ok := v.(context.Context); ok {
		all = append(all, had(grpc.ServerTransportStreamFromContext(ctx))...)
	}
	at := reflect.Indirect(reflect.ValueOf(v))
	if at.Kind() != reflect.Struct {
		return all
	}
	for _, field := range reflect.VisibleFields(at.Type()) {
		if f, err := at.FieldByIndexErr(field.Index); err == nil && f.CanInterface() {
			all = append(all, had(f.Interface())...)
		}
	}
	return all
}

// The rest of the stream is all there: what came with it besides the token, what
// gRPC asks of its own, the time it has, and its end.
func TestAnAssistantsCallHasTheRestOfItsStream(t *testing.T) {
	f := newStreamStandingFixture(t)
	came := onTheLine("Bearer " + f.assistantToken(t, time.Now())).Context()
	sent, _ := metadata.FromIncomingContext(came)
	sent.Set("user-agent", "helper/1")
	came, stop := context.WithTimeout(metadata.NewIncomingContext(came, sent), time.Hour)
	defer stop()
	came, end := context.WithCancelCause(came)
	under := &transportStream{ctx: came}
	ctx := f.onTheDoor(t, grpc.NewContextWithServerTransportStream(came, under))

	left, _ := metadata.FromIncomingContext(ctx)
	assert.Equal(t, metadata.Pairs("user-agent", "helper/1"), left)
	from, ok := peer.FromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, doorAddr{}, from.Addr)

	stream := grpc.ServerTransportStreamFromContext(ctx)
	assert.Equal(t, under.Method(), stream.Method())
	for asked, ask := range map[string]func(metadata.MD) error{
		"SetHeader": stream.SetHeader, "SendHeader": stream.SendHeader, "SetTrailer": stream.SetTrailer,
	} {
		with := metadata.Pairs("x-for", asked)
		assert.EqualError(t, ask(with), asked)
		assert.Equal(t, with, under.with)
	}

	until, _ := came.Deadline()
	has, ok := ctx.Deadline()
	assert.True(t, ok)
	assert.Equal(t, until, has)
	assert.NoError(t, ctx.Err())
	over := errors.New("the line closed")
	end(over)
	select {
	case <-ctx.Done():
	case <-time.After(generous):
		t.Fatal("what runs on the stream does not learn of its end")
	}
	assert.ErrorIs(t, ctx.Err(), context.Canceled)
	assert.Equal(t, over, context.Cause(ctx))
}

// transportStream is what gRPC keeps of a stream on its context: one that has a
// context itself, with everything that came with the stream. It answers what it
// is asked with an error of that name.
type transportStream struct {
	ctx  context.Context
	with metadata.MD
}

func (s *transportStream) Context() context.Context        { return s.ctx }
func (s *transportStream) Method() string                  { return "/a.service/AMethod" }
func (s *transportStream) SetHeader(md metadata.MD) error  { return s.asked("SetHeader", md) }
func (s *transportStream) SendHeader(md metadata.MD) error { return s.asked("SendHeader", md) }
func (s *transportStream) SetTrailer(md metadata.MD) error { return s.asked("SetTrailer", md) }

func (s *transportStream) asked(what string, with metadata.MD) error {
	s.with = with
	return errors.New(what)
}

// The line takes one kind of caller. Each of these is let in over the network,
// so it is the line that refuses it.
func TestTheDoorsLineAdmitsNoOtherClass(t *testing.T) {
	t.Setenv(auth.EnvOperatorKey, testOperatorKey)
	d := newDoorServer(t)
	network, line := d.network(t), d.line(t)
	bearer := func(token string, _ time.Time, err error) string {
		t.Helper()
		require.NoError(t, err)
		return "Bearer " + token
	}
	now := time.Now()
	wrongClass := func() float64 {
		return metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
	}
	for name, authorization := range map[string]string{
		"a person":             "Bearer " + d.token(t, 0),
		"a service account":    bearer(d.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:health", Label: "health"}, now)),
		"an app's own session": bearer(d.iss.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{Subject: streamStandingUser, Label: "run"}, now)),
		"a node":               bearer(d.iss.IssueNodeAccessToken(identity.NodeIssueInput{IdentityId: "v1:identity:identity:n1", NodeId: "v1:cluster:node:n1", NodeType: "bff"}, now)),
		"an operator":          "Operator " + testOperatorKey,
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, greeted(t, network, authorization))
			counted := wrongClass()
			code, _ := refusedAs(t, line, authorization)
			assert.Equal(t, codes.Unauthenticated, code)
			if strings.HasPrefix(authorization, "Bearer ") {
				// Only the app dials the line, so this one tells of a fault.
				assert.Equal(t, counted+1, wrongClass(), "a good token of another class is counted as something else")
			}
		})
	}
	for name, authorization := range map[string]string{
		"an assistant's token that expired":        "Bearer " + d.assistantToken(t, now.Add(-24*time.Hour)),
		"an assistant's token in another scheme":   "Operator " + d.assistantToken(t, now),
		"something that is not a token of anybody": "Bearer nonsense",
		"no credential": "",
	} {
		t.Run(name, func(t *testing.T) {
			counted := wrongClass()
			code, _ := refusedAs(t, line, authorization)
			assert.Equal(t, codes.Unauthenticated, code)
			assert.Equal(t, counted, wrongClass())
		})
	}

	// An instance open to the public takes a stream with no credential, from
	// anywhere but the line.
	open := NewAssistantStreamInterceptor(NewAnonymousStreamInterceptor(fallthroughInterceptor, true, nil), d.v, nil)
	stranger := &captureHandler{}
	require.NoError(t, open(nil, streamWithAuthHeader(""), theStream, stranger.handle))
	require.True(t, stranger.called)
	stranger = &captureHandler{}
	assert.Equal(t, codes.Unauthenticated, status.Code(open(nil, onTheLine(""), theStream, stranger.handle)))
	assert.False(t, stranger.called)
}

var theStream = &grpc.StreamServerInfo{FullMethod: memqlv1.MemqlService_Stream_FullMethodName}

// streamFrom is a stream whose peer has this address.
func streamFrom(address net.Addr, authorization string) grpc.ServerStream {
	ctx := streamWithAuthHeader(authorization).Context()
	return &fakeServerStream{ctx: peer.NewContext(ctx, &peer.Peer{Addr: address})}
}

// onTheLine is a stream that came in on the door's line.
func onTheLine(authorization string) grpc.ServerStream { return streamFrom(doorAddr{}, authorization) }

// lookalike is an address that reads as the line's and is not of its type.
type lookalike struct{ doorAddr }

// The line is told by the type of the peer's address, which only this package
// can make, and what is not on it goes on to the chain as it came.
func TestTheDoorsLineIsKnownByTheTypeOfItsAddress(t *testing.T) {
	f := newStreamStandingFixture(t)
	authorization := "Bearer " + f.assistantToken(t, time.Now())
	in := NewAssistantStreamInterceptor(fallthroughInterceptor, f.v, nil)
	for name, stream := range map[string]grpc.ServerStream{
		"a network address":              streamFrom(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, authorization),
		"an address that reads the same": streamFrom(lookalike{}, authorization),
		"no address":                     streamFrom(nil, authorization),
		"no peer":                        streamWithAuthHeader(authorization),
	} {
		reached := &captureHandler{}
		assert.ErrorIs(t, in(nil, stream, theStream, reached.handle), sentinelFallthrough, name)
		assert.False(t, reached.called, name)
	}
	assert.Equal(t, codes.Internal, status.Code(NewAssistantStreamInterceptor(nil, f.v, nil)(nil, streamWithAuthHeader(authorization), theStream, nil)),
		"a server with no chain let a stream through")
}

// The server carries more than the one stream, and the pin reads only that
// one's messages. So the line leads nowhere else.
func TestTheDoorsLineLeadsToOneStreamAndNeedsAVerifier(t *testing.T) {
	f := newStreamStandingFixture(t)
	authorization := "Bearer " + f.assistantToken(t, time.Now())
	reached := &captureHandler{}

	other := &grpc.StreamServerInfo{FullMethod: "/memql.v1.NodeService/Stream"}
	err := NewAssistantStreamInterceptor(fallthroughInterceptor, f.v, nil)(nil, onTheLine(authorization), other, reached.handle)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)

	err = NewAssistantStreamInterceptor(fallthroughInterceptor, nil, nil)(nil, onTheLine(authorization), theStream, reached.handle)
	assert.Equal(t, codes.Internal, status.Code(err), "%v", err)
	assert.False(t, reached.called)
}

// AN ASSISTANT'S STREAM RUNS CALLS. Every message there is is tried, so one
// added later is refused until somebody decides otherwise.
func TestAnAssistantStreamIsPinnedToQueries(t *testing.T) {
	d := newDoorServer(t)
	line, authorization := d.line(t), "Bearer "+d.assistantToken(t, time.Now())
	allowed := map[string]bool{"client_hello": true, "ack": true, "cancel_request": true, "execute_query": true}

	messages := map[string]*memqlv1.MemqlClientMessage{"no payload": {MessageId: "m1"}}
	payloads := (&memqlv1.MemqlClientMessage{}).ProtoReflect().Descriptor().Oneofs().ByName("payload").Fields()
	for i := range payloads.Len() {
		message := &memqlv1.MemqlClientMessage{MessageId: "m1"}
		message.ProtoReflect().Set(payloads.Get(i), message.ProtoReflect().NewField(payloads.Get(i)))
		messages[string(payloads.Get(i).Name())] = message
	}
	require.Greater(t, len(messages), 2*len(allowed), "this found few of the stream's messages: %v", messages)

	for name, message := range messages {
		t.Run(name, func(t *testing.T) {
			stream, err := openAs(t, line, authorization)
			require.NoError(t, err)
			require.NoError(t, hello(stream))
			require.NoError(t, stream.Send(message))
			err = hello(stream)
			if allowed[name] {
				require.NoError(t, err, "the stream ended")
				return
			}
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
			assert.Contains(t, d.log.text(), `"payload_type":"`+payloadTypeName(message.GetPayload())+`"`)
		})
	}
	for name := range allowed {
		require.Contains(t, messages, name)
	}
}

// Nothing on the line says that the door checked the request. So a stream that
// opens there is asked again whether its connection still stands, and a handler
// never sees one that does not.
func TestAnAssistantWhoseConnectionEndedIsRefusedOnTheDoorsLine(t *testing.T) {
	f := newStreamStandingFixture(t)
	in := withPublicErrors(NewAssistantStreamInterceptor(fallthroughInterceptor, f.v, nil), testLogger())
	authorization := "Bearer " + f.assistantToken(t, time.Now())
	for _, tc := range []struct {
		name   string
		change func(*streamRows)
		code   codes.Code
		reason string
	}{
		{"the person ended it", endTheConnection, codes.Unauthenticated, "session_revoked"},
		{"its session has no row", func(r *streamRows) { delete(r.revoked, streamStandingSession) }, codes.Unauthenticated, "session_not_found"},
		{"the person is not active", func(r *streamRows) { delete(r.epochs, streamStandingUser) }, codes.Unauthenticated, "account_not_active"},
		{"the person's role changed", func(r *streamRows) { r.epochs[streamStandingUser] = 1 }, codes.Unauthenticated, "token_revoked"},
		{"nobody can say", func(r *streamRows) { r.unreadable = errors.New("connection reset") }, codes.Unavailable, "session_check_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.rows.set(func(r *streamRows) {
				r.revoked, r.epochs, r.unreadable = map[string]bool{streamStandingSession: false}, map[string]int64{streamStandingUser: 0}, nil
				tc.change(r)
			})
			reached := &captureHandler{}
			err := in(nil, onTheLine(authorization), theStream, reached.handle)
			reason, _ := statusReference(status.Convert(err))
			assert.Equal(t, tc.code, status.Code(err))
			assert.Equal(t, tc.reason, reason)
			assert.False(t, reached.called)
		})
	}
}

func endTheConnection(r *streamRows) { r.revoked[streamStandingSession] = true }

// A stream that is open when the person ends the connection ends with it.
func TestAnAssistantsOpenStreamEndsWithItsConnection(t *testing.T) {
	d := newDoorServer(t, func(srv *Server) { srv.SetStandingRecheckInterval(20 * time.Millisecond) })
	open, err := openAs(t, d.line(t), "Bearer "+d.assistantToken(t, time.Now()))
	require.NoError(t, err)
	require.NoError(t, hello(open))
	d.rows.set(endTheConnection)
	_, err = open.Recv()
	reason, _ := statusReference(status.Convert(err))
	assert.Equal(t, "session_revoked", reason, "%v", err)
}

// The line never leaves the process, so it is not encrypted where the network
// address is.
func TestTheDoorsLineNeedsNoCertificate(t *testing.T) {
	// The self-signed certificate net/http's own tests use, for example.com.
	https := httptest.NewUnstartedServer(nil)
	https.StartTLS()
	t.Cleanup(https.Close)
	key, err := x509.MarshalPKCS8PrivateKey(https.TLS.Certificates[0].PrivateKey)
	require.NoError(t, err)
	files := t.TempDir()
	for name, block := range map[string]*pem.Block{
		"cert.pem": {Type: "CERTIFICATE", Bytes: https.Certificate().Raw},
		"key.pem":  {Type: "PRIVATE KEY", Bytes: key},
	} {
		require.NoError(t, os.WriteFile(filepath.Join(files, name), pem.EncodeToMemory(block), 0o600))
	}
	d := newDoorServer(t, func(*Server) {
		t.Setenv("MEMQL_GRPC_TLS_CERT_FILE", filepath.Join(files, "cert.pem"))
		t.Setenv("MEMQL_GRPC_TLS_KEY_FILE", filepath.Join(files, "key.pem"))
	})
	person := "Bearer " + d.token(t, 0)

	require.NoError(t, greeted(t, d.line(t), "Bearer "+d.assistantToken(t, time.Now())))
	require.Error(t, greeted(t, d.network(t), person), "the network address answers without TLS")
	trusted := x509.NewCertPool()
	trusted.AddCert(https.Certificate())
	require.NoError(t, greeted(t, dial(t, d.srv.listener.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(trusted, "example.com"))), person))
}

// A door is wired before its server starts, and dials the line there is when
// it needs one.
func TestTheDoorsLineOpensAndClosesWithItsServer(t *testing.T) {
	graceful := grpcServerGracefulStopTimeout
	grpcServerGracefulStopTimeout = 200 * time.Millisecond
	t.Cleanup(func() { grpcServerGracefulStopTimeout = graceful })

	var line memqlv1.MemqlServiceClient
	closed := func(d *Server) {
		t.Helper()
		err := greeted(t, dial(t, "passthrough:///door", d.DoorDialOptions()...), "")
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	}
	d := newDoorServer(t, func(srv *Server) {
		closed(srv)
		line = dial(t, "passthrough:///door", srv.DoorDialOptions()...)
	})
	authorization := "Bearer " + d.assistantToken(t, time.Now())
	for range 2 {
		held, err := openAs(t, line, authorization, grpc.WaitForReady(true))
		require.NoError(t, err)
		require.NoError(t, hello(held))
		stopWithin(t, d.srv, 3*time.Second)
		require.Error(t, hello(held), "a stream outlived its server")
		closed(d.srv)
		d.start(t)
	}
}

// people is the engine's answer to which accounts a person is in.
type people struct {
	fakeSessionAccounts
	in         []string
	unreadable error
}

func (p *people) PersonAccounts(_ context.Context, userID string) ([]memqlengine.PersonAccount, error) {
	if userID != accountStreamUser {
		return nil, errors.New("asked about somebody else: " + userID)
	}
	var accounts []memqlengine.PersonAccount
	for _, id := range p.in {
		accounts = append(accounts, memqlengine.PersonAccount{AccountID: id})
	}
	return accounts, p.unreadable
}

// AN ASSISTANT'S CALL RUNS IN THE ACCOUNT ITS CONNECTION WAS MADE FOR, OR NOT
// AT ALL. A person who left it leaves the assistant nothing: no other account
// of theirs is tried.
func TestAnAssistantsCallRunsOnlyWhileItsPersonIsInItsAccount(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	// The engine has no database, so a call that reaches it fails Internal.
	engine := newRealDSLEngine(t)
	assistant := auth.AssistantCaller{UserID: accountStreamUser, SessionID: "sess-1", Label: "helper", Account: "v1:accounts:account:a2"}
	claims := ownClaims("sess-1")
	claims["class"] = verifier.ClassAssistant

	ask := func(t *testing.T, src *people, as func(context.Context) context.Context) *memqlv1.QueryError {
		t.Helper()
		s := accountStream(t, &src.fakeSessionAccounts, claims, nil)
		s.service.engine, s.service.sessionAccountSource = engine, src
		stream := s.stream.(*captureStream)
		stream.ctx = as(stream.ctx)
		driveGateQuery(t, s, "q1", gateReadQuery)
		assert.Empty(t, src.calls(), "an assistant's call read, or began, an account of the person's own session")
		return awaitQueryError(t, stream, "q1")
	}
	inIts := func(ctx context.Context) context.Context { return auth.ContextWithAssistantSession(ctx, assistant) }

	for _, tc := range []struct {
		name   string
		people *people
		as     func(context.Context) context.Context
		code   codes.Code
		says   string
	}{
		{"the person is in it", &people{in: []string{"a1", "a2"}}, inIts, codes.Internal, ""},
		{"the person left it", &people{in: []string{"a1"}}, inIts, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld},
		{"the person is in none", &people{}, inIts, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld},
		{"nobody can say", &people{in: []string{"a2"}, unreadable: errors.New("connection reset")}, inIts, codes.Unavailable, ""},
		{"the caller left", &people{unreadable: context.Canceled}, func(ctx context.Context) context.Context {
			ctx, cancel := context.WithCancel(inIts(ctx))
			cancel()
			return ctx
		}, codes.Canceled, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ask(t, tc.people, tc.as)
			assert.Equal(t, tc.code.String(), got.GetCode())
			assert.Equal(t, tc.says, got.GetMetadata()["code"])
		})
	}
}

// AN ASSISTANT'S CALL THAT WRITES BY ITSELF IS NOT RUN, whatever its person may
// do. Nor is one that cannot be read, which nobody can say it of, nor any while
// there is no engine to say it.
func TestAnAssistantsCallThatWritesByItselfIsNotRun(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	engine := newRealDSLEngine(t)
	const (
		// On the log line of a call that reached the engine, which has no
		// database, and on those of the calls that did not.
		ran      = "database"
		itsRule  = "only through a builtin"
		noEngine = "no engine to say whether the call writes"
	)
	for _, tc := range []struct {
		name      string
		assistant bool
		role      auth.Role
		engine    *memqlengine.MemQLEngine
		query     string
		code      codes.Code
		says      string
		logged    string
	}{
		{"a mutation", true, auth.RoleWriter, engine, gateMutationQuery, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld, itsRule},
		{"an owner's assistant's", true, auth.RoleOwner, engine, gateMutationQuery, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld, itsRule},
		{"one its person may not make either", true, auth.RoleReader, engine, gateMutationQuery, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld, itsRule},
		{"an insert() literal", true, auth.RoleWriter, engine, `insert("v1:accounts:account", id="x", payload={"name":"x"})`, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld, itsRule},
		{"a logic", true, auth.RoleWriter, engine, `logic governanceCanCreatePrincipal(newRoleSlug: "reader")`, codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld, itsRule},
		{"one that names no function", true, auth.RoleWriter, engine, "query nothingOfTheKind()", codes.InvalidArgument, "UNKNOWN_FUNCTION", "nothingOfTheKind"},
		{"one with an argument of another kind", true, auth.RoleWriter, engine, "query accountById(accountId: 7)", codes.InvalidArgument, "INVALID_ARGUMENT", "expected string"},
		{"half a call", true, auth.RoleWriter, engine, "query accountById(", codes.InvalidArgument, "INVALID_ARGUMENT", "parse error"},
		{"the person's own that cannot be read", false, auth.RoleWriter, engine, "query nothingOfTheKind()", codes.Internal, "", ran},
		{"a query", true, auth.RoleWriter, engine, gateReadQuery, codes.Internal, "", ran},
		{"a builtin", true, auth.RoleWriter, engine, "builtin myAccounts()", codes.Internal, "", ran},
		{"the person's own mutation", false, auth.RoleWriter, engine, gateMutationQuery, codes.Internal, "", ran},
		{"a query, with no engine", true, auth.RoleWriter, nil, gateReadQuery, codes.Unavailable, "", noEngine},
		{"a query, with one that is not up", true, auth.RoleWriter, &memqlengine.MemQLEngine{}, gateReadQuery, codes.Unavailable, "", noEngine},
		{"the person's own, with no engine", false, auth.RoleWriter, nil, gateReadQuery, codes.Unavailable, "", "MemQL engine unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &logLines{}
			s, stream := gateTestSessionLogging(t, tc.engine, tc.role, log.logger())
			s.access.UserId = accountStreamUser
			s.service.sessionAccountSource = &people{in: []string{"a2"}}
			if tc.assistant {
				stream.ctx = auth.ContextWithAssistantSession(stream.ctx, auth.AssistantCaller{UserID: accountStreamUser, SessionID: "sess-1", Label: "helper", Account: "a2"})
			}
			driveGateQuery(t, s, "q1", tc.query)
			ref := publicQueryError(t, awaitQueryError(t, stream, "q1"), tc.code, tc.says)
			lines := log.under(t, ref)
			require.Len(t, lines, 1)
			assert.Contains(t, fmt.Sprint(lines[0]), tc.logged)
			// It is the only answer: behind a refusal no call is at work.
			require.Eventually(t, func() bool { _, atWork := s.activeRequests.Load("q1"); return !atWork }, 5*time.Second, time.Millisecond)
			assert.Len(t, stream.snapshot(), 1)
		})
	}
}

// WHAT AN ASSISTANT'S CALL IS TOLD OF A FAILURE says what the app behind the
// door may take for granted: a refusal comes with one of three codes, with the
// builtin's own, or with what ended the connection, and anything else is the
// node's failure, with none. Every other caller is answered as before.
func TestWhatAnAssistantsCallIsToldOfAFailure(t *testing.T) {
	person := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: accountStreamUser, Role: auth.RoleWriter})
	assistant := auth.ContextWithAssistantSession(person, auth.AssistantCaller{UserID: accountStreamUser, SessionID: "s1", Label: "helper", Account: "a2"})
	gone, leave := context.WithCancel(assistant)
	leave()
	_, notThePerson := auth.RequirePersonSession(assistant)
	type told struct {
		code   codes.Code
		reason string
	}
	tells := func(ctx context.Context, err error) told {
		t.Helper()
		answer, ok := (&service{}).queryFailure(ctx, err).(*structuredQueryError)
		require.True(t, ok)
		require.Contains(t, answer.message, err.Error(), "the log line does not say what the engine said")
		return told{answer.code, answer.metadata["code"]}
	}
	for name, c := range map[string]struct {
		err               error
		assistant, person told
	}{
		"not the person's":            {fmt.Errorf("it is: %w", memqlengine.ErrCapabilityNotHeld), told{codes.PermissionDenied, "capability_not_held"}, told{codes.PermissionDenied, "capability_not_held"}},
		"the person's alone":          {fmt.Errorf("it is: %w", notThePerson), told{codes.PermissionDenied, "person_session_required"}, told{codes.PermissionDenied, "person_session_required"}},
		"an argument":                 {fmt.Errorf("it is: %w", memqlengine.ErrInvalidArgument), told{codes.InvalidArgument, "INVALID_ARGUMENT"}, told{codes.InvalidArgument, ""}},
		"one of a fixed kind":         {memqlengine.NewStructuredError(memqlengine.ErrorCodeValidationFailed, "it is no title"), told{codes.InvalidArgument, "INVALID_ARGUMENT"}, told{codes.InvalidArgument, "VALIDATION_FAILED"}},
		"a cursor that is none":       {fmt.Errorf("it is: %w", memqlengine.ErrCursorMalformed), told{codes.InvalidArgument, "INVALID_ARGUMENT"}, told{codes.Internal, ""}},
		"the cursor of another order": {fmt.Errorf("it is: %w", memqlengine.ErrCursorSortMismatch), told{codes.InvalidArgument, "INVALID_ARGUMENT"}, told{codes.Internal, ""}},
		"the builtin's own": {fmt.Errorf("it is: %w", &memqlengine.BuiltinRefusal{Status: int32(codes.NotFound), Code: "note_not_found", Sentence: "there is no such note"}),
			told{codes.NotFound, "note_not_found"}, told{codes.NotFound, "note_not_found"}},
		// The connection ended between the door and what the call was to change.
		"its person is out":  {fmt.Errorf("it is: %w", verifier.ErrPersonInactive), told{codes.Unauthenticated, "account_not_active"}, told{codes.Unauthenticated, "account_not_active"}},
		"its session is out": {fmt.Errorf("it is: %w", verifier.ErrSessionRevoked), told{codes.Unauthenticated, "session_revoked"}, told{codes.Unauthenticated, "session_revoked"}},
		"nobody can say whether they are": {&verifier.StandingUnavailableError{Err: errors.New("statement timeout")},
			told{codes.Unavailable, "session_check_unavailable"}, told{codes.Unavailable, "session_check_unavailable"}},
		// These two say nothing of what was changed. The first would tell the app
		// that it can ask again.
		"the builtin's own, as if it had not run": {&memqlengine.BuiltinRefusal{Status: int32(codes.Unavailable), Code: "notes_busy", Sentence: "the notes are being moved"},
			told{codes.Internal, ""}, told{codes.Unavailable, "notes_busy"}},
		"the builtin's own, with no status": {&memqlengine.BuiltinRefusal{Code: "note_not_found", Sentence: "there is no such note"},
			told{codes.Internal, ""}, told{codes.OK, "note_not_found"}},
		// Whether a call names a function is decided before it runs.
		"a function there is not":       {memqlengine.ErrFunctionNotFound, told{codes.Internal, ""}, told{codes.Internal, ""}},
		"a failure":                     {errors.New("the handler failed"), told{codes.Internal, ""}, told{codes.Internal, ""}},
		"one in the words of a refusal": {errors.New("the archive requires an argument"), told{codes.Internal, ""}, told{codes.Internal, "INVALID_ARGUMENT"}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.assistant, tells(assistant, c.err))
			assert.Equal(t, c.person, tells(person, c.err))
		})
	}
	for _, ended := range []error{errors.New("the handler gave up"), &verifier.StandingUnavailableError{Err: gone.Err()}} {
		assert.Equal(t, told{codes.Canceled, ""}, tells(gone, ended), "a caller who left is no failure")
	}

	// What more an error says of itself is for the log line (answerQueryError).
	kind := memqlengine.NewStructuredError(memqlengine.ErrorCodeValidationFailed, "it is no title").WithDetails(map[string]any{"field": "title"})
	refusal, _ := (&service{}).queryFailure(assistant, kind).(*structuredQueryError)
	require.NotNil(t, refusal)
	assert.Equal(t, map[string]string{"code": "INVALID_ARGUMENT", "error_type": "VALIDATION_FAILED", "details": `{"field":"title"}`}, refusal.metadata)
}
