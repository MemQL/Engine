package memql

// On the stream, every failure a caller is sent says the gRPC code,
// a protocol code where one exists, the fixed message and a reference, and the
// node's log holds one line under that reference with what went wrong.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

const (
	// callerRef is a reference a caller made up. It is never the one they get.
	callerRef = "ERR-ffffffffffffffffffffffffffffffff"
	// rawSentinel stands for raw text: a driver's words, a role, a fragment
	// of a query. It may reach the log and never a caller.
	rawSentinel = "SENTINEL-raw-detail-from-the-store"
)

// logLines is a log sink a test reads back, one JSON object per line.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (l *logLines) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// under is every line written under ref.
func (l *logLines) under(t *testing.T, ref string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(l.text()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("a log line is not JSON: %q", raw)
		}
		if line["error_id"] == ref {
			out = append(out, line)
		}
	}
	return out
}

// loggedOnce is the one line written under ref, at level, holding every
// string in want.
func loggedOnce(t *testing.T, log *logLines, ref, level string, want ...string) map[string]any {
	t.Helper()
	lines := log.under(t, ref)
	if len(lines) != 1 {
		t.Fatalf("%d log lines under %s, want 1; the log:\n%s", len(lines), ref, log.text())
	}
	line := lines[0]
	if line["msg"] != "public error" || line["level"] != level {
		t.Errorf("the line under %s is %v, want a %s \"public error\" line", ref, line, level)
	}
	raw, _ := json.Marshal(line)
	for _, w := range want {
		if !strings.Contains(string(raw), w) {
			t.Errorf("the line under %s does not hold %q: %s", ref, w, raw)
		}
	}
	return line
}

// publicQueryError checks a QueryError says only what a public error may
// say and returns its reference.
func publicQueryError(t *testing.T, qe *memqlv1.QueryError, code codes.Code, protocolCode string) string {
	t.Helper()
	if qe == nil {
		t.Fatal("no QueryError was sent")
	}
	if qe.GetCode() != code.String() || qe.GetMessage() != publicerror.Message {
		t.Errorf("QueryError = %s %q, want %s and the fixed message", qe.GetCode(), qe.GetMessage(), code)
	}
	ref := qe.GetMetadata()["errorId"]
	if !publicRef.MatchString(ref) || ref == callerRef {
		t.Fatalf("errorId = %q, want ^ERR-[0-9a-f]{32}$ minted by the node", ref)
	}
	want := map[string]string{"errorId": ref}
	if protocolCode != "" {
		want["code"] = protocolCode
	}
	if !maps.Equal(qe.GetMetadata(), want) {
		t.Errorf("metadata = %v, want only %v", qe.GetMetadata(), want)
	}
	if raw, _ := json.Marshal(qe); bytes.Contains(raw, []byte(rawSentinel)) {
		t.Errorf("the QueryError carries the raw text: %s", raw)
	}
	return ref
}

// publicStreamStatus checks a status that ends a stream says only its code, the
// fixed message and one ErrorInfo with its reason and reference, and returns
// the reference.
func publicStreamStatus(t *testing.T, err error, code codes.Code, reason string) string {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("%v is not a status", err)
	}
	if st.Code() != code || st.Message() != publicerror.Message {
		t.Errorf("status = %s %q, want %s and the fixed message", st.Code(), st.Message(), code)
	}
	details := st.Details()
	if len(details) != 1 {
		t.Fatalf("status details = %v, want one ErrorInfo", details)
	}
	info, ok := details[0].(*errdetails.ErrorInfo)
	if !ok {
		t.Fatalf("status detail is %T, want *errdetails.ErrorInfo", details[0])
	}
	ref := info.GetMetadata()["error_id"]
	if !publicRef.MatchString(ref) || ref == callerRef {
		t.Fatalf("error_id = %q, want ^ERR-[0-9a-f]{32}$ minted by the node", ref)
	}
	if info.GetReason() != reason || len(info.GetMetadata()) != 1 || info.GetDomain() != "" {
		t.Errorf("ErrorInfo = %v, want reason %q and error_id only", info, reason)
	}
	if raw, _ := proto.Marshal(st.Proto()); bytes.Contains(raw, []byte(rawSentinel)) {
		t.Errorf("the status carries the raw text")
	}
	return ref
}

func publicErrorSession(log *logLines, ctx context.Context) (*streamSession, *recordingClientStream) {
	stream := newRecordingClientStream(ctx)
	return newTestStreamSession(&service{logger: log.logger()}, stream), stream
}

func onlyQueryError(t *testing.T, stream *recordingClientStream) *memqlv1.QueryErrorMsg {
	t.Helper()
	msgs := stream.snapshot()
	if len(msgs) != 1 || msgs[0].GetQueryError() == nil {
		t.Fatalf("sent %v, want one QueryError", msgs)
	}
	return msgs[0].GetQueryError()
}

// The seam every QueryError passes through: the sentence the caller used to
// get is on the log line, under the reference the caller is given.
func TestAQueryErrorSaysTheFixedMessageAndLogsItsSentence(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	if err := s.sendQueryError(callerRef, callerRef, codes.InvalidArgument, "the filter names "+rawSentinel); err != nil {
		t.Fatal(err)
	}
	sent := onlyQueryError(t, stream)
	if sent.GetRequestId() != callerRef {
		t.Errorf("request_id = %q, want the caller's routing id back", sent.GetRequestId())
	}
	ref := publicQueryError(t, sent.GetError(), codes.InvalidArgument, "")
	line := loggedOnce(t, log, ref, "INFO", rawSentinel)
	if line["grpc_code"] != "InvalidArgument" || line["request_id"] != callerRef {
		t.Errorf("the line does not say the code and the request: %v", line)
	}
}

// A protocol code stays public; sizes and every other detail go to the log.
func TestAQueryErrorKeepsItsCodeAndLogsTheRest(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	err := s.sendQueryErrorWithMetadata("q1", "m1", codes.ResourceExhausted, "the answer is "+rawSentinel,
		map[string]string{"code": "RESULT_TOO_LARGE", "sizeBytes": "40960", "limitBytes": "1024"})
	if err != nil {
		t.Fatal(err)
	}
	ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.ResourceExhausted, "RESULT_TOO_LARGE")
	loggedOnce(t, log, ref, "INFO", rawSentinel, "40960", "1024")
}

// The node's own failures are logged at Error, refusals at Info.
func TestTheNodesOwnFailureIsLoggedAtError(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	if err := s.sendQueryError("q1", "m1", codes.Internal, "dsl: could not encode the answer: "+rawSentinel); err != nil {
		t.Fatal(err)
	}
	ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.Internal, "")
	loggedOnce(t, log, ref, "ERROR", rawSentinel)
}

// Nothing a caller sends becomes the reference: not the message id, not the
// request id, not the envelope's metadata, not a header.
func TestACallersReferenceIsNeverTheOneTheyGet(t *testing.T) {
	log := &logLines{}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-request-id", callerRef, "error-id", callerRef))
	s, stream := publicErrorSession(log, ctx)

	env := &memqlv1.MemqlClientMessage{
		MessageId: callerRef,
		Metadata:  map[string]string{"errorId": callerRef, "error_id": callerRef},
		Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
			ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: callerRef, Query: "   "},
		},
	}
	if err := s.handleMessage(env); err != nil {
		t.Fatal(err)
	}
	ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.InvalidArgument, "")
	loggedOnce(t, log, ref, "INFO", "query cannot be empty")
}

// How a failed query is answered: a capability refusal is PermissionDenied with
// capability_not_held, and the role and the requirement are on the log only.
func TestACapabilityRefusalIsPermissionDeniedWithItsCode(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	refusal := fmt.Errorf("%w: %q requires the execute on app:cluster/capacity capability; the caller (role %q) does not hold it",
		memqlengine.ErrCapabilityNotHeld, "clusterSetBackgroundCapacity", "writer")
	if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), refusal)); err != nil {
		t.Fatal(err)
	}
	ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
	if raw, _ := json.Marshal(stream.snapshot()[0]); bytes.Contains(raw, []byte("writer")) || bytes.Contains(raw, []byte("app:cluster/capacity")) {
		t.Errorf("the refusal names the role or the requirement: %s", raw)
	}
	loggedOnce(t, log, ref, "INFO", `role \"writer\"`, "execute on app:cluster/capacity")
}

// A change that asks for a person's own session, from whoever has none, is
// PermissionDenied with person_session_required, so that an app can say to sign in.
// It is the caller's to put right and no failure of the node's.
func TestAChangeThatAsksForAPersonsSessionIsPermissionDeniedWithItsCode(t *testing.T) {
	refusal := auth.MayChangeAuthority(auth.ContextWithUserActor(context.Background(), rawSentinel))
	for name, err := range map[string]error{
		"as it is":        refusal,
		"at a write":      fmt.Errorf("v1:identity:user: %w", refusal),
		"from in a logic": fmt.Errorf("step %q: %w", "done", refusal),
	} {
		t.Run(name, func(t *testing.T) {
			log := &logLines{}
			s, stream := publicErrorSession(log, context.Background())
			if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), err)); err != nil {
				t.Fatal(err)
			}
			ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.PermissionDenied, auth.PersonSessionRequired)
			if line := loggedOnce(t, log, ref, "INFO", "Only a person signed in as themselves"); line["failure_kind"] != "refusal" {
				t.Errorf("the log has it as a %v", line["failure_kind"])
			}
		})
	}
}

// A builtin's own refusal is answered with the two codes it names, through
// whatever wraps it. Its sentence is on the log only, which has it as a refusal.
func TestABuiltinsRefusalIsAnsweredWithItsOwnCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
		says string
		kind string
	}{
		{"not the caller's", &memqlengine.BuiltinRefusal{Status: int32(codes.PermissionDenied), Code: "target_outranks_caller", Sentence: rawSentinel}, codes.PermissionDenied, "target_outranks_caller", "refusal"},
		{"wrapped", fmt.Errorf("a step: %w", &memqlengine.BuiltinRefusal{Status: int32(codes.NotFound), Code: "session_not_found", Sentence: rawSentinel}), codes.NotFound, "session_not_found", "refusal"},
		{"done elsewhere", &memqlengine.BuiltinRefusal{Status: int32(codes.FailedPrecondition), Code: memqlengine.CodeOwnershipPageRequired, Sentence: rawSentinel}, codes.FailedPrecondition, "ownership_page_required", "refusal"},
		{"a Viewer's change to the data of their organization", fmt.Errorf("%s: %w", rawSentinel, memqlengine.ErrClientAccountViewer), codes.PermissionDenied, "organization_forbidden", "refusal"},
		// It is the type that says so and not the words.
		{"only reads like one", errors.New("session_not_found: " + rawSentinel), codes.Internal, "", "failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &logLines{}
			s, stream := publicErrorSession(log, context.Background())
			if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), tc.err)); err != nil {
				t.Fatal(err)
			}
			ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), tc.code, tc.says)
			level := map[string]string{"refusal": "INFO", "failure": "ERROR"}[tc.kind]
			if line := loggedOnce(t, log, ref, level, rawSentinel, tc.says); line["failure_kind"] != tc.kind {
				t.Errorf("the log has it as a %v", line["failure_kind"])
			}
		})
	}
}

// A query's structured error keeps its code from the engine's fixed vocabulary;
// its details, suggestion, position and the fragment of the query go to the log.
func TestAStructuredErrorKeepsItsCodeAndLogsItsDetails(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	se := memqlengine.NewStructuredError(memqlengine.ErrorCodeSyntaxError, "unexpected token")
	se.Context = `accountById(accountId: "` + rawSentinel + `")`
	position := 17
	se.Position = &position
	if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), se)); err != nil {
		t.Fatal(err)
	}
	ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.Internal, string(memqlengine.ErrorCodeSyntaxError))
	loggedOnce(t, log, ref, "ERROR", rawSentinel, "unexpected token")
}

// The transport classifies the error the engine returned. Similar words in
// an unmarked error can be diagnostic hints without being a caller refusal.
func TestTypedValidationErrorsKeepOnePublicReference(t *testing.T) {
	invalid := fmt.Errorf("%w: %s", memqlengine.ErrInvalidArgument, rawSentinel)
	for _, tc := range []struct {
		name     string
		err      error
		code     codes.Code
		protocol string
		level    string
		kind     string
	}{
		{"invalid argument", invalid, codes.InvalidArgument, "", "INFO", "refusal"},
		{"wrapped invalid argument", fmt.Errorf("guard: %w", invalid), codes.InvalidArgument, "", "INFO", "refusal"},
		{"missing structured error", fmt.Errorf("%s: %w", rawSentinel, (*memqlengine.StructuredError)(nil)), codes.Internal, "", "ERROR", "failure"},
		{"unmarked guard failure", errors.New(invalid.Error()), codes.Internal, "", "ERROR", "failure"},
		{"unmarked failure with validation wording", errors.New("storage requires a field: " + rawSentinel), codes.Internal, string(memqlengine.ErrorCodeInvalidArgument), "ERROR", "failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &logLines{}
			s, stream := publicErrorSession(log, context.Background())
			if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), tc.err)); err != nil {
				t.Fatal(err)
			}
			ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), tc.code, tc.protocol)
			line := loggedOnce(t, log, ref, tc.level, rawSentinel)
			if line["failure_kind"] != tc.kind || line["grpc_code"] != tc.code.String() {
				t.Errorf("private record has kind %v, code %v", line["failure_kind"], line["grpc_code"])
			}
		})
	}
}

// App guards may also return Engine's structured validation errors. The
// fixed code survives wrapping, and diagnostic fields stay in the node log.
func TestDeclaredValidationCodesSurviveGuardWrapping(t *testing.T) {
	for _, code := range []memqlengine.ErrorCode{
		memqlengine.ErrorCodeInvalidArgument, memqlengine.ErrorCodeValidationFailed,
		memqlengine.ErrorCodeMissingRequiredFields, memqlengine.ErrorCodeInvalidFieldType,
	} {
		t.Run(string(code), func(t *testing.T) {
			log := &logLines{}
			s, stream := publicErrorSession(log, context.Background())
			validation := memqlengine.NewStructuredError(code, "field validation failed").
				WithDetails(map[string]any{"field": rawSentinel})
			failure := s.service.queryFailure(context.Background(), fmt.Errorf("guard: %w", validation))
			if err := s.answerQueryFailure("q1", "m1", failure); err != nil {
				t.Fatal(err)
			}
			ref := publicQueryError(t, onlyQueryError(t, stream).GetError(), codes.InvalidArgument, string(code))
			line := loggedOnce(t, log, ref, "INFO", "guard: field validation failed", rawSentinel)
			if line["failure_kind"] != "refusal" {
				t.Errorf("private record has kind %v", line["failure_kind"])
			}
		})
	}
}

// A syntax error the engine classifies says InvalidArgument, and the words of
// the parser, which can quote the query, are on the log only.
func TestASyntaxErrorIsInvalidArgumentWithTheParserOnTheLog(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())

	parse := fmt.Errorf("%w: unexpected %q at 12", memqlengine.ErrInvalidQuerySyntax, rawSentinel)
	if err := s.answerQueryFailure("q1", "m1", s.service.queryFailure(context.Background(), parse)); err != nil {
		t.Fatal(err)
	}
	qe := onlyQueryError(t, stream).GetError()
	code := qe.GetMetadata()["code"]
	ref := publicQueryError(t, qe, codes.InvalidArgument, code)
	if code != "" && !regexp.MustCompile(`^[A-Z_]+$`).MatchString(code) {
		t.Errorf("metadata code %q is not from the engine's fixed vocabulary", code)
	}
	loggedOnce(t, log, ref, "INFO", rawSentinel)
}

// panicOnceStream panics on its first Send and records the rest.
type panicOnceStream struct {
	*recordingClientStream
	mu       sync.Mutex
	panicked bool
}

func (p *panicOnceStream) Send(m *memqlv1.MemqlServerMessage) error {
	p.mu.Lock()
	first := !p.panicked
	p.panicked = true
	p.mu.Unlock()
	if first {
		panic(rawSentinel)
	}
	return p.recordingClientStream.Send(m)
}

// A panic on the query's own goroutine ended the node. It is recovered, its
// stack logged under a reference, and the request answered Internal with it.
func TestAPanicInAQueryIsAnsweredWithItsReference(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	log := &logLines{}
	stream := &panicOnceStream{recordingClientStream: newRecordingClientStream(context.Background())}
	s := newTestStreamSession(&service{logger: log.logger()}, stream)

	s.access, s.accessLoaded = &auth.AccessContext{UserId: "v1:identity:user:somebody", Role: auth.RoleOwner}, true
	env := executeQueryEnvelope("q-panics")
	if err := s.handleMessage(env); err != nil {
		t.Fatal(err)
	}
	var sent *memqlv1.QueryErrorMsg
	for i := 0; i < 500 && sent == nil; i++ {
		if msgs := stream.snapshot(); len(msgs) > 0 {
			sent = msgs[0].GetQueryError()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sent == nil {
		t.Fatal("the request was never answered")
	}
	if sent.GetRequestId() != "q-panics" {
		t.Errorf("request_id = %q", sent.GetRequestId())
	}
	ref := publicQueryError(t, sent.GetError(), codes.Internal, "")
	line := loggedOnce(t, log, ref, "ERROR", rawSentinel)
	if line["failure_kind"] != "panic" || !strings.Contains(fmt.Sprint(line["stack"]), "goroutine") {
		t.Errorf("the line is not the panic's, with its stack: %v", line)
	}
}

// The interceptor this server puts around every chain is the outermost layer:
// a refusal from any of them keeps its code and says the fixed message, with
// its sentence on the log.
func TestTheServersChainAnswersARefusalWithTheFixedMessage(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(NewOperatorAwareStreamInterceptor(NewRejectAllStreamInterceptor(nil), nil))

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-request-id", callerRef))
	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: "/memql.v1.MemqlService/Stream"},
		func(any, grpc.ServerStream) error { t.Error("the reject-all chain reached the handler"); return nil })
	ref := publicStreamStatus(t, err, codes.Unauthenticated, "")
	line := loggedOnce(t, log, ref, "INFO", "requires the operator credential")
	if line["method"] != "/memql.v1.MemqlService/Stream" || line["grpc_code"] != "Unauthenticated" {
		t.Errorf("the line does not say the method and code: %v", line)
	}
}

// panickingStream panics when the chain asks for its context.
type panickingStream struct{ grpc.ServerStream }

func (panickingStream) Context() context.Context { panic(rawSentinel) }

// The reject-all chain had no panic net. The server's outermost layer recovers a
// panic in any chain, logs it with its stack, and answers Internal.
func TestAPanicInTheRejectAllChainIsRecovered(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(NewOperatorAwareStreamInterceptor(NewRejectAllStreamInterceptor(nil), nil))

	err := srv.installedStreamInterceptor()(nil, panickingStream{}, &grpc.StreamServerInfo{FullMethod: "/memql.v1.MemqlService/Stream"},
		func(any, grpc.ServerStream) error { return nil })
	ref := publicStreamStatus(t, err, codes.Internal, "")
	line := loggedOnce(t, log, ref, "ERROR", rawSentinel)
	if line["failure_kind"] != "panic" || !strings.Contains(fmt.Sprint(line["stack"]), "goroutine") {
		t.Errorf("the line is not the panic's, with its stack: %v", line)
	}
}

// panic(nil) under GODEBUG=panicnil=1 recovers as nil; it is caught too.
func TestAPanicWithNilIsRecoveredToo(t *testing.T) {
	t.Setenv("GODEBUG", "panicnil=1")
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(func(any, grpc.ServerStream, *grpc.StreamServerInfo, grpc.StreamHandler) error {
		panic(nil)
	})

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: context.Background()}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return nil })
	ref := publicStreamStatus(t, err, codes.Internal, "")
	loggedOnce(t, log, ref, "ERROR")
}

// A server given no chain puts the public layer in place all the same: a panic in
// its handler is recovered and referenced.
func TestAServerWithNoChainStillRecoversAPanic(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: context.Background()}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { panic(rawSentinel) })
	ref := publicStreamStatus(t, err, codes.Internal, "")
	loggedOnce(t, log, ref, "ERROR", rawSentinel)
}

// A stream whose caller went away ends with it, Canceled: nobody reads that
// answer, so it names no reference and writes no line -- one a closed tab would
// otherwise write each time. The fixed message stands in for gRPC's own
// words all the same. A failure of the node's own on such a stream is still
// logged and referenced.
func TestAStreamWhoseCallerLeftIsNotLogged(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: gone}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return status.Error(codes.Canceled, "context canceled") })
	st, _ := status.FromError(err)
	if st.Code() != codes.Canceled || st.Message() != publicerror.Message || len(st.Details()) != 0 {
		t.Errorf("status = %v %q %v, want Canceled, the fixed message and nothing else", st.Code(), st.Message(), st.Details())
	}
	if log.text() != "" {
		t.Errorf("a stream nobody reads wrote a line:\n%s", log.text())
	}

	err = srv.installedStreamInterceptor()(nil, &fakeStream{ctx: gone}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return status.Error(codes.Internal, rawSentinel) })
	ref := publicStreamStatus(t, err, codes.Internal, "")
	loggedOnce(t, log, ref, "ERROR", rawSentinel)
}

// The account switch is a protocol signal and passes untouched.
func TestTheAccountSwitchPassesThroughUntouched(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, ss)
	})

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: context.Background()}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return accountSwitchedStatus() })
	if !isAccountSwitched(err) {
		t.Fatalf("the account switch became %v", err)
	}
	if st, _ := status.FromError(err); len(st.Details()) != 0 {
		t.Errorf("the account switch gained details: %v", st.Details())
	}
	if strings.Contains(log.text(), "public error") {
		t.Errorf("the account switch was logged as a public error:\n%s", log.text())
	}
}

// A standing refusal ends the stream with its code as the ErrorInfo reason,
// and its sentence on the log.
func TestAStandingRefusalEndsTheStreamWithItsCode(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, ss)
	})

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: context.Background()}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return verifier.StandingStatus(verifier.ErrSessionRevoked) })
	ref := publicStreamStatus(t, err, codes.Unauthenticated, "session_revoked")
	loggedOnce(t, log, ref, "INFO", "session revoked")
}

// A reference an inner layer of this server already logged is kept, not minted
// again, and not logged twice.
func TestAReferenceAlreadyLoggedIsKept(t *testing.T) {
	log := &logLines{}
	srv := NewServer("127.0.0.1:0", log.logger())
	srv.SetStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, ss)
	})
	inner := publicerror.NewRef()
	logged, _ := status.New(codes.Unavailable, publicerror.Message).WithDetails(&errdetails.ErrorInfo{
		Reason: "session_check_unavailable", Metadata: map[string]string{"error_id": inner}})

	err := srv.installedStreamInterceptor()(nil, &fakeStream{ctx: context.Background()}, &grpc.StreamServerInfo{},
		func(any, grpc.ServerStream) error { return logged.Err() })
	if ref := publicStreamStatus(t, err, codes.Unavailable, "session_check_unavailable"); ref != inner {
		t.Errorf("error_id = %s, want the inner %s", ref, inner)
	}
	if lines := log.under(t, inner); len(lines) != 0 {
		t.Errorf("the inner reference was logged again: %v", lines)
	}
}

// Every reply that carries a failure says the fixed message in its text field
// and carries the reference of the line that holds what went wrong.
func TestEveryReplyFailureSaysTheFixedMessage(t *testing.T) {
	type reply struct {
		name  string
		msg   *memqlv1.MemqlServerMessage
		check func(*memqlv1.MemqlServerMessage) (text, ref string)
		level string
	}
	// audited are the replies above that name an audit event, which the log
	// line links.
	audited := map[string]bool{"CreateAccountTokenResult": true, "IdentityAdminResult": true, "IdentityAdminResult, a failed delivery": true}
	replies := []reply{
		{"RotateAuthResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RotateAuthResult{RotateAuthResult: &memqlv1.RotateAuthResult{Error: "invalid_token", ErrorDescription: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRotateAuthResult()
				return r.GetErrorDescription(), r.GetErrorId()
			}, "INFO"},
		{"RevokeCurrentSessionResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeCurrentSessionResult{RevokeCurrentSessionResult: &memqlv1.RevokeCurrentSessionResult{ErrorCode: "unauthenticated", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRevokeCurrentSessionResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "INFO"},
		{"RevokeAllSessionsResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeAllSessionsResult{RevokeAllSessionsResult: &memqlv1.RevokeAllSessionsResult{ErrorCode: "unavailable", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRevokeAllSessionsResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "ERROR"},
		{"RevokeSessionResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeSessionResult{RevokeSessionResult: &memqlv1.RevokeSessionResult{ErrorCode: "not_found", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRevokeSessionResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "INFO"},
		{"SetSignInPolicyResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_SetSignInPolicyResult{SetSignInPolicyResult: &memqlv1.SetSignInPolicyResult{ErrorCode: "no_passkey", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetSetSignInPolicyResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "INFO"},
		{"CreateBadgeResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_CreateBadgeResult{CreateBadgeResult: &memqlv1.CreateBadgeResult{ErrorCode: "lookup_failed", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetCreateBadgeResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "ERROR"},
		{"RevokeBadgeResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeBadgeResult{RevokeBadgeResult: &memqlv1.RevokeBadgeResult{ErrorCode: "persist_failed", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRevokeBadgeResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "ERROR"},
		{"NodeMaintenanceResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_NodeMaintenanceResult{NodeMaintenanceResult: &memqlv1.NodeMaintenanceResult{ErrorCode: "bad_request", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetNodeMaintenanceResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "INFO"},
		{"CreateAccountTokenResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_CreateAccountTokenResult{CreateAccountTokenResult: &memqlv1.CreateAccountTokenResult{ErrorCode: "internal", ErrorMessage: rawSentinel, AuditEventId: "audit-1"}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetCreateAccountTokenResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "ERROR"},
		{"RevokeAccountTokenResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeAccountTokenResult{RevokeAccountTokenResult: &memqlv1.RevokeAccountTokenResult{ErrorCode: "permission_denied", ErrorMessage: rawSentinel}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetRevokeAccountTokenResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "INFO"},
		{"IdentityAdminResult", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_IdentityAdminResult{IdentityAdminResult: &memqlv1.IdentityAdminResult{ErrorCode: int32(codes.Internal), ErrorMessage: rawSentinel, AuditEventId: "audit-2"}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetIdentityAdminResult()
				return r.GetErrorMessage(), r.GetErrorId()
			}, "ERROR"},
		{"IdentityAdminResult, a failed delivery", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_IdentityAdminResult{IdentityAdminResult: &memqlv1.IdentityAdminResult{Ok: true, InvitationEmailError: rawSentinel, AuditEventId: "audit-3"}}},
			func(m *memqlv1.MemqlServerMessage) (string, string) {
				r := m.GetIdentityAdminResult()
				return r.GetInvitationEmailError(), r.GetErrorId()
			}, "ERROR"},
	}
	for _, r := range replies {
		t.Run(r.name, func(t *testing.T) {
			log := &logLines{}
			s, stream := publicErrorSession(log, context.Background())
			if err := s.sendServerMessage("m1", r.msg); err != nil {
				t.Fatal(err)
			}
			msgs := stream.snapshot()
			if len(msgs) != 1 {
				t.Fatalf("sent %d messages", len(msgs))
			}
			text, ref := r.check(msgs[0])
			if text != publicerror.Message {
				t.Errorf("the text field says %q, want the fixed message", text)
			}
			if !publicRef.MatchString(ref) {
				t.Fatalf("error_id = %q, want ^ERR-[0-9a-f]{32}$", ref)
			}
			if raw, _ := proto.Marshal(msgs[0]); bytes.Contains(raw, []byte(rawSentinel)) {
				t.Errorf("the reply carries the raw text")
			}
			line := loggedOnce(t, log, ref, r.level, rawSentinel)
			if audited[r.name] && line["audit_event_id"] == nil {
				t.Errorf("the line does not link the audit event: %v", line)
			}
		})
	}
}

// A reply that succeeded is sent as it is, with nothing to log.
func TestASuccessfulReplyIsSentAsItIs(t *testing.T) {
	log := &logLines{}
	s, stream := publicErrorSession(log, context.Background())
	sent := &memqlv1.RevokeCurrentSessionResult{Success: true, ErrorCode: "no_session"}
	if err := s.sendServerMessage("m1", &memqlv1.MemqlServerMessage{Payload: &memqlv1.MemqlServerMessage_RevokeCurrentSessionResult{RevokeCurrentSessionResult: sent}}); err != nil {
		t.Fatal(err)
	}
	got := stream.snapshot()[0].GetRevokeCurrentSessionResult()
	if got.GetErrorMessage() != "" || got.GetErrorId() != "" || got.GetErrorCode() != "no_session" {
		t.Errorf("a success was changed: %v", got)
	}
	if strings.Contains(log.text(), "public error") {
		t.Errorf("a success was logged:\n%s", log.text())
	}
}

// RotateAuth used to send the verifier's own words for a token it refused.
func TestARejectedRotationLogsWhyTheTokenWasRefused(t *testing.T) {
	_, v := newRotateAuthFixture(t)
	log := &logLines{}
	sess, cs := newSessionForRotate(&service{verifier: v, logger: log.logger()})
	sess.logger = log.logger()

	if err := sess.handleRotateAuth(&memqlv1.MemqlClientMessage{MessageId: callerRef}, &memqlv1.RotateAuthMsg{AccessToken: "definitely.not.a.jwt"}); err != nil {
		t.Fatal(err)
	}
	res := cs.lastSent().GetRotateAuthResult()
	if res.GetOk() || res.GetError() != "invalid_token" || res.GetErrorDescription() != publicerror.Message {
		t.Fatalf("RotateAuthResult = %v, want invalid_token and the fixed message", res)
	}
	if !publicRef.MatchString(res.GetErrorId()) || res.GetErrorId() == callerRef {
		t.Fatalf("error_id = %q", res.GetErrorId())
	}
	loggedOnce(t, log, res.GetErrorId(), "INFO", "invalid_token")
}

// subscription-error says its code, the fixed message and its reference; the
// filter it could not read, and the roles a kind is held to, are on the log.
func TestASubscriptionErrorSaysTheFixedMessage(t *testing.T) {
	t.Run("a filter that cannot be read", func(t *testing.T) {
		log := &logLines{}
		s, stream := publicErrorSession(log, auth.ContextWithClaims(context.Background(), map[string]any{"sub": "v1:identity:user:sub-1"}))
		s.access, s.accessLoaded = &auth.AccessContext{UserId: "v1:identity:user:sub-1", Role: auth.RoleOwner}, true
		env := &memqlv1.MemqlClientMessage{MessageId: callerRef, Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: &memqlv1.SubscribeMsg{
			SubscriptionId: callerRef,
			Kind:           memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS,
			Concept:        "v1:" + rawSentinel + ".x",
		}}}
		if err := s.handleMessage(env); err != nil {
			t.Fatal(err)
		}
		ref := subscriptionError(t, stream, codes.InvalidArgument)
		loggedOnce(t, log, ref, "INFO", rawSentinel)
	})
	t.Run("a kind held to the owner and admins", func(t *testing.T) {
		log := &logLines{}
		s, stream := publicErrorSession(log, auth.ContextWithClaims(context.Background(), map[string]any{"sub": "v1:identity:user:sub-2"}))
		s.access, s.accessLoaded = &auth.AccessContext{UserId: "v1:identity:user:sub-2", Role: auth.RoleReader}, true
		env := &memqlv1.MemqlClientMessage{MessageId: "m1", Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: &memqlv1.SubscribeMsg{
			SubscriptionId: "s1",
			Kind:           memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_ALL,
			Filter:         rawSentinel,
		}}}
		if err := s.handleMessage(env); err != nil {
			t.Fatal(err)
		}
		ref := subscriptionError(t, stream, codes.PermissionDenied)
		loggedOnce(t, log, ref, "INFO", "restricted to the owner and admin roles")
	})
	t.Run("an unsubscribe with no id", func(t *testing.T) {
		log := &logLines{}
		s, stream := publicErrorSession(log, context.Background())
		env := &memqlv1.MemqlClientMessage{MessageId: "m1", Payload: &memqlv1.MemqlClientMessage_Unsubscribe{Unsubscribe: &memqlv1.UnsubscribeMsg{}}}
		if err := s.handleMessage(env); err != nil {
			t.Fatal(err)
		}
		ref := subscriptionError(t, stream, codes.InvalidArgument)
		loggedOnce(t, log, ref, "INFO", "subscription_id required")
	})
}

// subscriptionError checks the one event sent is a subscription-error that
// says only its status, code, the fixed message and a reference.
func subscriptionError(t *testing.T, stream *recordingClientStream, code codes.Code) string {
	t.Helper()
	msgs := stream.snapshot()
	if len(msgs) != 1 || msgs[0].GetEvent() == nil {
		t.Fatalf("sent %v, want one event", msgs)
	}
	payload := msgs[0].GetEvent().GetPayload().AsMap()
	ref, _ := payload["errorId"].(string)
	if !publicRef.MatchString(ref) || ref == callerRef {
		t.Fatalf("errorId = %q", ref)
	}
	want := map[string]any{"status": "error", "code": code.String(), "message": publicerror.Message, "errorId": ref, "eventType": "subscription-error"}
	if !maps.Equal(payload, want) {
		t.Errorf("payload = %v, want %v", payload, want)
	}
	return ref
}
