package memqlws

// At the WebSocket bridge, the server's own answers pass through as the
// server sent them; what the bridge says itself -- a request it refused, a
// cancellation it answered, a session it could not open or that panicked -- is
// the code, the fixed message and a reference, and what it used to say is on
// the node's log on one line under that reference.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"nhooyr.io/websocket"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/publicerror"
)

var publicRef = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// callerRef is a reference a caller made up and sent as its own ids: it is
// never the one the bridge answers with.
const callerRef = "ERR-0123456789abcdef0123456789abcdef"

// bridgeLog is the node's log, as JSON lines.
type bridgeLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *bridgeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *bridgeLog) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (l *bridgeLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// under is every line written under ref.
func (l *bridgeLog) under(t *testing.T, ref string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(l.text()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &line), "a log line is not JSON: %s", raw)
		if strings.Contains(raw, ref) {
			out = append(out, line)
		}
	}
	return out
}

// loggedOnce is the one "public error" line under ref, at level.
func (l *bridgeLog) loggedOnce(t *testing.T, ref, level string) map[string]any {
	t.Helper()
	var lines []map[string]any
	require.Eventually(t, func() bool { lines = l.under(t, ref); return len(lines) > 0 }, 5*time.Second, 5*time.Millisecond,
		"no log line under %s; the log:\n%s", ref, l.text())
	require.Len(t, lines, 1, "the log:\n%s", l.text())
	require.Equal(t, "public error", lines[0]["msg"])
	require.Equal(t, level, lines[0]["level"])
	require.Equal(t, ref, lines[0]["error_id"])
	return lines[0]
}

// refusedWith checks a refusal the bridge wrote says the fixed message, its code
// and a reference and nothing else, and that the line under the reference holds
// the sentence and the metadata it used to send: sentence, and wasMetadata with
// its "code".
func refusedWith(t *testing.T, log *bridgeLog, detail map[string]any, sentence string, wasMetadata map[string]any) {
	t.Helper()
	line := refusedWithMetadata(t, log, detail, wasMetadata)
	require.Equal(t, sentence, line["message"])
}

// refusedWithMetadata is refusedWith for a test that pins the metadata a
// refusal used to send and not its sentence; it returns the log line.
func refusedWithMetadata(t *testing.T, log *bridgeLog, detail map[string]any, wasMetadata map[string]any) map[string]any {
	t.Helper()
	require.Equal(t, publicerror.Message, detail["message"])
	public, _ := detail["metadata"].(map[string]any)
	ref, _ := public["errorId"].(string)
	require.Regexp(t, publicRef, ref)
	require.NotEqual(t, callerRef, ref)
	want := map[string]any{"errorId": ref}
	if code, ok := wasMetadata["code"]; ok {
		want["code"] = code
	}
	require.Equal(t, want, public, "the refusal tells the caller its code and reference only")

	line := log.loggedOnce(t, ref, "INFO")
	require.Equal(t, detail["code"], line["grpc_code"])
	rest := maps.Clone(wasMetadata)
	delete(rest, "code")
	if code, ok := wasMetadata["code"]; ok {
		require.Equal(t, code, line["code"])
	}
	if len(rest) == 0 {
		require.Nil(t, line["metadata"])
	} else {
		require.Equal(t, rest, line["metadata"])
	}
	return line
}

// refusalLine is the log line of a refusal the bridge wrote, which says the
// fixed message and carries the line's reference.
func refusalLine(t *testing.T, log *bridgeLog, detail map[string]any) map[string]any {
	t.Helper()
	require.Equal(t, publicerror.Message, detail["message"])
	public, _ := detail["metadata"].(map[string]any)
	ref, _ := public["errorId"].(string)
	require.Regexp(t, publicRef, ref)
	return log.loggedOnce(t, ref, "INFO")
}

// A request the bridge refuses by its shape is answered with REQUEST_TOO_LARGE,
// the fixed message and a reference; the sentence, the values it held and the
// bound are on the log. The ids the caller sent, a made-up reference among
// them, name the request and are never the reference.
func TestABridgeRefusalSaysTheFixedMessageAndLogsItsSentence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	svc := &stubMemqlService{}
	log := &bridgeLog{}
	conn := dialBridge(t, ctx, startBridgeWith(t, Options{}, svc, bridgeSetup{log: log}))

	require.NoError(t, conn.Write(ctx, websocket.MessageText, zerosRequest(callerRef, callerRef, maxRequestValues-6)))
	detail := requireRefused(t, ctx, conn, callerRef, callerRef)
	refusedWith(t, log, detail,
		"This request is too large to send: it holds 100,001 values and one request can hold at most 100,000. Send less at once and try again.",
		map[string]any{"code": "REQUEST_TOO_LARGE", "values": "100001", "limitValues": "100000"})
	line := log.loggedOnce(t, detail["metadata"].(map[string]any)["errorId"].(string), "INFO")
	require.Equal(t, callerRef, line["request_id"], "the line names the request by the id it came with")
	requireTheSessionCarriesOn(t, ctx, conn)
}

// A queued request the caller cancelled is answered by the bridge: Canceled,
// the fixed message and a reference.
func TestACancellationTheBridgeAnswersSaysTheFixedMessage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	serverConn, peer := websocketPair(t, ctx)
	log := &bridgeLog{}
	s := &session{ctx: ctx, conn: serverConn, logger: log.logger(), writeLimit: time.Second,
		pendingSet: map[string]struct{}{}, cancelledSet: map[string]struct{}{}}

	s.answerQueuedCancellation(&queuedExecute{requestId: "r-1", msg: &memqlv1.MemqlClientMessage{MessageId: "m-1"}})

	_, data, err := peer.Read(ctx)
	require.NoError(t, err)
	var frame map[string]any
	require.NoError(t, json.Unmarshal(data, &frame))
	require.Equal(t, "m-1", frame["correlateTo"])
	refusal := frame["queryError"].(map[string]any)
	require.Equal(t, "r-1", refusal["requestId"])
	detail := refusal["error"].(map[string]any)
	require.Equal(t, codes.Canceled.String(), detail["code"])
	refusedWith(t, log, detail, "query cancelled", nil)
}

// What the server answers passes through the bridge as the server sent it: the
// server already said the fixed message and logged under its reference.
func TestAServerQueryErrorPassesThroughUntouched(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ref := publicerror.NewRef()
	svc := &queryErrorService{metadata: map[string]string{"errorId": ref, "code": "capability_not_held"}}
	log := &bridgeLog{}
	conn := dialBridge(t, ctx, startBridgeWith(t, Options{}, svc, bridgeSetup{log: log}))

	id := sendQuery(t, ctx, conn, "q")
	frame := readFrame(t, ctx, conn)
	refusal, ok := frame["queryError"].(map[string]any)
	require.True(t, ok, "got %v", frame)
	require.Equal(t, id, refusal["requestId"])
	require.Equal(t, map[string]any{
		"code":     "PermissionDenied",
		"message":  publicerror.Message,
		"metadata": map[string]any{"errorId": ref, "code": "capability_not_held"},
	}, refusal["error"])
	require.Empty(t, log.under(t, ref), "the bridge logged a line under the server's reference")
}

// A session whose stream cannot be opened closes 1011 with the reference of the
// line that says why; the reason is never the dial's own words.
func TestAStreamThatCannotOpenClosesWithItsReference(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// An address nothing listens on.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	endpoint := lis.Addr().String()
	require.NoError(t, lis.Close())

	log := &bridgeLog{}
	handler, err := New(Options{Logger: log.logger(), Endpoint: endpoint, DialTimeout: 200 * time.Millisecond})
	require.NoError(t, err)
	url := serveSignedIn(t, handler)

	conn, _, err := websocket.Dial(ctx, url+"/memql/ws", nil)
	require.NoError(t, err)
	defer conn.CloseNow()
	_, _, err = conn.Read(ctx)
	var closed websocket.CloseError
	require.True(t, errors.As(err, &closed), "the session did not close: %v", err)
	require.Equal(t, websocket.StatusInternalError, closed.Code)
	require.Regexp(t, publicRef, closed.Reason)

	line := log.loggedOnce(t, closed.Reason, "ERROR")
	require.Contains(t, line["message"], "open the memql stream")
	require.NotEmpty(t, line["error"], "the line does not say what the dial ran into")
}

// A panic in a session is logged with its stack under the reference the
// session closes with (1011), and the server's own panic net is told only to
// abort, so the panic is logged once.
func TestAPanicInASessionClosesWithItsReference(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	log := &bridgeLog{}
	logger := slog.New(&panicOn{Handler: log.logger().Handler(), msg: "memql websocket request accepted"})
	handler, err := New(Options{Logger: logger, Endpoint: "127.0.0.1:1"})
	require.NoError(t, err)
	url := serveSignedIn(t, handler)

	conn, _, err := websocket.Dial(ctx, url+"/memql/ws", nil)
	require.NoError(t, err)
	defer conn.CloseNow()
	_, _, err = conn.Read(ctx)
	var closed websocket.CloseError
	require.True(t, errors.As(err, &closed), "the session did not close: %v", err)
	require.Equal(t, websocket.StatusInternalError, closed.Code)
	require.Regexp(t, publicRef, closed.Reason)

	line := log.loggedOnce(t, closed.Reason, "ERROR")
	require.Equal(t, "panic", line["failure_kind"])
	require.Equal(t, "SENTINEL-raw-panic", line["panic"])
	require.Contains(t, line["stack"], "ServeHTTP")
}

// serveSignedIn serves handler to a signed-in caller and returns its URL.
func serveSignedIn(t *testing.T, handler *Handler) string {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := map[string]any{"role": "admin", "sub": "tester"}
		handler.ServeHTTP(w, r.WithContext(auth.ContextWithClaims(r.Context(), claims)))
	}))
	t.Cleanup(app.Close)
	return "ws" + strings.TrimPrefix(app.URL, "http")
}

// panicOn is a log handler that panics on the record whose message is msg: a
// fault inside a session, after the upgrade.
type panicOn struct {
	slog.Handler
	msg string
}

func (p *panicOn) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == p.msg {
		panic("SENTINEL-raw-panic")
	}
	return p.Handler.Handle(ctx, r)
}

func (p *panicOn) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &panicOn{Handler: p.Handler.WithAttrs(attrs), msg: p.msg}
}

func (p *panicOn) WithGroup(name string) slog.Handler {
	return &panicOn{Handler: p.Handler.WithGroup(name), msg: p.msg}
}

// queryErrorService answers every query with a QueryError as the server sends
// one.
type queryErrorService struct {
	memqlv1.UnimplementedMemqlServiceServer
	metadata map[string]string
}

func (s *queryErrorService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		exec := msg.GetExecuteQuery()
		if exec == nil {
			continue
		}
		if err := stream.Send(&memqlv1.MemqlServerMessage{
			MessageId:   uuid.NewString(),
			CorrelateTo: msg.GetMessageId(),
			Payload: &memqlv1.MemqlServerMessage_QueryError{QueryError: &memqlv1.QueryErrorMsg{
				RequestId: exec.GetRequestId(),
				Error:     &memqlv1.QueryError{Code: "PermissionDenied", Message: publicerror.Message, Metadata: s.metadata},
			}},
		}); err != nil {
			return err
		}
	}
}

func TestPreUpgradeRefusalHasOneLoggedReference(t *testing.T) {
	t.Setenv(auth.PublicReadsEnabledEnv, "false")
	for _, tc := range []struct {
		method string
		status int
		code   string
	}{{"POST", 405, "method_not_allowed"}, {"GET", 401, "unauthenticated"}} {
		t.Run(tc.method, func(t *testing.T) {
			log := &bridgeLog{}
			h := &Handler{logger: log.logger()}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tc.method, "/ws", nil))
			require.Equal(t, tc.status, rec.Code)
			var body map[string]string
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, publicerror.Message, body["message"])
			require.Equal(t, tc.code, body["code"])
			require.True(t, publicerror.IsRef(body["error_id"]))
			require.Len(t, log.under(t, body["error_id"]), 1)
		})
	}
}

type terminalErrorService struct {
	memqlv1.UnimplementedMemqlServiceServer
	err error
}

func (s *terminalErrorService) Stream(stream memqlv1.MemqlService_StreamServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	return s.err
}

func TestATerminalStreamRefusalRelaysTheNodesReference(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := publicerror.NewRef()
	st, err := status.New(codes.PermissionDenied, publicerror.Message).WithDetails(&errdetails.ErrorInfo{Reason: "capability_not_held", Metadata: map[string]string{"error_id": ref}})
	require.NoError(t, err)
	bridge := &bridgeLog{}
	conn := dialBridge(t, ctx, startBridgeWith(t, Options{}, &terminalErrorService{err: st.Err()}, bridgeSetup{log: bridge}))
	_, _, err = conn.Read(ctx)
	var closeErr websocket.CloseError
	require.ErrorAs(t, err, &closeErr)
	require.Equal(t, websocket.StatusPolicyViolation, closeErr.Code)
	require.Equal(t, ref, closeErr.Reason)
	require.Empty(t, bridge.under(t, ref))
}
