package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/grpclimits"
	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/publicerror"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	GatewayPath            = "/memql/query"
	defaultGatewayTimeout  = 30 * time.Second
	defaultGatewayClientId = "memql-http-gateway"
)

// queryResponse is the internal representation of an HTTP query response.
type queryResponse struct {
	Result *memqlv1.Result       `json:"result,omitempty"`
	Errors []*memqlv1.QueryError `json:"errors,omitempty"`
}

// GatewayOptions configures the HTTP gateway that proxies /memql/query traffic to the gRPC service.
type GatewayOptions struct {
	Logger         *slog.Logger
	Endpoint       string
	DialOpts       []grpc.DialOption
	RequestTimeout time.Duration
}

// Gateway provides an http.Handler-compatible bridge that forwards requests to the MemQL gRPC stream.
type Gateway struct {
	logger         *slog.Logger
	client         memqlv1.MemqlServiceClient
	conn           *grpc.ClientConn
	requestTimeout time.Duration
}

// NewGateway constructs a Gateway instance that forwards HTTP requests to the MemQL gRPC server.
func NewGateway(opts GatewayOptions) (*Gateway, error) {
	dialOpts := opts.DialOpts
	if len(dialOpts) == 0 {
		dialOpts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	}
	// The gateway receives what the server may send, not gRPC's 4 MiB default: an
	// answer over the default is a read error on the stream, and the caller got a
	// 500 with the library's words instead of the answer. It comes FIRST so that
	// dial options of the caller's own, which come after it, still win.
	dialOpts = append([]grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(grpclimits.MaxMessageBytes)),
	}, dialOpts...)

	endpoint := normalizeEndpoint(opts.Endpoint)
	conn, err := grpc.NewClient(endpoint, dialOpts...)
	if err != nil {
		return nil, err
	}

	return &Gateway{
		logger:         opts.Logger,
		client:         memqlv1.NewMemqlServiceClient(conn),
		conn:           conn,
		requestTimeout: resolveGatewayTimeout(opts.RequestTimeout),
	}, nil
}

// InterceptedPaths returns the request paths this gateway serves from
// MIDDLEWARE, ahead of the mux (memql#3004).
//
// # Why this exists
//
// Middleware-mounted routes were a registration channel nothing modelled.
// Everything memql#2939's boot assertion knows about arrives either through
// `a.handleRoute` (recorded in `a.registeredRoutes`) or through
// `server.ContractRoutes()`. This gateway is neither: `Middleware()` is
// appended on EVERY binary including identity, and `shouldHandle` claims the
// request before it ever reaches the mux. So `POST /memql/query` was served on
// a verifier-less binary while appearing in no declaration and failing no
// check -- not because it was judged safe, but because nothing was looking.
//
// Declaring it here puts the channel INTO the model: unauthenticatedSurface-
// Routes folds this in, so the path must appear in PublicPaths() or
// HandlerAuthorizedPaths() or the identity binary refuses to boot. A future
// middleware-mounted route inherits that, which is the actual fix -- the
// specific path was never the problem.
//
// Verified rather than trusted: TestInterceptedPathsMatchShouldHandle drives
// the real predicate, so this list cannot drift from what is actually claimed.
func InterceptedPaths() []string {
	return []string{GatewayPath}
}

// Middleware returns an http middleware that intercepts /memql/query POSTs.
func (g *Gateway) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if g != nil && g.shouldHandle(r) {
				g.handleQuery(w, r)
				return
			}
			if next != nil {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// Close releases resources associated with the gateway.
func (g *Gateway) Close() {
	if g == nil {
		return
	}
	if g.conn != nil {
		_ = g.conn.Close()
	}
}

func (g *Gateway) shouldHandle(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if r.Method != http.MethodPost {
		return false
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}
	return strings.EqualFold(path, GatewayPath) || strings.HasSuffix(path, GatewayPath)
}

func (g *Gateway) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}

	req, err := decodeQueryRequest(r)
	if err != nil {
		g.writeError(w, r, http.StatusBadRequest, publicerror.Refusal, err.Error())
		return
	}
	if strings.TrimSpace(req.GetQuery()) == "" {
		g.writeError(w, r, http.StatusBadRequest, publicerror.Refusal, "query cannot be empty")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), g.requestTimeout)
	defer cancel()

	ctx = g.attachMetadata(ctx, r.Header)
	stream, err := g.client.Stream(ctx)
	if err != nil {
		g.writeGRPCError(w, r, err)
		return
	}
	defer stream.CloseSend()

	// io.EOF says only that the server has ended the stream already. Why is
	// what receiving answers.
	requestId, unsent := g.sendQuery(stream, req)
	if unsent != nil && !errors.Is(unsent, io.EOF) {
		g.writeGRPCError(w, r, unsent)
		return
	}
	response, _, err := receiveAnswer(stream, requestId)
	if err == nil {
		err = unsent // it gave no reason
	}
	if err != nil {
		g.writeGRPCError(w, r, err)
		return
	}
	g.writeQueryResponse(w, r, http.StatusOK, response)
}

// QueryAnswer is one query's answer, or one page of it.
type QueryAnswer struct {
	// Data is the answer's rows as POST /memql/query gives them: result.data,
	// or the nodes of result.bundle when there is no data. A row that is no
	// object, such as a number, is {"value": <the row>}.
	Data    []map[string]any
	HasMore bool
	Cursor  string
}

// QueryRefusal is a query that was refused or failed. It holds what the caller
// may be told; the sentence about it is on the log line its reference names.
type QueryRefusal struct {
	// Code is the protocol's own code, such as memql.CodeCapabilityNotHeld, or
	// the name of the gRPC code when the server gave none.
	Code string
	// Status is what POST /memql/query answers a stream that ends with that
	// gRPC code.
	Status int
	// Reference is the server's, or the gateway's when nothing was heard from
	// the server.
	Reference string
}

func (r *QueryRefusal) Error() string {
	return fmt.Sprintf("the query was refused or failed: %s (status %d, reference %s)", r.Code, r.Status, r.Reference)
}

// Query runs one query, or fetches the page of it that cursor names, for a
// caller inside this process: the exchange handleQuery makes for a request, on
// a stream of its own. authorization is the value of the caller's Authorization
// header, and the only credential that is sent: one that ctx carries is not.
//
// A query has the time ctx has, and no limit of the gateway's. When ctx ends
// first the error wraps ctx.Err(), and what the query had done by then is not
// known. Every other failure is a *QueryRefusal. Its code is Unavailable only
// when the query did not run, and Unknown when the answer was lost and it may
// have. The stream is closed before Query returns, whatever came of it.
func (g *Gateway) Query(ctx context.Context, authorization, query, cursor string) (QueryAnswer, error) {
	return g.QueryApproved(ctx, authorization, "", query, cursor)
}

// QueryApproved is Query for a call that a person approved: approval is the row of their
// request, or "" for none. The door's line hands it to what the call runs, as
// auth.AssistantCaller.Approval. At the server's address it says nothing.
func (g *Gateway) QueryApproved(ctx context.Context, authorization, approval, query, cursor string) (QueryAnswer, error) {
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(ctx, nil))
	defer cancel()

	with := g.attachMetadata(ctx, http.Header{"Authorization": {authorization}})
	if approval != "" {
		with = metadata.AppendToOutgoingContext(with, approvalMetadata, approval)
	}
	stream, err := g.client.Stream(with)
	if err != nil {
		return QueryAnswer{}, g.streamRefusal(ctx, err, false)
	}
	defer stream.CloseSend()
	// io.EOF says only that the server has ended the stream already. Why is
	// what receiving answers.
	requestId, err := g.sendQuery(stream, &memqlv1.ExecuteQueryMsg{Query: query, Cursor: cursor})
	if err != nil && !errors.Is(err, io.EOF) {
		return QueryAnswer{}, g.streamRefusal(ctx, err, false)
	}
	response, done, err := receiveAnswer(stream, requestId)
	if err != nil {
		return QueryAnswer{}, g.streamRefusal(ctx, err, true)
	}
	if len(response.Errors) > 0 {
		return QueryAnswer{}, errorRefusal(ctx, response.Errors[0])
	}
	if !done || response.Result == nil {
		return QueryAnswer{}, g.streamRefusal(ctx, errors.New("the stream ended without the answer"), true)
	}

	result := resultFields(response.Result)
	rows, ok := result["data"].([]any)
	if !ok {
		bundle, _ := result["bundle"].(map[string]any)
		rows, _ = bundle["nodes"].([]any)
	}
	answer := QueryAnswer{HasMore: response.Result.GetMeta().GetHasMore(), Cursor: response.Result.GetMeta().GetCursor()}
	for _, row := range rows {
		fields, ok := row.(map[string]any)
		if !ok {
			fields = map[string]any{"value": row}
		}
		answer.Data = append(answer.Data, fields)
	}
	return answer, nil
}

// streamRefusal is the error of a query whose stream failed with err. A status
// with a reference is the server's own word, and on its log. Any other failure
// is a connection that was not made or that broke, and is logged here.
//
// Once the query was sent it may have run. Then a connection that broke is
// Unknown, whatever broke, and so is a server that ended the stream as
// Unavailable: it does that to a stream whose credential it can no longer
// check, with the query at work or not.
func (g *Gateway) streamRefusal(ctx context.Context, err error, sent bool) error {
	if over := endOf(ctx); over != nil {
		return notWaitedFor(over)
	}
	st := status.Convert(err)
	code := st.Code()
	reason, ref := statusReference(st)
	heard := publicerror.IsRef(ref)
	if sent && (!heard || code == codes.Unavailable) {
		code, reason = codes.Unknown, ""
	}
	if !heard {
		ref = g.record(ctx, kindOf(code), "message", st.Message(), "grpc_code", st.Code().String())
	}
	return newQueryRefusal(code, reason, ref)
}

// errorRefusal is the error of a query the server answered with a failure.
func errorRefusal(ctx context.Context, failure *memqlv1.QueryError) error {
	code := codeNamed(failure.GetCode())
	if over := endOf(ctx); over != nil && (code == codes.Canceled || code == codes.DeadlineExceeded) {
		return notWaitedFor(over)
	}
	return newQueryRefusal(code, failure.GetMetadata()["code"], failure.GetMetadata()[errorIdKey])
}

func newQueryRefusal(code codes.Code, reason, ref string) *QueryRefusal {
	if reason == "" {
		reason = code.String()
	}
	return &QueryRefusal{Code: reason, Status: mapGRPCCodeToHTTP(code), Reference: ref}
}

func notWaitedFor(over error) error {
	return fmt.Errorf("the query was not waited for: %w", over)
}

// endOf is why ctx is over, or nil while it is not. A deadline that has passed
// counts before ctx says so: the server watches the same one, and may tell of
// it a moment earlier.
func endOf(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// codeNamed is the gRPC code a QueryError names (answerQueryError).
func codeNamed(name string) codes.Code {
	for code := codes.OK; code <= codes.Unauthenticated; code++ {
		if code.String() == name {
			return code
		}
	}
	return codes.Unknown
}

// sendQuery says hello on a stream and asks it one query, and answers the id
// the answer will carry.
func (g *Gateway) sendQuery(stream memqlv1.MemqlService_StreamClient, req *memqlv1.ExecuteQueryMsg) (string, error) {
	requestId := id.NewShortId()
	if err := g.sendClientHello(stream); err != nil {
		return requestId, err
	}
	return requestId, stream.Send(&memqlv1.MemqlClientMessage{
		MessageId: id.NewShortId(),
		Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
			ExecuteQuery: &memqlv1.ExecuteQueryMsg{
				RequestId: requestId,
				Query:     req.GetQuery(),
				Variables: req.GetVariables(),
				Cursor:    req.GetCursor(),
			},
		},
	})
}

// receiveAnswer waits for the answer to the query with this id. done reports
// that it is complete: the server may end the stream before, and then the
// response is what had come.
func receiveAnswer(stream memqlv1.MemqlService_StreamClient, requestId string) (response *queryResponse, done bool, err error) {
	response = &queryResponse{}
	for {
		serverMsg, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			return response, false, nil
		}
		if recvErr != nil {
			return nil, false, recvErr
		}

		switch payload := serverMsg.GetPayload().(type) {
		case *memqlv1.MemqlServerMessage_QueryResult:
			if payload.QueryResult.GetRequestId() != requestId {
				continue
			}
			response.Result = payload.QueryResult.GetResult()
			if payload.QueryResult.GetDone() {
				return response, true, nil
			}
		case *memqlv1.MemqlServerMessage_QueryError:
			if payload.QueryError.GetRequestId() != requestId {
				continue
			}
			// The server's answer, already public (sendQueryErrorWithMetadata):
			// relayed as it was sent.
			if payload.QueryError.GetError() != nil {
				response.Errors = append(response.Errors, payload.QueryError.GetError())
			}
			return response, true, nil
		}
	}
}

func (g *Gateway) sendClientHello(stream memqlv1.MemqlService_StreamClient) error {
	if stream == nil {
		return errors.New("stream unavailable")
	}
	return stream.Send(&memqlv1.MemqlClientMessage{
		MessageId: id.NewShortId(),
		Payload: &memqlv1.MemqlClientMessage_ClientHello{
			ClientHello: &memqlv1.ClientHello{
				ClientId:   defaultGatewayClientId,
				SdkName:    "memql",
				SdkVersion: "gateway",
			},
		},
	})
}

func (g *Gateway) attachMetadata(ctx context.Context, headers http.Header) context.Context {
	if headers == nil {
		return ctx
	}
	var pairs []string
	if auth := strings.TrimSpace(headers.Get("Authorization")); auth != "" {
		pairs = append(pairs, "authorization", auth)
	}
	if len(pairs) == 0 {
		return ctx
	}
	return metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))
}

func decodeQueryRequest(r *http.Request) (*memqlv1.ExecuteQueryMsg, error) {
	if r == nil || r.Body == nil {
		return nil, errors.New("request body missing")
	}
	defer r.Body.Close()

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("request body missing")
	}

	var req memqlv1.ExecuteQueryMsg
	if err := protojson.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	if req.Variables == nil {
		req.Variables = &structpb.Struct{Fields: make(map[string]*structpb.Value)}
	}
	return &req, nil
}

func resolveGatewayTimeout(requestTimeout time.Duration) time.Duration {
	if requestTimeout <= 0 {
		return defaultGatewayTimeout
	}
	return requestTimeout
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	if w == nil {
		return
	}
	w.Header().Set("Allow", http.MethodPost)
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
}

// writeError answers a failure of the gateway's own: the status, and
// {"error": <the fixed message>, "error_id": <reference>} where the reference is
// the one diagnosis is logged under first. attrs are logged with it.
func (g *Gateway) writeError(w http.ResponseWriter, r *http.Request, statusCode int, kind publicerror.Kind, diagnosis string, attrs ...any) {
	line := append([]any{"path", r.URL.Path, "status", statusCode, "message", diagnosis}, attrs...)
	writePublicError(w, statusCode, g.record(r.Context(), kind, line...))
}

// record logs a failure of the gateway's own and answers the reference it is
// logged under: the one ctx has, or a new one.
func (g *Gateway) record(ctx context.Context, kind publicerror.Kind, line ...any) string {
	ref := publicerror.RefFrom(ctx)
	if ref == "" {
		ref = publicerror.NewRef()
	}
	publicerror.Record(ctx, g.logger, ref, kind, line...)
	return ref
}

// writePublicError writes the gateway's failure body under ref, which is
// already on a log line: the gateway's, or the server's when it is relayed.
func writePublicError(w http.ResponseWriter, statusCode int, ref string) {
	if w == nil {
		return
	}
	type errorPayload struct {
		Error   string `json:"error"`
		ErrorId string `json:"error_id"`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(errorPayload{Error: publicerror.Message, ErrorId: ref})
}

func (g *Gateway) writeQueryResponse(w http.ResponseWriter, r *http.Request, statusCode int, resp *queryResponse) {
	if w == nil {
		return
	}
	if resp == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte("{}"))
		return
	}

	// Build a JSON-friendly response structure with omission semantics:
	// - Present fields with data = included
	// - Absent/empty/not-applicable fields = omitted entirely
	output := make(map[string]any)

	// Result: only include if present
	if resp.Result != nil {
		output["result"] = resultFields(resp.Result)
	}
	// If result is nil, omit it entirely (don't add to output)

	// Errors: only include if non-empty
	if len(resp.Errors) > 0 {
		errList := make([]map[string]any, 0, len(resp.Errors))
		for _, e := range resp.Errors {
			if e != nil {
				errData, err := protojson.MarshalOptions{}.Marshal(e)
				if err == nil {
					var errMap map[string]any
					if json.Unmarshal(errData, &errMap) == nil {
						errList = append(errList, errMap)
					}
				}
			}
		}
		output["errors"] = errList
	}
	// If no errors, omit the errors field entirely

	// Encoded before anything is written, so a failure to encode is answered
	// with a status of its own and not after a 200 already sent.
	data, err := json.Marshal(output)
	if err != nil {
		g.writeError(w, r, http.StatusInternalServerError, publicerror.Failure, "could not encode the response", "error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(data)
}

// resultFields is a result as the response's JSON holds it.
func resultFields(result *memqlv1.Result) map[string]any {
	resultMap := make(map[string]any)

	// Bundle: only include if present (not nil)
	if result.Bundle != nil {
		bundleData, err := protojson.MarshalOptions{}.Marshal(result.Bundle)
		if err == nil {
			var bundleMap map[string]any
			if json.Unmarshal(bundleData, &bundleMap) == nil {
				// Omit empty arrays inside bundle
				if nodes, ok := bundleMap["nodes"].([]any); ok && len(nodes) == 0 {
					delete(bundleMap, "nodes")
				}
				if edges, ok := bundleMap["edges"].([]any); ok && len(edges) == 0 {
					delete(bundleMap, "edges")
				}
				if rootIds, ok := bundleMap["rootIds"].([]any); ok && len(rootIds) == 0 {
					delete(bundleMap, "rootIds")
				}
				resultMap["bundle"] = bundleMap
			}
		}
	}
	// If bundle is nil, omit it entirely (don't add to resultMap)

	// Data: only include if non-empty
	if len(result.Data) > 0 {
		dataList := make([]any, 0, len(result.Data))
		for _, v := range result.Data {
			if v != nil {
				dataList = append(dataList, v.AsInterface())
			}
		}
		resultMap["data"] = dataList
	}
	// If data is empty, omit it entirely (don't add to resultMap)

	// A full page can have a continuation even when its final
	// projection is empty. Keep internal timing and node IDs off the wire.
	if meta := result.GetMeta(); meta.GetHasMore() || meta.GetCursor() != "" {
		page := map[string]any{"hasMore": meta.GetHasMore()}
		if meta.GetCursor() != "" {
			page["cursor"] = meta.GetCursor()
		}
		resultMap["meta"] = page
	}
	return resultMap
}

// writeGRPCError answers a stream that failed, with the status its code maps
// to. A failure the server ended the stream with carries the server's
// reference in its ErrorInfo (withPublicErrors): a trusted upstream reference,
// relayed without a second one or a line of the gateway's. Any other -- the
// server could not be reached, the connection broke -- is the gateway's own,
// logged under a reference it mints.
func (g *Gateway) writeGRPCError(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		g.writeError(w, r, http.StatusInternalServerError, publicerror.Failure, "the stream failed without an error")
		return
	}
	st := status.Convert(err)
	code := mapGRPCCodeToHTTP(st.Code())
	if _, ref := statusReference(st); publicerror.IsRef(ref) {
		writePublicError(w, code, ref)
		return
	}
	g.writeError(w, r, code, kindOf(st.Code()), st.Message(), "grpc_code", st.Code().String())
}

func mapGRPCCodeToHTTP(code codes.Code) int {
	switch code {
	case codes.InvalidArgument, codes.FailedPrecondition:
		return http.StatusBadRequest
	case codes.Unauthenticated:
		return http.StatusUnauthorized
	case codes.PermissionDenied:
		return http.StatusForbidden
	case codes.NotFound:
		return http.StatusNotFound
	case codes.Unavailable:
		return http.StatusServiceUnavailable
	case codes.DeadlineExceeded:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

func normalizeEndpoint(address string) string {
	trimmed := strings.TrimSpace(address)
	if trimmed == "" {
		return "127.0.0.1" + defaultAddress
	}
	if strings.HasPrefix(trimmed, ":") {
		return "127.0.0.1" + trimmed
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "localhost:") {
		return "127.0.0.1" + trimmed[len("localhost"):]
	}
	return trimmed
}
