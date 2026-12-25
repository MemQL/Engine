package memql

// assistant_stream_interceptor.go -- AN ASSISTANT'S STREAM.
//
// An assistant that a person connected holds a token of a kind of its own. No
// place that admits people or machines takes it. It opens an app's door, an
// HTTP route, and what the door runs for it runs here: on the stream every
// other call uses, with the assistant's own token, judged by the rules that
// judge the person. The door adds nothing to it.
//
// NewAssistantStreamInterceptor goes around the whole chain and asks first
// where a stream comes from (inprocess.go):
//
//   - At the server's address the stream goes on to the chain as it came, and
//     the chain refuses an assistant's token.
//   - On the door's line an assistant is admitted, and nobody else is: no
//     person, no machine, no operator, and no stream without a credential on an
//     instance that answers the public.
//
// That the door checked the request is not relied on. The token is verified
// here, and its connection must still stand, as for any stream that opens.
//
// An admitted stream runs calls and does nothing else (isAssistantPayload). It
// is never the person's own session: auth.AssistantSession names it, and
// auth.RequirePersonSession refuses it. Its calls run in the account the
// connection was made for (bindConnectionAccount), not in the one the person
// is working in, and change something only through a builtin
// (refuseAssistantCall). What an assistant is told of a call that ended badly
// says whether it was refused, and so changed nothing (assistantFailure).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
)

// NewAssistantStreamInterceptor wraps base and admits an assistant's token
// (verifier.ClassAssistant) on the door's line, and nothing else there. Every
// other stream goes to base untouched.
func NewAssistantStreamInterceptor(base grpc.StreamServerInterceptor, v *verifier.Verifier, logger *slog.Logger) grpc.StreamServerInterceptor {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if !onTheDoorsLine(ss.Context()) {
			if base == nil {
				return status.Error(codes.Internal, "auth not configured")
			}
			return base(srv, ss, info, handler)
		}
		// The server carries other services on the same listeners, and the pin
		// below reads this one's messages only.
		if info.FullMethod != memqlv1.MemqlService_Stream_FullMethodName {
			return status.Error(codes.PermissionDenied, "the door's line leads to "+memqlv1.MemqlService_Stream_FullMethodName+" alone")
		}
		vc, err := admitAssistant(ss.Context(), v, logger)
		if err != nil {
			return err
		}
		logger.Debug("grpc auth: assistant admitted",
			"subject", vc.UserId, "session_id", vc.SessionId, "assistant", vc.Assistant)
		// The token has done its work. A builtin's handler is an app's code, and
		// it runs under this context.
		ctx := auth.ContextWithAssistantSession(verifier.AttachToContext(withoutToken(ss.Context()), vc), auth.AssistantCaller{
			UserID: vc.UserId, SessionID: vc.SessionId, Label: vc.Assistant, Account: vc.Account,
			Approval: approvalOf(ss.Context()),
		})
		return handler(srv, &assistantStream{ServerStream: ss, ctx: ctx, logger: logger})
	}
}

// admitAssistant answers the verified token of an assistant whose connection
// still stands, or the status the stream ends with.
func admitAssistant(ctx context.Context, v *verifier.Verifier, logger *slog.Logger) (*verifier.VerifiedClaims, error) {
	if v == nil {
		return nil, status.Error(codes.Internal, "verifier not configured")
	}
	scheme, token := schemeAndTokenFromMetadata(ctx)
	if !strings.EqualFold(scheme, "Bearer") {
		metrics.AuthReject(metrics.SurfaceGRPC, metrics.ReasonMissingToken, metrics.CodeUnauthenticated)
		return nil, status.Error(codes.Unauthenticated, "the door's line takes a bearer token")
	}
	vc, err := v.VerifyAssistant(ctx, token)
	if err != nil {
		logger.Warn("grpc auth: refused on the door's line", "error", err)
		metrics.AuthReject(metrics.SurfaceGRPC, verifier.RejectReason(err), metrics.CodeUnauthenticated)
		return nil, status.Error(codes.Unauthenticated, verifier.RejectMessage(err))
	}
	if err := v.CheckStanding(ctx, vc); err != nil {
		logger.Info("grpc auth: credential no longer stands",
			"subject", vc.UserId, "session_id", vc.SessionId, "reason", verifier.DescribeStanding(err))
		verifier.RecordStandingReject(metrics.SurfaceGRPC, err)
		return nil, verifier.StandingStatus(err)
	}
	return vc, nil
}

// approvalMetadata is where the door's gateway says which approval a call runs with
// (Gateway.QueryApproved). It is read on the door's line alone, which nothing but that
// gateway sends on, and the gateway sends nothing there that a context of its caller has.
const approvalMetadata = "memql-approval"

func approvalOf(ctx context.Context) string {
	for _, approval := range metadata.ValueFromIncomingContext(ctx, approvalMetadata) {
		return approval
	}
	return ""
}

// withoutToken is ctx, the context of a stream, as an app's code may have it.
// What came with the stream can be read there twice: off the metadata, and off
// the context of the stream that gRPC keeps there. So the one is answered
// without the token, and the other without a context.
//
// What that covers stands in fields without an exported name, because reflection
// gives out what stands in the others: the context under a context.WithValue,
// and a stream that a struct embeds. Private fields can still be read, with
// reflection and with unsafe, and nothing inside one process prevents that.
func withoutToken(ctx context.Context) context.Context {
	sent, _ := metadata.FromIncomingContext(ctx)
	sent.Delete("authorization")
	sent.Delete(approvalMetadata) // auth.AssistantSession says it
	instead := metadata.NewIncomingContext(context.Background(), sent)
	instead = grpc.NewContextWithServerTransportStream(instead, coveredStream{grpc.ServerTransportStreamFromContext(ctx)})
	return coveredContext{under: ctx, instead: instead}
}

// coveredContext is the context under it, except where instead has a value.
type coveredContext struct{ under, instead context.Context }

func (c coveredContext) Deadline() (time.Time, bool) { return c.under.Deadline() }
func (c coveredContext) Done() <-chan struct{}       { return c.under.Done() }
func (c coveredContext) Err() error                  { return c.under.Err() }

func (c coveredContext) Value(key any) any {
	if v := c.instead.Value(key); v != nil {
		return v
	}
	return c.under.Value(key)
}

// coveredStream is the stream under it, for what gRPC asks of one and no more.
type coveredStream struct{ under grpc.ServerTransportStream }

func (s coveredStream) Method() string                  { return s.under.Method() }
func (s coveredStream) SetHeader(md metadata.MD) error  { return s.under.SetHeader(md) }
func (s coveredStream) SendHeader(md metadata.MD) error { return s.under.SendHeader(md) }
func (s coveredStream) SetTrailer(md metadata.MD) error { return s.under.SetTrailer(md) }

// assistantStream is an admitted stream: it carries the assistant on its
// context, and ends at the first message that is not one of an assistant's,
// before a handler sees it.
type assistantStream struct {
	grpc.ServerStream
	ctx    context.Context
	logger *slog.Logger
}

func (s *assistantStream) Context() context.Context { return s.ctx }

func (s *assistantStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	envelope, ok := m.(*memqlv1.MemqlClientMessage)
	if !ok || !isAssistantPayload(envelope.GetPayload()) {
		s.logger.Warn("assistant stream received an off-surface payload",
			"payload_type", payloadTypeName(envelope.GetPayload()))
		return status.Error(codes.PermissionDenied, "an assistant's stream runs queries only")
	}
	return nil
}

// isAssistantPayload returns true for the messages an assistant's stream takes:
// a query, and what it takes to open the stream, acknowledge and cancel one.
// Neither a rotation nor a subscription is among them: the door opens a stream
// for each call and closes it with the answer (Gateway.Query), so none outlasts
// its call or needs another token. A message added to the protocol is refused
// until it is named here.
func isAssistantPayload(payload any) bool {
	switch payload.(type) {
	case *memqlv1.MemqlClientMessage_ClientHello,
		*memqlv1.MemqlClientMessage_Ack,
		*memqlv1.MemqlClientMessage_CancelRequest,
		*memqlv1.MemqlClientMessage_ExecuteQuery:
		return true
	}
	return false
}

// bindConnectionAccount binds an assistant's call to the account its connection
// was made for. The call of anybody else is left as it is. ctx carries the
// caller already (bindCaller).
//
// The account is the token's, and the token cannot say whether the person has
// left it since, so their accounts are read for every call. A person who is no
// longer in it is refused, and none of their other accounts is tried: the
// assistant was let into this one.
func (s *streamSession) bindConnectionAccount(ctx context.Context) (context.Context, error) {
	assistant, ok := auth.AssistantSession(s.stream.Context())
	if !ok {
		return ctx, nil
	}
	accounts, err := s.service.accountsOf(ctx, assistant.UserID)
	if err != nil {
		code := codes.Unavailable
		if gone, ok := callerGoneCode(ctx); ok {
			code = gone
		}
		return nil, &structuredQueryError{code: code, message: "whether the person is still in the connection's account could not be read", cause: err}
	}
	account := memqlengine.BareShortId(assistant.Account)
	for _, in := range accounts {
		if in.AccountID != account {
			continue
		}
		bound := auth.ContextWithSessionAccount(ctx, assistant.UserID, auth.SessionAccount{Account: account, SetBy: auth.SessionAccountConnection})
		// Bound for the person the token names. A call that runs as somebody
		// else would run in no account, so it does not run.
		if _, ok := auth.SessionAccountFromContext(bound); ok {
			return bound, nil
		}
	}
	return nil, s.service.queryFailure(ctx, fmt.Errorf("%w: the person is not in the account this connection was made for", memqlengine.ErrCapabilityNotHeld))
}

// refuseAssistantCall refuses an assistant's call for what its text is, before
// any of it runs. ctx is the one the call would run under: the text is read from
// it in the same way when it is run (DataVerb).
//
// A call that writes by itself is a mutation, an insert() literal or a logic. It
// is judged by its person's role alone, and cannot tell an assistant from them.
// A builtin's handler can (auth.AssistantSession), so a builtin is what an
// assistant changes something through. What the handler then calls is its own,
// and passes no stream.
//
// A text that cannot be read is answered as that here, where it is certain that
// nothing ran. Once a call runs, the same error can be one that a builtin's
// handler met on its way.
func (s *streamSession) refuseAssistantCall(ctx context.Context, query string) error {
	if _, ok := auth.AssistantSession(s.stream.Context()); !ok {
		return nil
	}
	verb, err := s.service.engine.DataVerb(ctx, query)
	if errors.Is(err, memqlengine.ErrEngineNotInitialized) {
		return &structuredQueryError{code: codes.Unavailable, message: "there is no engine to say whether the call writes", cause: err}
	}
	if err != nil {
		reason := memqlengine.ErrorCodeInvalidArgument
		if errors.Is(err, memqlengine.ErrFunctionNotFound) {
			reason = memqlengine.ErrorCodeUnknownFunction
		}
		return &structuredQueryError{code: codes.InvalidArgument, message: err.Error(), metadata: map[string]string{"code": string(reason)}, cause: err}
	}
	if verb != auth.VerbRead {
		return s.service.queryFailure(ctx, fmt.Errorf("%w: the call writes by itself, and an assistant changes something only through a builtin", memqlengine.ErrCapabilityNotHeld))
	}
	return nil
}

// assistantFailure is queryFailure for an assistant's call. The app behind the
// door goes by what it is told, and after a refusal it takes for granted that
// nothing was changed. So a refusal is what the call itself was refused for
// (memqlengine.OwnError), in one of three codes or in the builtin's own
// (memqlengine.BuiltinRefusal), whose status has to be a refusal's. One because the
// connection has ended reads as it does where a stream opens (verifier.StandingStatus).
// Anything else is the node's failure and is told without a code, also when the words
// of the error suggest one (memqlengine.WrapError): that is on the log line only.
func assistantFailure(ctx context.Context, err error) error {
	own := memqlengine.OwnError(err)
	code, diagnostic := classifyEngineError(own)
	message, reason := err.Error(), ""
	gone, left := callerGoneCode(ctx)
	var refusal *memqlengine.BuiltinRefusal
	switch {
	case errors.Is(own, memqlengine.ErrCapabilityNotHeld):
		code, reason = codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld
	case auth.IsPersonSessionRequired(own):
		code, reason = codes.PermissionDenied, auth.PersonSessionRequired
	case !left && verifier.StandingFailed(own):
		code, reason = status.Code(verifier.StandingStatus(own)), verifier.StandingCode(own)
	case errors.As(own, &refusal) && slices.Contains(refusalStatuses, codes.Code(refusal.Status)):
		code, reason = codes.Code(refusal.Status), refusal.Code
	case code == codes.InvalidArgument,
		errors.Is(own, memqlengine.ErrCursorMalformed), errors.Is(own, memqlengine.ErrCursorSortMismatch):
		code, reason = codes.InvalidArgument, string(memqlengine.ErrorCodeInvalidArgument)
	default:
		code, message = codes.Internal, buildEngineErrorMessage(err)
		if left {
			code = gone
		}
	}
	metadata := map[string]string{}
	if details, ok := diagnostic.(*memqlengine.StructuredError); ok {
		metadata = details.ToMetadata()
	}
	if reason != "" {
		metadata["code"] = reason
	}
	return &structuredQueryError{code: code, message: message, metadata: metadata, cause: err}
}

// refusalStatuses are those a builtin's own refusal of an assistant's call can have.
// The app takes each for "nothing was changed". With Unavailable it would take the
// call for one that never ran, and would ask again.
var refusalStatuses = []codes.Code{codes.InvalidArgument, codes.FailedPrecondition, codes.PermissionDenied, codes.NotFound}

// accountsOf reads the accounts a person is in.
func (sv *service) accountsOf(ctx context.Context, userID string) ([]memqlengine.PersonAccount, error) {
	source, ok := sv.sessionAccounts().(interface {
		PersonAccounts(ctx context.Context, userID string) ([]memqlengine.PersonAccount, error)
	})
	if !ok {
		return nil, errors.New("no source of accounts")
	}
	return source.PersonAccounts(ctx, userID)
}
