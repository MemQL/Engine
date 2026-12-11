package memql

// On MemqlService.Stream, what a caller is told when something fails
// is its gRPC code, a protocol code where one exists, the fixed message
// (publicerror.Message) and a reference. What went wrong -- the sentence a
// handler wrote, a driver's words, a role, a size, a fragment of the query --
// is written first to the node's log, on one line under that reference.
//
// The mapping happens where each kind of answer is serialized, so handlers and
// the engine keep their words, which are now the log's content:
//   - a status that ends the stream: withPublicErrors, the outermost layer of
//     every chain this server runs;
//   - a QueryError: sendQueryErrorWithMetadata, the one place one is built;
//   - a reply with error fields: publicReply, inside sendServerMessage;
//   - a subscription-error event: sendSubscriptionError.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/core/publicerror"
)

// errorIdKey is the key the reference travels under in a QueryError's
// metadata and a subscription-error's payload; errorInfoRefKey is its key in a
// status's ErrorInfo.
const (
	errorIdKey      = "errorId"
	errorInfoRefKey = "error_id"
)

// kindOf is how a failure with this code is logged: the node's own failures at
// Error, everything else -- a refusal, a bad request, a caller who went away --
// at Info.
func kindOf(code codes.Code) publicerror.Kind {
	switch code {
	case codes.Internal, codes.Unknown, codes.DataLoss, codes.Unavailable:
		return publicerror.Failure
	}
	return publicerror.Refusal
}

// withPublicErrors is the outermost layer of every chain this server runs
// (installedStreamInterceptor), the reject-all chain included.
//
// A panic anywhere beneath it is recovered and logged with its stack, and the
// stream ends Internal. Any other error keeps its code and says the fixed
// message, with one ErrorInfo detail: Reason is the protocol code an inner
// layer attached (verifier.StandingStatus does), or empty, and Metadata holds
// error_id. The original message is logged under that reference first. A
// reference an inner layer of this server already attached and logged is kept.
// A stream its caller left ends with the fixed message alone (callerLeft).
// The account switch passes untouched: Aborted `account_switched` is a protocol
// signal clients read by its words, and it carries nothing else.
func withPublicErrors(next grpc.StreamServerInterceptor, logger *slog.Logger) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		method := ""
		if info != nil {
			method = info.FullMethod
		}
		// returned is false when the chain left by a panic -- panic(nil)
		// under GODEBUG=panicnil=1 included, which recover reports as nil.
		returned := false
		defer func() {
			if returned {
				return
			}
			rec := recover()
			ref := publicerror.NewRef()
			publicerror.Record(context.Background(), logger, ref, publicerror.Panic,
				"method", method, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			err = publicStatus(codes.Internal, "", ref)
		}()
		if next == nil {
			err = handler(srv, ss)
		} else {
			err = next(srv, ss, info, handler)
		}
		returned = true
		if err == nil || isAccountSwitched(err) {
			return err
		}
		st := status.Convert(err)
		if callerLeft(ss, st.Code()) {
			// The caller went away -- a closed tab, a client that gave up --
			// and the stream ended with it. Nobody reads this answer, so it
			// names no reference and writes no line: every closed tab would
			// write one.
			return status.Error(st.Code(), publicerror.Message)
		}
		reason, ref := statusReference(st)
		if !publicerror.IsRef(ref) {
			ref = publicerror.NewRef()
			attrs := []any{"method", method, "grpc_code", st.Code().String(), "message", st.Message()}
			if reason != "" {
				attrs = append(attrs, "code", reason)
			}
			publicerror.Record(contextOf(ss), logger, ref, kindOf(st.Code()), attrs...)
		}
		return publicStatus(st.Code(), reason, ref)
	}
}

// callerLeft reports whether a stream ended because its caller went away: its
// context is done and its code says so.
func callerLeft(ss grpc.ServerStream, code codes.Code) bool {
	if code != codes.Canceled && code != codes.DeadlineExceeded {
		return false
	}
	return ss != nil && ss.Context().Err() != nil
}

// contextOf is the stream's context, for a log line.
func contextOf(ss grpc.ServerStream) context.Context {
	if ss == nil {
		return context.Background()
	}
	return ss.Context()
}

// publicStatus is a status that says the code, the fixed message, and one
// ErrorInfo with the protocol code (or none) and the reference.
func publicStatus(code codes.Code, reason, ref string) error {
	st, err := status.New(code, publicerror.Message).WithDetails(&errdetails.ErrorInfo{
		Reason:   reason,
		Metadata: map[string]string{errorInfoRefKey: ref},
	})
	if err != nil {
		// WithDetails fails only for a code of OK, which no failure has.
		return status.Error(code, publicerror.Message)
	}
	return st.Err()
}

// statusReference reads the ErrorInfo an inner layer attached: its reason, and
// the reference this server logged for it, if any.
func statusReference(st *status.Status) (reason, ref string) {
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			return info.GetReason(), info.GetMetadata()[errorInfoRefKey]
		}
	}
	return "", ""
}

// answerQueryError is the one place a QueryError is built. ref is a reference
// the caller already logged (sendAuthSessionError, a recovered panic), or ""
// to mint one: then message -- the sentence the caller used to be sent -- and
// metadata are logged under it with attrs. The caller is sent the code, the
// fixed message and metadata holding the reference and, where one applies,
// metadata's "code", from a fixed vocabulary. Every other metadata entry (sizes,
// a structured error's details, position and fragment of the query) is on the
// log line only.
func (s *streamSession) answerQueryError(requestId, correlate string, code codes.Code, ref, message string, metadata map[string]string, attrs ...any) error {
	if requestId == "" {
		requestId = correlate
	}
	protocolCode := metadata["code"]
	if !publicerror.IsRef(ref) {
		ref = publicerror.NewRef()
		line := []any{"request_id", requestId, "grpc_code", code.String(), "message", message}
		if protocolCode != "" {
			line = append(line, "code", protocolCode)
		}
		if detail := maps.Clone(metadata); len(detail) > 0 {
			delete(detail, "code")
			if len(detail) > 0 {
				line = append(line, "metadata", detail)
			}
		}
		publicerror.Record(s.streamContext(), s.logger, ref, kindOf(code), append(line, attrs...)...)
	}
	public := map[string]string{errorIdKey: ref}
	if protocolCode != "" {
		public["code"] = protocolCode
	}
	return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
		Payload: &memqlv1.MemqlServerMessage_QueryError{
			QueryError: &memqlv1.QueryErrorMsg{
				RequestId: requestId,
				Error: &memqlv1.QueryError{
					Code:     code.String(),
					Message:  publicerror.Message,
					Metadata: public,
				},
			},
		},
	})
}

// sendSubscriptionError answers a subscribe or unsubscribe it refused with a
// subscription-error event: its status, code, the fixed message and the
// reference of the line that holds diagnosis and attrs.
func (s *streamSession) sendSubscriptionError(correlate, subscriptionId string, code codes.Code, diagnosis string, attrs ...any) error {
	ref := publicerror.NewRef()
	line := append([]any{"grpc_code", code.String(), "message", diagnosis, "subscription_id", subscriptionId}, attrs...)
	publicerror.Record(s.streamContext(), s.logger, ref, kindOf(code), line...)
	return s.sendEventNotification(correlate, subscriptionId, "subscription-error", map[string]any{
		"status":   "error",
		"code":     code.String(),
		"message":  publicerror.Message,
		errorIdKey: ref,
	})
}

// streamContext is the stream's context, for a log line; Background when there
// is no stream.
func (s *streamSession) streamContext() context.Context {
	if s == nil || s.stream == nil {
		return context.Background()
	}
	return s.stream.Context()
}

// replyFailureKind is how a reply's string code is logged: a code that says
// the node could not do the work -- a read, a write or a dependency failed --
// at Error, a refusal at Info.
func replyFailureKind(code string) publicerror.Kind {
	switch code {
	case "internal", "lookup_failed", "persist_failed", "unavailable", "access_load_failed",
		"verifier_unconfigured", "session_check_unavailable", "session_check_unconfigured", "precondition_unknown":
		return publicerror.Failure
	}
	return publicerror.Refusal
}

// publicReply maps a reply that reports a failure before it is sent: its text
// field says the fixed message and error_id the reference of the line that
// holds what the text said. Codes and every other field are kept; an audit
// event's id is linked on the line. A reply that already carries a reference
// (one this server set) and a reply that succeeded are left as they are.
func (s *streamSession) publicReply(msg *memqlv1.MemqlServerMessage) {
	record := func(kind publicerror.Kind, reply, requestId, code, text, auditEventId string) string {
		ref := publicerror.NewRef()
		line := []any{"reply", reply, "request_id", requestId, "code", code, "message", text}
		if auditEventId != "" {
			line = append(line, "audit_event_id", auditEventId)
		}
		publicerror.Record(s.streamContext(), s.logger, ref, kind, line...)
		return ref
	}
	switch p := msg.GetPayload().(type) {
	case *memqlv1.MemqlServerMessage_RotateAuthResult:
		r := p.RotateAuthResult
		if r.GetOk() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetError()), "RotateAuthResult", "", r.GetError(), r.GetErrorDescription(), "")
		r.ErrorDescription = publicerror.Message
	case *memqlv1.MemqlServerMessage_RevokeCurrentSessionResult:
		r := p.RevokeCurrentSessionResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "RevokeCurrentSessionResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_RevokeAllSessionsResult:
		r := p.RevokeAllSessionsResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "RevokeAllSessionsResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_RevokeSessionResult:
		r := p.RevokeSessionResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "RevokeSessionResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_SetSignInPolicyResult:
		r := p.SetSignInPolicyResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "SetSignInPolicyResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_CreateBadgeResult:
		r := p.CreateBadgeResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "CreateBadgeResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_RevokeBadgeResult:
		r := p.RevokeBadgeResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "RevokeBadgeResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_NodeMaintenanceResult:
		r := p.NodeMaintenanceResult
		if r.GetOk() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "NodeMaintenanceResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), "")
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_CreateAccountTokenResult:
		r := p.CreateAccountTokenResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "CreateAccountTokenResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), r.GetAuditEventId())
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_RevokeAccountTokenResult:
		r := p.RevokeAccountTokenResult
		if r.GetSuccess() || r.GetErrorId() != "" {
			return
		}
		r.ErrorId = record(replyFailureKind(r.GetErrorCode()), "RevokeAccountTokenResult", r.GetRequestId(), r.GetErrorCode(), r.GetErrorMessage(), r.GetAuditEventId())
		r.ErrorMessage = publicerror.Message
	case *memqlv1.MemqlServerMessage_IdentityAdminResult:
		r := p.IdentityAdminResult
		if r.GetErrorId() != "" {
			return
		}
		// Its code is a gRPC code's number. A refusal is a failure of the
		// call; a failed delivery rides a call that succeeded (ok), and is
		// the node's own failure.
		if !r.GetOk() {
			code := codes.Code(r.GetErrorCode())
			r.ErrorId = record(kindOf(code), "IdentityAdminResult", r.GetRequestId(), code.String(), r.GetErrorMessage(), r.GetAuditEventId())
			r.ErrorMessage = publicerror.Message
		} else if r.GetInvitationEmailError() != "" {
			r.ErrorId = record(publicerror.Failure, "IdentityAdminResult", r.GetRequestId(), "invitation_not_delivered", r.GetInvitationEmailError(), r.GetAuditEventId())
			r.InvitationEmailError = publicerror.Message
		}
	}
}
