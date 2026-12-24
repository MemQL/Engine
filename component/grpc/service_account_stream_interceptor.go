package memql

import (
	"context"
	"log/slog"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
)

// NewServiceAccountStreamInterceptor wraps `base` and admits a machine
// principal via a class="service_account" OR class="app_session"
// identity-issued JWT (#691; the second class since memql#4857).
//
// TWO CLASSES, ONE SURFACE PIN, and that is the point. An app-session
// credential is a delegated app run's back-channel whose `sub` is a real
// user; a service-account's names a machine. They differ in WHO they are,
// never in what they may send, so the allowlist below governs both and
// splitting this interceptor would be two copies of one rule. What the
// separate class buys is elsewhere: an HTTP route can admit the one whose
// subject is a person without admitting the one whose subject is a binary.
// The JWT is verified through the SAME per-node JWKS verifier every
// authenticated surface uses -- crucially WITHOUT looking the token up,
// which is why this works on the BFF/mesh where a PAT does not (the per-node
// verifier is constructed with a nil PATVerifier; PATs only verify on the
// identity node). On success the call is pinned to a read/query surface
// (ExecuteQuery / Subscribe + control frames). Any other message ends the
// stream with PermissionDenied, each one that changes a credential among them.
//
// AN APP'S RUN IS LET IN WHILE ITS PERSON IS ACTIVE, and asked again for as
// long as its stream is open, like the stream of a person's own session
// (stream_standing.go). For a service account there is nobody to ask about. The
// stream of either ends with the token that it was opened with.
//
// THE PIN IS ON MESSAGES and does not look into a statement. A statement acts
// with the role of the token's subject: an app's run with its person's own, and
// a service account, whose subject names no person, as a reader. What an app's
// run asks for that says who may do what is refused where the engine is asked
// for it (auth.MayChangeAuthority), as a badge's is.
//
// THE PIN GOES BY THE CREDENTIAL, not by who let it in. A token that could not
// be verified here goes to `base`, which verifies for itself, and by then the
// node may have the key that it lacked. So whatever `base` lets in is served by
// the credential on its stream as well (serveByCredential).
//
// Auth shape: `Authorization: Bearer <eyJ...>` with `class="service_account"`
// and a `label` (stamped into VerifiedClaims.NodeId for audit attribution).
//
// Non-service-account bearers fall through to `base`. A nil `v` leaves the
// verifying to it entirely (tests / binaries that don't run this surface).
func NewServiceAccountStreamInterceptor(
	base grpc.StreamServerInterceptor,
	v *verifier.Verifier,
	logger *slog.Logger,
) grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		scheme, token := schemeAndTokenFromMetadata(ctx)

		// What the base chain lets in may be a machine's as well.
		byCredential := func(srv interface{}, ss grpc.ServerStream) error {
			return serveByCredential(ss.Context(), srv, ss, info, handler, logger)
		}

		// Only JWT-shaped bearers are candidates. PAT (mql_pat_) and
		// account-token (mql_acct_) bearers are reserved for other surfaces;
		// short-circuit so we don't waste a verifier round-trip on them.
		if v == nil || !strings.EqualFold(scheme, "Bearer") || token == "" || hasReservedTokenPrefix(token) {
			if base == nil {
				return status.Error(codes.Internal, "auth not configured")
			}
			return base(srv, ss, info, byCredential)
		}

		vc, err := v.VerifyBearer(ctx, token)
		if err != nil || vc == nil || vc.Source != verifier.SourceJWT || !isMachineCredentialClass(vc.Class) {
			// Not one of the two labelled machine JWTs (could be a
			// user JWT for a different surface), or not verified: this node
			// may lack its key. Hand off to the
			// base chain, which re-runs VerifyBearer (cheap; JWKS was cached
			// on the first call).
			if base == nil {
				return status.Error(codes.Internal, "auth not configured")
			}
			return base(srv, ss, info, byCredential)
		}

		if err := v.CheckStanding(ctx, vc); err != nil {
			if logger != nil {
				logger.Info("grpc auth: credential no longer stands",
					"class", vc.Class, "label", vc.NodeId, "sub", vc.UserId, "reason", verifier.DescribeStanding(err), "method", info.FullMethod)
			}
			verifier.RecordStandingReject(metrics.SurfaceGRPC, err)
			return verifier.StandingStatus(err)
		}

		return serveByCredential(verifier.AttachToContext(ctx, vc), srv, ss, info, handler, logger)
	}
}

// serveByCredential hands a stream that was let in to handler. ctx is the
// stream's, with the credential that was verified of it. A machine's stream is
// pinned (serviceAccountStream), and any other goes on as it came.
func serveByCredential(
	ctx context.Context,
	srv interface{},
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
	logger *slog.Logger,
) error {
	vc, ok := verifier.VerifiedFromContext(ctx)
	if !ok || !isMachineCredentialClass(vc.Class) {
		return handler(srv, ss)
	}
	if logger != nil {
		logger.Debug("machine credential admitted",
			"class", vc.Class, "label", vc.NodeId, "sub", vc.UserId, "method", info.FullMethod)
	}
	return handler(srv, &serviceAccountStream{ServerStream: ss, ctx: withServiceAccountClaims(ctx, vc), logger: logger})
}

// isMachineCredentialClass reports whether a verified class is one of the two
// labelled machine credentials this interceptor admits. CLOSED, deliberately:
// an unrecognised class falls through to the base chain and is judged there,
// so a new credential family never lands in this pin by accident.
func isMachineCredentialClass(class string) bool {
	return class == verifier.ClassServiceAccount || class == verifier.ClassAppSession
}

// serviceAccountStream pins the surface: every request of the stream carries the
// claims that name the machine (withServiceAccountClaims), and any
// non-allowlisted payload is rejected BEFORE it reaches handleMessage.
type serviceAccountStream struct {
	grpc.ServerStream
	ctx    context.Context
	logger *slog.Logger
}

func (s *serviceAccountStream) Context() context.Context {
	if s == nil || s.ctx == nil {
		return s.ServerStream.Context()
	}
	return s.ctx
}

func (s *serviceAccountStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	envelope, ok := m.(*memqlv1.MemqlClientMessage)
	if !ok {
		// Other RPCs aren't on this surface; pass through unchanged.
		return nil
	}
	if !isServiceAccountPayload(envelope.GetPayload()) {
		if s.logger != nil {
			s.logger.Warn("service-account stream received off-surface payload",
				"payload_type", payloadTypeName(envelope.GetPayload()))
		}
		return status.Error(codes.PermissionDenied,
			"service-account tokens may only run read/query message types")
	}
	return nil
}

// isServiceAccountPayload returns true for the read/query + control payloads
// that a service account or an app's run is allowed to send. This is the
// surface-pinning allowlist: it deliberately EXCLUDES every credential and
// admin change. RotateAuth is among them, so the stream keeps the token that it
// was opened with and ends with it.
func isServiceAccountPayload(payload any) bool {
	switch payload.(type) {
	// Stream-level control frames every caller needs.
	case *memqlv1.MemqlClientMessage_ClientHello,
		*memqlv1.MemqlClientMessage_Ack,
		*memqlv1.MemqlClientMessage_Unsubscribe,
		*memqlv1.MemqlClientMessage_CancelRequest:
		return true
	// Read / query surface -- the synthetic health check's actual work.
	case *memqlv1.MemqlClientMessage_ExecuteQuery,
		*memqlv1.MemqlClientMessage_Subscribe,
		*memqlv1.MemqlClientMessage_ConceptsList,
		*memqlv1.MemqlClientMessage_ConceptsSubscribe,
		*memqlv1.MemqlClientMessage_MyAccess:
		return true
	}
	return false
}

// withServiceAccountClaims names the machine on the context: the verified
// token's subject, class and label. It goes on over the verified credential,
// whose own claims it stands in for.
//
// IT CLAIMS NO ROLE. The role that a stream acts with is resolved from the
// subject (streamSession.ensureAccess), and a claimed "system" is how the
// engine's own writes are told from everybody else's (component/memql
// isSystemActor). What contains the credential is the surface allowlist.
//
// UNDER WHAT NAME IT WRITES. A service account runs for nobody, and its name is
// the one below. An app's run writes in the name of the person it runs for,
// whom the stream resolves (streamSession.bindAuthor).
func withServiceAccountClaims(ctx context.Context, vc *verifier.VerifiedClaims) context.Context {
	label, sub, class := "", "", verifier.ClassServiceAccount
	if vc != nil {
		label = vc.NodeId
		sub = vc.UserId // JWT `sub` claim
		// THE VERIFIED CLASS, NOT A CONSTANT (memql#4857). Both labelled
		// machine classes reach here, and stamping one name over the other
		// would make an app session indistinguishable from a service account
		// to everything downstream -- including the audit line that is
		// supposed to say which credential acted.
		if vc.Class != "" {
			class = vc.Class
		}
	}
	claims := map[string]any{
		"sub":   sub,
		"class": class,
		"label": label,
	}
	if class == verifier.ClassServiceAccount {
		claims["email"] = "service-account@memql.internal"
	}
	token := auth.BuildTokenInfo(claims)
	ctx = auth.ContextWithClaims(ctx, claims)
	return auth.ContextWithToken(ctx, token)
}
