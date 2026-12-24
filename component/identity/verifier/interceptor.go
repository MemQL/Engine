package verifier

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/metrics"
)

// RejectReason maps a VerifyBearer or VerifyAssistant error to the
// low-cardinality metrics reason label. An unknown-kid failure (the JWKS-skew
// symptom, #1523) gets its own bucket so the auth-reject-rate alert can name
// it, and so does a good token of the wrong class; everything else is
// invalid_token.
func RejectReason(err error) string {
	switch {
	case errors.Is(err, ErrUnknownKID):
		return metrics.ReasonUnknownKID
	case errors.Is(err, errNotAnAssistant):
		return metrics.ReasonWrongClass
	}
	return metrics.ReasonInvalidToken
}

// GenericRejectMessage is what a caller is told when its token failed to
// verify for any reason the server is not willing to be specific about
// (bad signature, wrong issuer/audience, past exp). Deliberately vague:
// distinguishing those from each other tells an attacker which half of a
// forged token to fix.
const GenericRejectMessage = "invalid or expired token"

// RejectMessage maps a VerifyBearer failure to the message the caller
// receives on the wire.
//
// Unknown-kid is the ONE case that gets a specific answer (memql#3400).
// It is not an attacker signal -- the kid is public, published in the
// JWKS this node just fetched -- and it is not a property of the token at
// all: the token is well-formed and inside its validity window, and the
// server is the half that is misconfigured. Answering it with
// GenericRejectMessage sent operators to hunt token lifetime (there is an
// open bug about exactly that, memql#3385) while the real fault was two
// identity replicas each minting their own signing key. Every other
// failure keeps the deliberately-vague message.
func RejectMessage(err error) string {
	if !errors.Is(err, ErrUnknownKID) {
		return GenericRejectMessage
	}
	// err.Error() is `verifier: unknown kid "<kid>"` -- carrying the kid
	// through is what makes the message diagnosable at a glance, and it is
	// already public in the JWKS document.
	return err.Error() + " -- this node's JWKS carries no key with that id, so the signature cannot be checked here. " +
		"The token is well formed and still inside its validity window; the identity replica that minted it is publishing a " +
		"different keyset. Every identity replica must derive its key from one shared MEMQL_IDENTITY_SIGNING_KEY_B64 (memql#3400)."
}

// StreamInterceptor returns a gRPC stream interceptor that verifies the
// bearer token on the incoming Authorization metadata, checks that the
// credential still stands, and stamps the verified claims onto the stream's
// context.
//
// Rejects with codes.Unauthenticated when the token does not verify, is of a
// class that Verifier.VerifyBearer does not take (reason caller_class_rejected)
// or its session no longer stands, and with codes.Unavailable when the standing
// check could not be made (see standing.go for why those differ). On success,
// downstream handlers can reach for auth.ClaimsFromContext,
// auth.UserIdentityFromContext or VerifiedFromContext.
//
// THE STANDING CHECK IS THE VERIFIER'S, NOT AN OPTION OF THIS FUNCTION. It
// used to be: StreamInterceptorWithEpoch took the counter check as an
// argument, the bff installed the plain StreamInterceptor, and so no stream
// in production compared the counter at all. There is one constructor now,
// and it asks the verifier it was given (Verifier.CheckStanding), which
// refuses every person until a checker has been installed.
//
// IT RUNS ONCE HERE, AT STREAM OPEN. A person's stream outlives the token it was
// opened with, and nothing in this package watches it afterwards: a stream's
// credential changes under in-stream rotation, which only the stream's own
// handler sees. MemqlService.Stream therefore re-checks its CURRENT
// credential on a timer and at every rotation, and ends a program's stream with
// its token (component/grpc/stream_standing.go).
func StreamInterceptor(v *Verifier, logger *slog.Logger) grpc.StreamServerInterceptor {
	if v == nil {
		return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			return status.Error(codes.Internal, "verifier not configured")
		}
	}
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		token, err := tokenFromGRPCMetadata(ctx)
		if err != nil {
			if logger != nil {
				logger.Warn("grpc auth: token extraction failed", "error", err, "method", info.FullMethod)
			}
			metrics.AuthReject(metrics.SurfaceGRPC, metrics.ReasonMissingToken, metrics.CodeUnauthenticated)
			return status.Error(codes.Unauthenticated, err.Error())
		}
		vc, err := v.VerifyBearer(ctx, token)
		if err != nil {
			if logger != nil {
				logger.Warn("grpc auth: token verification failed", "error", err, "method", info.FullMethod)
			}
			if errors.Is(err, identity.ErrNotAPersonsSession) {
				RecordStandingReject(metrics.SurfaceGRPC, err)
				return StandingStatus(err)
			}
			metrics.AuthReject(metrics.SurfaceGRPC, RejectReason(err), metrics.CodeUnauthenticated)
			return status.Error(codes.Unauthenticated, RejectMessage(err))
		}
		// After the signature, before anything is attached: a credential that
		// no longer stands must not reach a handler carrying claims.
		if serr := v.CheckStanding(ctx, vc); serr != nil {
			if logger != nil {
				logger.Info("grpc auth: credential no longer stands",
					"subject", vc.UserId,
					"session_id", vc.SessionId,
					"reason", describeStanding(serr),
					"method", info.FullMethod)
			}
			RecordStandingReject(metrics.SurfaceGRPC, serr)
			return StandingStatus(serr)
		}
		if logger != nil {
			logger.Debug("grpc auth: success",
				"subject", vc.UserId,
				"role", vc.Role,
				"source", string(vc.Source),
				"method", info.FullMethod)
		}
		ctx = AttachToContext(ctx, vc)
		if vc.Source == SourceRoleTest {
			// Deadlines stop in-flight work; each received message rechecks the
			// shared row so revocation on another replica is effective as well.
			derived, cancel := context.WithDeadline(ctx, vc.ExpiresAt)
			defer cancel()
			go func() {
				ticker := time.NewTicker(5 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-derived.Done():
						return
					case <-ticker.C:
						if _, err := v.VerifyBearer(derived, token); err != nil {
							cancel()
							return
						}
					}
				}
			}()
			return handler(srv, &roleTestStream{ServerStream: ss, ctx: derived, verifier: v, token: token})
		}
		return handler(srv, &authenticatedStream{ServerStream: ss, ctx: ctx})
	}
}

type roleTestStream struct {
	grpc.ServerStream
	ctx      context.Context
	verifier *Verifier
	token    string
}

func (s *roleTestStream) Context() context.Context { return s.ctx }
func (s *roleTestStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return status.Error(codes.Unauthenticated, "role-test session ended")
	}
	if _, err := s.verifier.VerifyBearer(s.ctx, s.token); err != nil {
		return status.Error(codes.Unauthenticated, "role-test session ended")
	}
	return nil
}

// authenticatedStream wraps a gRPC stream so handler() sees the
// claim-enriched context.
type authenticatedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authenticatedStream) Context() context.Context {
	if s == nil || s.ctx == nil {
		if s != nil && s.ServerStream != nil {
			return s.ServerStream.Context()
		}
		return context.Background()
	}
	return s.ctx
}

// tokenFromGRPCMetadata extracts the bearer token from the incoming
// gRPC metadata.
func tokenFromGRPCMetadata(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", errors.New("metadata missing")
	}
	values := md.Get("authorization")
	if len(values) == 0 {
		values = md.Get("Authorization")
	}
	if len(values) == 0 {
		return "", errors.New("authorization header missing")
	}
	header := strings.TrimSpace(values[0])
	if header == "" {
		return "", errors.New("authorization header empty")
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid authorization header format")
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", errors.New("bearer token empty")
	}
	return tok, nil
}
