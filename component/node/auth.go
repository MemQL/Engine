package node

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
)

// nodeRejectReason maps a node-token VerifyBearer error to the metrics
// reason label. unknown-kid (the JWKS-skew symptom that once silently broke
// the mesh, #1523) gets its own bucket.
func nodeRejectReason(err error) string {
	if errors.Is(err, verifier.ErrUnknownKID) {
		return metrics.ReasonUnknownKID
	}
	return metrics.ReasonInvalidToken
}

// nodeBindingKey is the context key carrying the verified
// (nodeId, nodeType) binding extracted from the class="node" JWT.
// The Stream() handler reads this and cross-checks NodeHello.
type nodeBindingKey struct{}

type nodeBinding struct {
	NodeId   string
	NodeType string
}

func withNodeBinding(ctx context.Context, nodeId, nodeType string) context.Context {
	return context.WithValue(ctx, nodeBindingKey{}, nodeBinding{NodeId: nodeId, NodeType: nodeType})
}

// NodeBindingFromContext returns the (nodeId, nodeType) the
// verifier extracted from the class="node" JWT for this stream. Used
// by the Stream() handler to cross-check NodeHello.NodeId /
// NodeType against the token's claims so a node-class token minted
// for nodeId=A cannot drive a stream that announces nodeId=B.
//
// Returns ("", "", false) when the binding isn't on the context, as
// in a test that serves the handler without the port's interceptor.
func NodeBindingFromContext(ctx context.Context) (nodeId, nodeType string, ok bool) {
	if ctx == nil {
		return "", "", false
	}
	b, ok := ctx.Value(nodeBindingKey{}).(nodeBinding)
	if !ok {
		return "", "", false
	}
	return b.NodeId, b.NodeType, true
}

// BearerVerifier says whose a bearer token is, or that it is none. A
// *verifier.Verifier is one, over the keys that the sign-in node publishes. The
// sign-in node has one over the keys that it signs with.
type BearerVerifier interface {
	VerifyBearer(ctx context.Context, token string) (*verifier.VerifiedClaims, error)
}

// NodeClassStreamInterceptor returns a gRPC stream interceptor that
// pins NodeService.Stream to class="node" JWTs minted by the identity
// service (#105). Every other JWT class (user / pat via the PAT bearer
// prefix) is rejected with codes.Unauthenticated.
//
// `v` is what this node checks a token with. Without one no token can be
// checked, so every stream is refused. The refusal is Unavailable: it says
// nothing about the caller's token, and a caller backs off from it.
//
// The interceptor stamps the (nodeId, nodeType) binding onto the
// stream's context via withNodeBinding so the Stream() handler can
// cross-check NodeHello.NodeId / NodeType against them. A token
// minted for nodeId=A cannot drive a stream that announces nodeId=B.
//
// PATs (verifier.SourcePAT) are rejected -- PATs are issued to
// human users for CLI use, not to cluster nodes.
func NodeClassStreamInterceptor(v BearerVerifier, logger *slog.Logger) grpc.StreamServerInterceptor {
	if v == nil {
		if logger != nil {
			logger.Warn("node auth: nothing on this node checks a node's token; its port for other nodes refuses every stream")
		}
		return func(interface{}, grpc.ServerStream, *grpc.StreamServerInfo, grpc.StreamHandler) error {
			return status.Error(codes.Unavailable, "this node cannot check a node's token")
		}
	}
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		tok, err := tokenFromIncomingNodeContext(ctx)
		if err != nil {
			if logger != nil {
				peerAddr := "unknown"
				if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
					peerAddr = p.Addr.String()
				}
				logger.Warn("node auth: token extraction failed", "error", err, "method", info.FullMethod, "peer", peerAddr)
			}
			metrics.AuthReject(metrics.SurfaceNode, metrics.ReasonMissingToken, metrics.CodeUnauthenticated)
			return status.Error(codes.Unauthenticated, err.Error())
		}
		vc, err := v.VerifyBearer(ctx, tok)
		if err != nil {
			if logger != nil {
				logger.Warn("node auth: token verification failed", "error", err, "method", info.FullMethod)
			}
			// A good token of a kind the verifier itself refuses is answered
			// and counted here as on the stream clients open. The code stays
			// Unauthenticated.
			if errors.Is(err, identity.ErrNotAPersonsSession) {
				verifier.RecordStandingReject(metrics.SurfaceNode, err)
				return verifier.StandingStatus(err)
			}
			// Unknown-kid answers with its own cause (memql#3400); every
			// other failure keeps the deliberately-vague message. The mesh
			// re-mint path keys on codes.Unauthenticated first
			// (isAuthRejection, connection.go), so a more specific sentence
			// does not change reconnection behaviour.
			metrics.AuthReject(metrics.SurfaceNode, nodeRejectReason(err), metrics.CodeUnauthenticated)
			return status.Error(codes.Unauthenticated, verifier.RejectMessage(err))
		}
		// Surface pin: only class="node" JWTs may speak this wire.
		// PATs (SourcePAT) and user-class JWTs (SourceJWT with Class
		// != ClassNode) are both rejected here.
		if vc.Source != verifier.SourceJWT || vc.Class != verifier.ClassNode {
			if logger != nil {
				logger.Warn("node auth: non-node-class token rejected",
					"source", string(vc.Source),
					"class", vc.Class,
					"subject", vc.UserId,
					"method", info.FullMethod)
			}
			metrics.AuthReject(metrics.SurfaceNode, metrics.ReasonWrongClass, metrics.CodePermissionDenied)
			return status.Error(codes.PermissionDenied, "node service requires a node-class token")
		}
		if vc.NodeId == "" || vc.NodeType == "" {
			metrics.AuthReject(metrics.SurfaceNode, metrics.ReasonMissingBinding, metrics.CodePermissionDenied)
			return status.Error(codes.PermissionDenied, "node-class token missing node_id / node_type binding")
		}
		if logger != nil {
			logger.Debug("node auth: success",
				"node_id", vc.NodeId,
				"node_type", vc.NodeType,
				"method", info.FullMethod)
		}
		ctx = withNodeBinding(ctx, vc.NodeId, vc.NodeType)
		return handler(srv, &nodeAuthStream{ServerStream: ss, ctx: ctx})
	}
}

// nodeAuthStream wraps a ServerStream so the handler sees the
// binding-enriched context.
type nodeAuthStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *nodeAuthStream) Context() context.Context {
	if s == nil || s.ctx == nil {
		if s != nil && s.ServerStream != nil {
			return s.ServerStream.Context()
		}
		return context.Background()
	}
	return s.ctx
}

// tokenFromIncomingNodeContext extracts the Bearer token from the
// gRPC metadata on the inbound stream. Duplicates the equivalent
// helper in the verifier package -- promoting that one to public
// would expose an HTTP-shaped helper from the verifier surface
// without a need.
func tokenFromIncomingNodeContext(ctx context.Context) (string, error) {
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
