package node_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/node"
)

// jwksHandler exposes the issuer's JWKS for the verifier to fetch.
// Mirrors the helper in component/identity/verifier/verifier_test.go.
func jwksHandler(km *identity.KeyManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := json.Marshal(identity.BuildJWKS(km, time.Now().UTC()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

func newIssuer(t *testing.T, baseURL string) (*identity.KeyManager, *identity.JWTIssuer) {
	t.Helper()
	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{Enabled: true, BaseURL: baseURL, JWTAudience: "memql", KeyDir: dir}
	iss, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)
	return km, iss
}

func newVerifier(t *testing.T, baseURL string) *verifier.Verifier {
	t.Helper()
	cfg := verifier.Config{
		BaseURL:             baseURL,
		ExpectedAudience:    "memql",
		JWKSRefreshInterval: time.Hour,
		JWKSFetchTimeout:    5 * time.Second,
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	cache, err := verifier.NewJWKSCache(cfg, logger)
	require.NoError(t, err)
	v, err := verifier.New(cfg, cache, nil, logger)
	require.NoError(t, err)
	return v
}

// runInterceptor exercises NodeClassStreamInterceptor against a
// faked grpc.ServerStream carrying the supplied metadata. Returns
// the interceptor's error (nil = admitted), plus the handler's
// observed context (for binding inspection).
func runInterceptor(t *testing.T, v *verifier.Verifier, md metadata.MD) (error, context.Context) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	interceptor := node.NodeClassStreamInterceptor(v, logger)

	ctx := metadata.NewIncomingContext(context.Background(), md)
	ss := &fakeServerStream{ctx: ctx}
	info := &grpc.StreamServerInfo{FullMethod: "/test.NodeService/Stream"}

	var observed context.Context
	handler := func(_ interface{}, hs grpc.ServerStream) error {
		observed = hs.Context()
		return nil
	}
	err := interceptor(nil, ss, info, handler)
	return err, observed
}

// TestNodeClassStreamInterceptor_AdmitsNodeClassToken pins the
// happy path: a class="node" JWT with bound node_id / node_type
// reaches the handler and the binding is on the handler's ctx.
func TestNodeClassStreamInterceptor_AdmitsNodeClassToken(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	tok, _, err := iss.IssueNodeAccessToken(identity.NodeIssueInput{
		IdentityId: "v1:identity:identity:node-1",
		NodeId:     "v1:cluster:node:bff-1",
		NodeType:   "bff",
	}, time.Now().UTC())
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	md := metadata.Pairs("authorization", "Bearer "+tok)
	err, observed := runInterceptor(t, v, md)
	require.NoError(t, err)
	require.NotNil(t, observed)

	gotId, gotType, ok := node.NodeBindingFromContext(observed)
	require.True(t, ok, "binding not on handler ctx")
	assert.Equal(t, "v1:cluster:node:bff-1", gotId)
	assert.Equal(t, "bff", gotType)
}

// TestNodeClassStreamInterceptor_RejectsUserClassToken is the
// load-bearing #105 case: a plain user-class JWT (the default mint
// shape) must NOT speak NodeService.Stream.
func TestNodeClassStreamInterceptor_RejectsUserClassToken(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	tok, _, err := iss.IssueAccessToken(identity.IssueInput{
		UserId: "v1:identity:user:alice",
		Email:  "alice@example.com",
		Role:   "writer",
	}, time.Now().UTC())
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	md := metadata.Pairs("authorization", "Bearer "+tok)
	err, _ = runInterceptor(t, v, md)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok, "expected a gRPC status error")
	assert.Equal(t, codes.PermissionDenied, st.Code())
	assert.Contains(t, strings.ToLower(st.Message()), "node-class")
}

// TestNodeClassStreamInterceptor_RejectsAnAssistantsToken: a good token of a
// kind the verifier itself refuses is told so and counted so, and stays
// Unauthenticated, which a node answers by minting a token of its own.
func TestNodeClassStreamInterceptor_RejectsAnAssistantsToken(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	km, iss := newIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	open := func(at time.Time) (reason string, err error) {
		tok, _, err := iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
			UserId: "v1:identity:user:alice", SessionId: "connection-1", Role: "writer",
			Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1",
		}, at)
		require.NoError(t, err)
		err, observed := runInterceptor(t, newVerifier(t, srv.URL), metadata.Pairs("authorization", "Bearer "+tok))
		require.Nil(t, observed, "an assistant's token reached the channel between nodes")
		require.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
		for _, detail := range status.Convert(err).Details() {
			if info, ok := detail.(*errdetails.ErrorInfo); ok {
				reason = info.GetReason()
			}
		}
		return reason, err
	}
	count := func(reason string) float64 {
		return metrics.AuthRejectValue(metrics.SurfaceNode, reason, metrics.CodeUnauthenticated)
	}

	wrongClass, invalid := count(metrics.ReasonWrongClass), count(metrics.ReasonInvalidToken)
	reason, err := open(time.Now().UTC())
	assert.Equal(t, "caller_class_rejected", reason)
	assert.NotContains(t, err.Error(), "connection-1")
	assert.Equal(t, []float64{wrongClass + 1, invalid}, []float64{count(metrics.ReasonWrongClass), count(metrics.ReasonInvalidToken)})

	// One that is not good in the first place is not told its kind.
	reason, err = open(time.Now().Add(-24 * time.Hour).UTC())
	assert.Empty(t, reason)
	assert.Equal(t, verifier.GenericRejectMessage, status.Convert(err).Message())
	assert.Equal(t, []float64{wrongClass + 1, invalid + 1}, []float64{count(metrics.ReasonWrongClass), count(metrics.ReasonInvalidToken)})
}

// TestNodeClassStreamInterceptor_RejectsMissingToken: an inbound
// stream with no Authorization header gets Unauthenticated.
func TestNodeClassStreamInterceptor_RejectsMissingToken(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux
	km, _ := newIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	v := newVerifier(t, srv.URL)
	err, _ := runInterceptor(t, v, metadata.MD{})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
}

// TestNodeClassStreamInterceptor_RejectsExpiredNodeToken pins that
// the standard JWT validation pipeline (exp / nbf / signature)
// still applies: a class="node" token past its expiry is rejected
// at the verifier step, before the class pin even fires.
func TestNodeClassStreamInterceptor_RejectsExpiredNodeToken(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	// Mint a node token with iat 2h in the past + a 1h TTL.
	past := time.Now().UTC().Add(-2 * time.Hour)
	tok, _, err := iss.IssueNodeAccessToken(identity.NodeIssueInput{
		IdentityId:  "v1:identity:identity:node-x",
		NodeId:      "v1:cluster:node:x",
		NodeType:    "bff",
		TTLOverride: time.Hour,
	}, past)
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	md := metadata.Pairs("authorization", "Bearer "+tok)
	err, _ = runInterceptor(t, v, md)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
}

// TestNodeClassStreamInterceptor_RefusesWhenVerifierNil: with nothing to
// check a token with, no stream is admitted, whatever it carries. The code is
// the one a node backs off from, and not the one it mints a new token for.
func TestNodeClassStreamInterceptor_RefusesWhenVerifierNil(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	interceptor := node.NodeClassStreamInterceptor(nil, logger)

	ctx := context.Background()
	ss := &fakeServerStream{ctx: ctx}
	info := &grpc.StreamServerInfo{FullMethod: "/test.NodeService/Stream"}
	called := false
	err := interceptor(nil, ss, info, func(_ interface{}, _ grpc.ServerStream) error {
		called = true
		return nil
	})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.False(t, called, "a stream was admitted that nothing had checked")
}

// fakeServerStream is a minimal grpc.ServerStream implementation
// sufficient for the interceptor's needs (Context only; no Send /
// Recv).
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *fakeServerStream) Context() context.Context { return s.ctx }
