package verifier_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
)

// jwksHandler returns an http.Handler that serves the live JWKS from
// the supplied KeyManager. Mirrors identity.JWKSHandler so the test
// doesn't need to depend on the embedded one.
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

// newIdentityIssuer spins up a fresh KeyManager + JWTIssuer rooted in
// a temp dir so each test gets isolated key material.
func newIdentityIssuer(t *testing.T, baseURL string) (*identity.KeyManager, *identity.JWTIssuer) {
	t.Helper()
	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{
		Enabled:     true,
		BaseURL:     baseURL,
		JWTAudience: "memql",
		KeyDir:      dir,
	}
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
	cache, err := verifier.NewJWKSCache(cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	require.NoError(t, err)
	v, err := verifier.New(cfg, cache, nil, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	require.NoError(t, err)
	return v
}

func TestVerifyJWTHappyPath(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	now := time.Now().UTC()
	tok, _, err := iss.IssueAccessToken(identity.IssueInput{
		UserId: "v1:identity:user:alice",
		Email:  "alice@example.com",
		Name:   "Alice",
		Role:   "writer",
	}, now)
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	vc, err := v.VerifyBearer(context.Background(), tok)
	require.NoError(t, err)
	assert.Equal(t, "v1:identity:user:alice", vc.UserId)
	assert.Equal(t, "alice@example.com", vc.Email)
	assert.Equal(t, "writer", vc.Role)
	assert.Equal(t, verifier.SourceJWT, vc.Source)
}

func TestVerifyJWTSignatureMismatch(t *testing.T) {
	// Mint a token with one key, serve JWKS with a different key.
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	_, issA := newIdentityIssuer(t, srv.URL)
	kmB, _ := newIdentityIssuer(t, srv.URL)
	// JWKS serves keys from issuer B, but token was minted by issuer A.
	mux.Handle("/.well-known/jwks.json", jwksHandler(kmB))

	now := time.Now().UTC()
	tok, _, err := issA.IssueAccessToken(identity.IssueInput{
		UserId: "v1:identity:user:bob",
	}, now)
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	_, err = v.VerifyBearer(context.Background(), tok)
	require.Error(t, err)
}

func TestVerifyJWTWrongAudience(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	// Issuer mints tokens with audience "other".
	cfg := identity.Config{
		Enabled:     true,
		BaseURL:     srv.URL,
		JWTAudience: "other",
		KeyDir:      dir,
	}
	iss, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	tok, _, err := iss.IssueAccessToken(identity.IssueInput{UserId: "v1:identity:user:carol"}, time.Now().UTC())
	require.NoError(t, err)

	// Verifier expects audience "memql".
	v := newVerifier(t, srv.URL)
	_, err = v.VerifyBearer(context.Background(), tok)
	require.Error(t, err)
}

func TestVerifyJWTExpired(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	// Mint a token whose `iat`/`exp` are firmly in the past.
	past := time.Now().UTC().Add(-2 * time.Hour)
	tok, _, err := iss.IssueAccessToken(identity.IssueInput{UserId: "v1:identity:user:dave"}, past)
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	_, err = v.VerifyBearer(context.Background(), tok)
	require.Error(t, err)
}

func TestVerifyJWTUnknownKidTriggersForceRefresh(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{Enabled: true, BaseURL: srv.URL, JWTAudience: "memql", KeyDir: dir}
	iss, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	// Build the verifier with an empty cache by pointing at JWKS BEFORE
	// any keys are published... actually, NewJWKSCache fetches once at
	// construction so we already have the original key. To exercise
	// force-refresh we rotate identity, mint a token under the new key,
	// and verify; the cache will see an unknown kid and refresh.
	v := newVerifier(t, srv.URL)
	_, err = km.Rotate(time.Hour)
	require.NoError(t, err)

	tok, _, err := iss.IssueAccessToken(identity.IssueInput{UserId: "v1:identity:user:eve"}, time.Now().UTC())
	require.NoError(t, err)

	vc, err := v.VerifyBearer(context.Background(), tok)
	require.NoError(t, err)
	assert.Equal(t, "v1:identity:user:eve", vc.UserId)
}

// ---------------------------------------------------------------------------
// memql#106 -- revocation_epoch claim round-trip. What is DONE with the claim
// is in standing_test.go: the check that compares it is no longer an option
// of the interceptor.
// ---------------------------------------------------------------------------

func TestVerifyJWT_RevocationEpoch_RoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	tok, _, err := iss.IssueAccessToken(identity.IssueInput{
		UserId:          "v1:identity:user:frank",
		RevocationEpoch: 42,
	}, time.Now().UTC())
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	vc, err := v.VerifyBearer(context.Background(), tok)
	require.NoError(t, err)
	assert.EqualValues(t, 42, vc.RevocationEpoch)
}

func TestVerifyJWT_RevocationEpoch_AbsentDefaultsToZero(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))

	// IssueInput leaves RevocationEpoch as the zero value.
	tok, _, err := iss.IssueAccessToken(identity.IssueInput{UserId: "v1:identity:user:grace"}, time.Now().UTC())
	require.NoError(t, err)

	v := newVerifier(t, srv.URL)
	vc, err := v.VerifyBearer(context.Background(), tok)
	require.NoError(t, err)
	assert.EqualValues(t, 0, vc.RevocationEpoch)
}

// ---------- interceptor harness ----------

// fakeStream is a minimal grpc.ServerStream that carries a ctx the
// test can observe. Mirrors the shape the real grpc transport hands
// to interceptors.
type fakeStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeStream) Context() context.Context { return f.ctx }
func (f *fakeStream) SendMsg(any) error        { return nil }
func (f *fakeStream) RecvMsg(any) error        { return nil }

func ctxWithToken(tok string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tok))
}

func TestVerifyEmptyToken(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	mux := http.NewServeMux()
	srv.Config.Handler = mux

	km, _ := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	v := newVerifier(t, srv.URL)
	_, err := v.VerifyBearer(context.Background(), "")
	require.Error(t, err)
}

// A NODE TAKES THE CLASSES OF TOKEN IT KNOWS, AND NO OTHER. A person's names none. One
// that names a class this node does not know comes from a newer sign-in node, and what
// its holder may do is not known here. So it is not taken for the person it names. It
// is answered as an assistant's is where a person's is wanted, whether the session it
// names goes on or not.
func TestANodeTakesTheClassesOfTokenItKnowsAndNoOther(t *testing.T) {
	f := newStandingFixture(t)
	signed := func(t *testing.T, class any) string {
		t.Helper()
		return signedByHand(t, f.km, f.url, func(c jwt.MapClaims) {
			c["aud"], c["class"] = "memql", class
			if class == nil {
				delete(c, "class")
			}
		})
	}
	for _, class := range []any{nil, "", "user", "node", "service_account", "app_session", "badge"} {
		t.Run(fmt.Sprintf("known: %v", class), func(t *testing.T) {
			_, served := serveBearer(f.v, verifier.MiddlewareOptions{}, inHeader(signed(t, class)))
			assert.True(t, served)
			opened, err := openStream(f.v, nil, signed(t, class))
			assert.True(t, opened, "%v", err)
		})
	}

	for _, ended := range []bool{false, true} {
		for _, class := range []string{"a-class-nobody-defined", "User", "users", "user node"} {
			t.Run(fmt.Sprintf("not known: %s, its session ended: %t", class, ended), func(t *testing.T) {
				f.rows.revoked[standingSession] = ended
				sessions, people := f.rows.reads()
				counted := func(surface string) float64 {
					return metrics.AuthRejectValue(surface, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
				}
				overHTTP, onStreams := counted(metrics.SurfaceHTTP), counted(metrics.SurfaceGRPC)
				token := signed(t, class)
				var log bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&log, nil))

				rec, served := serveBearer(f.v, verifier.MiddlewareOptions{Logger: logger}, inHeader(token))
				assert.False(t, served)
				line, _ := lineUnder(t, &log, envelopeFrom(t, rec, http.StatusUnauthorized, "caller_class_rejected"))["error"].(string)
				for _, says := range []string{class, standingUser, standingSession} {
					assert.Contains(t, line, says)
				}
				opened, err := openStream(f.v, logger, token)
				assert.False(t, opened)
				assert.Equal(t, codes.Unauthenticated, status.Code(err))
				reason, ok := firstErrorInfo(status.Convert(err).Details())
				require.True(t, ok, "the refusal carries no reason: %v", err)
				assert.Equal(t, "caller_class_rejected", reason.GetReason())
				assert.Equal(t, []float64{overHTTP + 1, onStreams + 1}, []float64{counted(metrics.SurfaceHTTP), counted(metrics.SurfaceGRPC)})
				assert.NotContains(t, log.String(), token)

				vc, err := f.v.VerifyAssistant(context.Background(), token)
				require.Error(t, err)
				assert.Nil(t, vc, "a refusal handed out claims")
				sessionsAfter, peopleAfter := f.rows.reads()
				assert.Equal(t, []int{sessions, people}, []int{sessionsAfter, peopleAfter}, "the class is refused before a row is read")
			})
		}
	}

	// A class that is no text is no class. The token is a bad one like any other.
	for _, class := range []any{7, true, []string{"user"}, map[string]string{"user": "user"}} {
		t.Run(fmt.Sprintf("no text: %v", class), func(t *testing.T) {
			rec, served := serveBearer(f.v, verifier.MiddlewareOptions{}, inHeader(signed(t, class)))
			envelopeFrom(t, rec, http.StatusUnauthorized, "unauthenticated")
			assert.False(t, served)
		})
	}
}
