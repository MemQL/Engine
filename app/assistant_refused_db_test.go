package app

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/MemQL/Engine/component/database/dbtest"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
	"github.com/MemQL/Engine/component/server"
)

// AN ASSISTANT'S TOKEN OPENS NOTHING ON THE API NODE.
//
// The node is built by the builder its program calls and run by the loop that
// program runs, with one app's signed-in route on it, and every request goes
// over loopback. What it serves is read from the node and not listed here, so
// a route or a stream method added later is asked too.
//
// The token is good in every other way: the key is the one the node trusts,
// and it names an active person on a live session of theirs. That person's own
// token is the control.
func TestAnAssistantTokenOpensNothing(t *testing.T) { bothWays(t, anAssistantTokenOpensNothing) }

func anAssistantTokenOpensNothing(t *testing.T) {
	opensNothing(t, "an API node that is shown an assistant's token", (*identity.JWTIssuer).IssueAssistantAccessToken)
}

// NEITHER DOES A TOKEN OF A CLASS THAT THE NODE DOES NOT KNOW, one that a newer
// sign-in node could sign for the same person and session.
func TestATokenOfAClassNobodyDefinedOpensNothing(t *testing.T) {
	bothWays(t, aTokenOfAClassNobodyDefinedOpensNothing)
}

func aTokenOfAClassNobodyDefinedOpensNothing(t *testing.T) {
	opensNothing(t, "an API node that is shown a token of a class it does not know",
		func(issuer *identity.JWTIssuer, of identity.AssistantIssueInput, now time.Time) (string, time.Time, error) {
			return issuer.IssueAccessToken(identity.IssueInput{
				UserId: of.UserId, SessionId: of.SessionId, Email: of.Email, Name: of.Name,
				Role: of.Role, RevocationEpoch: of.RevocationEpoch, Class: "a-class-nobody-defined",
			}, now)
		})
}

func opensNothing(t *testing.T, shown string, sign func(*identity.JWTIssuer, identity.AssistantIssueInput, time.Time) (string, time.Time, error)) {
	t.Helper()
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cluster := newStandingCluster(t)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":               "memql",
		"MEMQL_DATABASE_DSN":               dbtest.EmptyDatabase(t, shown),
		"MEMQL_DEPLOY_PROVIDER":            "docker-local",
		"MEMQL_IDENTITY_ENABLED":           "true",
		"MEMQL_IDENTITY_VERIFIER_BASE_URL": cluster.feedURL,
		"MEMQL_IDENTITY_VERIFIER_AUDIENCE": "memql",
	} {
		t.Setenv(name, value)
	}
	nodeEnv(t, "bff", loopbackAddress(t))

	var noticesServed atomic.Int32
	RegisterWiring("assistant-refused", func(w *Wiring) error {
		return w.Handle(Route{Pattern: "GET /notices/{id}", Surface: SignedIn, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			noticesServed.Add(1)
		})})
	})
	t.Cleanup(func() { unregisterWiring("assistant-refused") })

	var streams *grpc.Server
	api, log := startNodeLogging(t, ctx, "API", func(logger *slog.Logger, version string, overrides Overrides) *App {
		a := buildAPINode(logger, version, overrides)
		a.grpcServer.RegisterService(func(s *grpc.Server) { streams = s })
		return a
	})
	require.NoError(t, api.engine.ReloadCapabilityCatalog(ctx))

	node := &standingNode{app: api, db: api.BunDB(), store: &identity.Store{Engine: api.engine, Logger: api.Logger}}
	session := node.signIn(t, cluster, node.person(t, "admin"))
	row, err := node.store.LookupUserById(ctx, session.user)
	require.NoError(t, err)
	require.NotNil(t, row)
	token, _, err := sign(cluster.issuer, identity.AssistantIssueInput{
		UserId: session.user, SessionId: session.sid, Email: row.PrimaryEmail, Name: row.DisplayName,
		Role: row.Role, RevocationEpoch: row.RevocationEpoch,
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1",
	}, nowUTC())
	require.NoError(t, err)

	const refusal = "caller_class_rejected"
	caller := &http.Client{Timeout: 30 * time.Second}
	ask := func(t *testing.T, method, path, token string, carry func(*http.Request, string)) (int, string) {
		t.Helper()
		body := ""
		if method == http.MethodPost {
			body = `{"query":"query currentUser()"}`
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+api.httpServer.Address()+path, strings.NewReader(body))
		require.NoError(t, err)
		if slices.Contains(server.MemqlWebsocketPaths(), path) {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Version", "13")
			req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(make([]byte, 16)))
		}
		if carry != nil {
			carry(req, token)
		}
		resp, err := caller.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return resp.StatusCode, "" // the body is the open socket
		}
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(answer)
	}

	t.Run("every HTTP route", func(t *testing.T) {
		// Every way onto the node's mux is one of these four
		// (TestRoutesRegisterThroughRecordingHelpers).
		routes := slices.Concat(api.registeredRoutes, api.middlewareRoutes, server.ContractRoutes(), server.ConceptAPIPaths())
		wildcard := regexp.MustCompile(`\{[^}]+\}`)
		var gated []string
		for _, pattern := range routes {
			methods, path := []string{http.MethodGet, http.MethodPost}, pattern
			if method, rest, ok := strings.Cut(pattern, " "); ok {
				methods, path = []string{method}, rest
			}
			path = wildcard.ReplaceAllString(strings.ReplaceAll(path, "{$}", ""), "x")
			for _, method := range methods {
				anyone, _ := ask(t, method, path, "", nil)
				if anyone == http.StatusUnauthorized {
					gated = append(gated, method+" "+path)
				}
				for _, carrier := range carriers {
					got, body := ask(t, method, path, token, carrier.carry)
					require.Equal(t, anyone, got, "%s %s carried as %s: the token got what a request without one does not: %s", method, path, carrier.name, body)
					if anyone == http.StatusUnauthorized {
						require.Contains(t, body, `"code":"`+refusal+`"`, "%s %s carried as %s", method, path, carrier.name)
					}
				}
			}
		}
		require.Zero(t, noticesServed.Load(), "an app's signed-in route was served")

		for route, served := range map[string]int{
			"POST /memql/query": http.StatusOK,
			"GET /memql/ws":     http.StatusSwitchingProtocols,
			"GET /notices/x":    http.StatusOK,
		} {
			require.Contains(t, gated, route)
			method, path, _ := strings.Cut(route, " ")
			got, body := ask(t, method, path, session.first, carryInHeader)
			require.Equal(t, served, got, "%s with the person's own token: %s", route, body)
		}
		require.EqualValues(t, 1, noticesServed.Load())
	})

	// Under a public prefix the HTTP check steps aside and the gateway still
	// forwards the bearer, so the stream's own check is what refuses it there.
	// The gateway names no code for any refusal, so the status is what tells.
	t.Run("the gateway under a public prefix", func(t *testing.T) {
		path := "/healthz" + memqlgrpc.GatewayPath
		got, body := ask(t, http.MethodPost, path, session.first, carryInHeader)
		require.Equal(t, http.StatusOK, got, "the person's own token: %s", body)
		got, body = ask(t, http.MethodPost, path, token, carryInHeader)
		require.Equal(t, http.StatusUnauthorized, got, body)
		anyone, _ := ask(t, http.MethodPost, path, "", nil)
		require.Equal(t, anyone, got, "the token got what a request without one does not: %s", body)
	})

	dial := func(t *testing.T, address string) *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	// refusedAtOpen opens a stream with the token, sends nothing and returns
	// what the server ends it with. One that is let in waits here instead.
	refusedAtOpen := func(t *testing.T, conn *grpc.ClientConn, method string) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, patient)
		defer cancel()
		stream, err := conn.NewStream(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token),
			&grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method)
		require.NoError(t, err)
		return stream.RecvMsg(&emptypb.Empty{})
	}

	t.Run("every stream method", func(t *testing.T) {
		conn := dial(t, api.grpcServer.Address())
		asked := 0
		for service, info := range streams.GetServiceInfo() {
			for _, method := range info.Methods {
				name := "/" + service + "/" + method.Name
				err := refusedAtOpen(t, conn, name)
				require.True(t, refusedAs(err, refusal), "%s: %v", name, err)
				asked++
			}
		}
		require.Positive(t, asked)

		stream, who, err := (&replica{standingNode: node, conn: conn}).dial(t, session.first)
		require.NoError(t, err, "the person's own token must open the stream")
		require.Equal(t, actingAs("admin"), who.GetRole())

		require.NoError(t, stream.Send(&memqlv1.MemqlClientMessage{MessageId: "rotate", Payload: &memqlv1.MemqlClientMessage_RotateAuth{
			RotateAuth: &memqlv1.RotateAuthMsg{AccessToken: token},
		}}))
		var rotated *memqlv1.RotateAuthResult
		for rotated == nil {
			message, err := stream.Recv()
			require.NoError(t, err)
			rotated = message.GetRotateAuthResult()
		}
		require.False(t, rotated.GetOk(), "the token was rotated into a person's stream")
		require.Equal(t, refusal, rotated.GetError())
		_, err = whoAmI(stream)
		require.NoError(t, err, "the refusal ended the person's stream")
	})

	t.Run("the channel between nodes", func(t *testing.T) {
		err := refusedAtOpen(t, dial(t, os.Getenv("MEMQL_NODE_SERVICE_ADDRESS")), nodev1.NodeService_Stream_FullMethodName)
		require.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
		details := status.Convert(err).Details()
		require.Len(t, details, 1, "%v", err)
		require.Equal(t, refusal, details[0].(*errdetails.ErrorInfo).GetReason())
		lines := log.linesWith(nodev1.NodeService_Stream_FullMethodName)
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], identity.ErrNotAPersonsSession.Error())
		require.Contains(t, lines[0], session.sid, "the line does not say whose token it was")
	})

	require.Empty(t, log.linesWith(token), "the token was written to the node's log")
}
