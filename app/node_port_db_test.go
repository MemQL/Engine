package app

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/node"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
)

// nodesBootstrapSecret is what the nodes of these tests get a token of their own with.
const nodesBootstrapSecret = "nodes-of-one-test"

// nodesGetTokens has the next instance give its nodes tokens, over plain HTTP as inside
// one machine.
func nodesGetTokens(t *testing.T) {
	t.Helper()
	t.Setenv("MEMQL_NODE_BOOTSTRAP_TOKEN", nodesBootstrapSecret)
	t.Setenv("MEMQL_IDENTITY_ALLOW_INSECURE_BOOTSTRAP", "1")
}

// EVERY NODE'S PORT FOR OTHER NODES TAKES A NODE'S TOKEN AND NOTHING ELSE: the sign-in
// node's, which checks the token with its own keys, as the API node's, which checks it with
// the keys that the sign-in node publishes.
func TestThePortForOtherNodesAsksEveryCallerForANodesToken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	nodesGetTokens(t)
	instance := startFreshInstance(t, ctx, "the port for other nodes")
	passkey, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	person := passkeySignIn(t, ctx, instance.signInHTTP, passkey, string(handle), "node-port").AccessToken

	issuer, now := instance.signIn.identityService.Issuer(), time.Now()
	service, _, err := issuer.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:check", Label: "check"}, now)
	require.NoError(t, err)
	run, _, err := issuer.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{Subject: string(handle), Label: "run"}, now)
	require.NoError(t, err)
	assistant, _, err := issuer.IssueAssistantAccessToken(identity.AssistantIssueInput{UserId: string(handle), SessionId: "connection", Role: "owner",
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "self"}, now)
	require.NoError(t, err)
	_, err = instance.signIn.nodeTokens().VerifyBearer(ctx, assistant)
	require.ErrorContains(t, err, "person "+string(handle)+", session connection", "the log does not say whose it was")
	ended, _, err := issuer.IssueNodeAccessToken(identity.NodeIssueInput{IdentityId: "ended", NodeId: "worker-ended", NodeType: "bff", TTLOverride: time.Minute}, now.Add(-time.Hour))
	require.NoError(t, err)
	unnamed, _ := nodesToken(t, instance.signInHTTP, "worker-named")
	revoked, row := nodesToken(t, instance.signInHTTP, "worker-revoked")
	_, err = instance.signIn.engine.Execute(auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(ctx)),
		`mutation revokeNodeTokenIdentity(identityId: "`+row+`")`)
	require.NoError(t, err)

	for name, of := range map[string]*App{"the sign-in node": instance.signIn, "the API node": instance.api} {
		t.Run(name, func(t *testing.T) {
			port := nodePort(t, of)
			token, _ := nodesToken(t, instance.signInHTTP, "worker-of-"+of.nodeIdentity.ID)
			welcome, err := helloToNode(t, ctx, port, token, "worker-of-"+of.nodeIdentity.ID)
			require.NoError(t, err)
			require.Equal(t, of.nodeIdentity.ID, welcome.GetNodeWelcome().GetNodeId(), "%v", welcome)

			for _, caller := range []struct {
				what, token, as string
				code            codes.Code
			}{
				{"nobody", "", "worker", codes.Unauthenticated},
				{"a made-up token", "made-up", "worker", codes.Unauthenticated},
				{"a node's token that has ended", ended, "worker-ended", codes.Unauthenticated},
				{"a person", person, "worker", codes.PermissionDenied},
				{"a service account", service, "worker", codes.PermissionDenied},
				{"an app that runs for a person", run, "worker", codes.PermissionDenied},
				{"an assistant", assistant, "worker", codes.Unauthenticated},
				{"a node whose token was revoked", revoked, "worker-revoked", codes.PermissionDenied},
			} {
				answer, err := helloToNode(t, ctx, port, caller.token, caller.as)
				require.Equal(t, caller.code, status.Code(err), "%s: %v %v", caller.what, answer, err)
			}
			// A node's token speaks for that node alone.
			answer, err := helloToNode(t, ctx, port, unnamed, "another-worker")
			require.NoError(t, err)
			require.NotNil(t, answer.GetNodeShutdown(), "%v", answer)
		})
	}
}

// nodePort is where a running node listens for the others.
func nodePort(t *testing.T, a *App) string {
	t.Helper()
	for _, dependency := range a.Dependencies {
		if server, ok := dependency.(*node.NodeServer); ok {
			return server.Address()
		}
	}
	t.Fatal("the node has no port for other nodes")
	return ""
}

// nodesToken is the token that the sign-in node gives a node with this id, and the id of
// the row that ends it.
func nodesToken(t *testing.T, signInHTTP, nodeID string) (token, row string) {
	t.Helper()
	code, body := postToNode(t, signInHTTP, "/node/bootstrap", "Bootstrap "+nodesBootstrapSecret, identityhttp.NodeBootstrapRequest{NodeId: nodeID, NodeType: "bff"})
	require.Equal(t, http.StatusOK, code, string(body))
	var given identityhttp.NodeBootstrapResponse
	require.NoError(t, json.Unmarshal(body, &given))
	return given.PlainToken, given.IdentityId
}

// helloToNode opens a stream on a node's port for other nodes, with a token when there is
// one, says it is a node with this id, and gives the first answer.
func helloToNode(t *testing.T, ctx context.Context, port, token, nodeID string) (*nodev1.NodeServerMessage, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(port, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	stream, err := nodev1.NewNodeServiceClient(conn).Stream(ctx)
	require.NoError(t, err)
	// A refusal can come before this is sent, and Recv gives its reason.
	_ = stream.Send(&nodev1.NodeClientMessage{MessageId: "hello", Payload: &nodev1.NodeClientMessage_NodeHello{
		NodeHello: &nodev1.NodeHello{NodeId: nodeID, NodeType: "bff"},
	}})
	return stream.Recv()
}
