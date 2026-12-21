package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/integrations/groups"
	"github.com/MemQL/Engine/sdk/go/client"
)

// nodesIdentityOrigin is the sign-in node's public origin in this test, and
// the origin of the page the owner's passkey is used on.
const nodesIdentityOrigin = "https://identity.test"

// nodesRedirectURI is the registered client's loopback callback.
const nodesRedirectURI = "http://127.0.0.1:7421/callback"

// THE SIGN-IN NODE AND THE API NODE START FROM THE ENGINE ALONE, ON A
// BRAND-NEW DATABASE, AND A SIGNED-IN OWNER'S NAMED QUERY ANSWERS ON THE API.
//
// Each node is built by the builder its program's Build calls, and run by the
// loop Run runs (runApplication), with no MemQL app registered: the plug-ins
// are the engine's own, from the registry their packages fill at init.
// Nothing is seeded, and each node reaches the other only as two programs
// would: over the database they share and over HTTP.
//
// The owner is claimed on the sign-in node from outside it, as a local
// instance is claimed: the owner's enrolment is begun with POST /setup and
// finished with a passkey, both through the node's HTTP server. The owner
// then signs in there -- an auth code bound by PKCE, redeemed at the token
// endpoint -- and opens a stream on the API node, whose verifier fetches the
// sign-in node's key set over HTTP. The claim set up the owner's organization
// through the groups plug-in the sign-in node registered at start, and the API
// node answers for it.
//
// The claim waits for each node's start-up seeding. A node is ready before its
// seeds are written, and until the role rows are all in, the role catalog
// built from them misses grants: a claim that early reads the owner's
// organization as absent and answers bootstrap_incomplete, for a retry.
//
// It waits for the start-up automations too. Each node emits system.startup
// once it is ready, and its scheduler fires the automations on it: every node
// writes its own node row, and the API node writes the cluster row and the
// self account, a starter nobody has configured. The claim then configures
// that account as the owner's organization.
func TestTheSignInAndAPINodesStartFromTheEngineAloneOnAFreshDatabase(t *testing.T) {
	keepProcessState(t)
	dsn := dbtest.EmptyDatabase(t, "two nodes on a brand-new database")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":              "memql",
		"MEMQL_DATABASE_DSN":              dsn,
		"MEMQL_DEPLOY_PROVIDER":           "docker-local",
		"MEMQL_IDENTITY_ENABLED":          "true",
		"MEMQL_IDENTITY_BASE_URL":         nodesIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BRAND_NAME":       "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test",
		// A client the installation declares, with its loopback callback.
		"MEMQL_IDENTITY_REGISTERED_CLIENTS": `[{"clientId":"example-client","redirectURIs":["` + nodesRedirectURI + `"]}]`,
	} {
		t.Setenv(name, value)
	}

	// 1. THE SIGN-IN NODE. The node type comes from MEMQL_NODE_TYPE, because a
	// test binary carries no build tag.
	signInHTTP := loopbackAddress(t)
	nodeEnv(t, "identity", signInHTTP)
	signIn := startNode(t, ctx, "sign-in", buildSignInNode)

	// 2. THE API NODE, which verifies bearers against the sign-in node's key
	// set, as a deployment points it there.
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+signInHTTP)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api := startNode(t, ctx, "API", buildAPINode)
	require.NotNil(t, api.identityVerifier, "the API node verifies bearers")
	apiStream := os.Getenv("MEMQL_GRPC_ADDRESS")

	// Both nodes' seeds are written; each engine now reads the role catalog
	// from the finished rows rather than waiting for its next reload.
	for _, node := range []*App{signIn, api} {
		require.NoError(t, node.engine.ReloadCapabilityCatalog(ctx))
	}

	// The start-up automations' rows: each node's own, the cluster's and the
	// self account, which the seed leaves unconfigured and ownerless.
	db := signIn.BunDB()
	for _, node := range []*App{signIn, api} {
		waitForStartupRow(t, ctx, db, "v1:cluster:node", node.nodeIdentity.ID)
	}
	waitForStartupRow(t, ctx, db, "v1:cluster:cluster", "self")
	seeded := waitForStartupRow(t, ctx, db, "v1:accounts:account", "self")
	require.Equal(t, "My company", seeded["name"])
	require.Empty(t, seeded["configuredAt"], "the seed leaves the account unconfigured")
	require.Empty(t, seeded["ownerUserId"], "the seed leaves the account ownerless")

	// 3. THE CLAIM, on the sign-in node.
	store := &identity.Store{Engine: signIn.engine, Logger: signIn.Logger, DirectDB: func() *sql.DB {
		if db := signIn.directDBGetter()(); db != nil {
			return db.DB
		}
		return nil
	}}
	hasOwner, err := store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.False(t, hasOwner, "a brand-new database has no owner")

	passkey, handle := claimFreshOwner(t, ctx, signInHTTP)

	hasOwner, err = store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.True(t, hasOwner, "the claim made an owner")

	// The claim configured the account the seed wrote: the owner's
	// organization, under the name the claim gave it.
	claimed := startupRow(t, ctx, db, "v1:accounts:account", "self")
	require.Equal(t, "Example Organization", claimed["name"])
	require.NotEmpty(t, claimed["configuredAt"], "the claim configures the seeded account")
	ownerID, _ := claimed["ownerUserId"].(string)
	require.Equal(t, string(handle), memql.BareShortId(ownerID))

	// 4. THE SIGN-IN, on the sign-in node (passkeySignIn).
	tokens := passkeySignIn(t, ctx, signInHTTP, passkey, string(handle), "fresh-nodes")

	// 5. THE NAMED QUERY, on the API node's stream, through the SDK.
	conn, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: apiStream,
		Token:    tokens.AccessToken,
		Logger:   api.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	queries := client.NewQueryClient(conn.Dispatcher())
	result, err := queries.CurrentUser(ctx, client.CurrentUserArgs{})
	require.NoError(t, err)
	rows := result.Rows()
	require.Len(t, rows, 1, "currentUser answers with the caller's own row")
	require.Equal(t, string(handle), rows[0]["id"])
	require.Equal(t, "owner@example.test", rows[0]["primaryEmail"])
	require.Equal(t, "owner", rows[0]["role"])

	// The public graph describes the automation the API node ran on startup.
	graph, err := queries.AutomationGraph(ctx, client.AutomationGraphArgs{})
	require.NoError(t, err)
	var registered []map[string]any
	for _, row := range graph.Rows() {
		if row["name"] == "registerNode" {
			registered = append(registered, row)
		}
	}
	require.Len(t, registered, 1, "the scheduler reports its startup automation once")
	require.Equal(t, "system.startup", registered[0]["trigger"])
	require.ElementsMatch(t, []string{"v1:cluster:node", "v1:cluster:spawnEvent"}, registered[0]["writes"])

	// 6. THE ORGANIZATION'S GROUP, which the groups plug-in the sign-in node
	// registered at start named during the claim, read on the API node.
	result, err = queries.GroupsForAccount(ctx, client.GroupsForAccountArgs{AccountId: "self"})
	require.NoError(t, err)
	groupRows := result.Rows()
	require.Len(t, groupRows, 1, "the self account has its group")
	require.Equal(t, groups.AccountGroupID("self"), groupRows[0]["id"])
	require.Equal(t, "Example Organization", groupRows[0]["name"])
	require.Equal(t, groups.KindAccount, groupRows[0]["kind"])
	result, err = queries.MembersOfGroup(ctx, client.MembersOfGroupArgs{GroupId: groups.AccountGroupID("self")})
	require.NoError(t, err)
	members := result.Rows()
	require.Len(t, members, 1, "the owner is the group's one member")
	require.Equal(t, string(handle), members[0]["userId"])

	// 7. A DEVELOPER, BROUGHT IN BY THE OWNER WITH NO MAIL: the owner creates
	// the person on the API node and issues an enrolment link there; the
	// person enrols a passkey with it on the sign-in node, signs in as the
	// owner did, and the API node answers them as a developer.
	const developerID = "developer-one"
	_, err = queries.CreateUser(ctx, client.CreateUserArgs{
		UserId:       developerID,
		DisplayName:  "Grace Developer",
		PrimaryEmail: "developer@example.test",
		Role:         "developer",
	})
	require.NoError(t, err)
	reply, err := conn.Dispatcher().SendAndWait(ctx, &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
			RequestId: "enrol-the-developer",
			Request: &memqlv1.IdentityAdminMsg_IssueEnrolmentLink{
				IssueEnrolmentLink: &memqlv1.IssueEnrolmentLinkRequest{UserId: developerID},
			},
		}},
	})
	require.NoError(t, err)
	issued := reply.GetIdentityAdminResult()
	require.NotNil(t, issued, "the API node answered the enrolment link with %v", reply)
	require.True(t, issued.GetOk(), issued.GetErrorMessage())
	link, err := url.Parse(issued.GetEnrolmentUrl())
	require.NoError(t, err)
	enrolmentCode := link.Query().Get("code")
	require.NotEmpty(t, enrolmentCode, "the link carries its code: %s", link.Redacted())

	developerKey := newNodesPasskey(t)
	status, body := postToNode(t, signInHTTP, "/auth/webauthn/register/begin", "Enrolment "+enrolmentCode, map[string]string{})
	require.Equal(t, http.StatusOK, status, string(body))
	var developerCreation identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(body, &developerCreation))
	encodedDeveloper, ok := developerCreation.CreationOptions.Response.User.ID.(string)
	require.True(t, ok, "the user handle is sent as base64url text")
	developerHandle, err := base64.RawURLEncoding.DecodeString(encodedDeveloper)
	require.NoError(t, err)
	status, body = postToNode(t, signInHTTP, "/auth/webauthn/register/finish", "Enrolment "+enrolmentCode, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: developerCreation.ChallengeId,
		Credential:  developerKey.create(t, developerCreation.CreationOptions.Response.Challenge.String()),
	})
	require.Equal(t, http.StatusOK, status, string(body))

	developerTokens := passkeySignIn(t, ctx, signInHTTP, developerKey, string(developerHandle), "developer")
	developerConn, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: apiStream,
		Token:    developerTokens.AccessToken,
		Logger:   api.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(developerConn.Close)
	result, err = client.NewQueryClient(developerConn.Dispatcher()).CurrentUser(ctx, client.CurrentUserArgs{})
	require.NoError(t, err)
	rows = result.Rows()
	require.Len(t, rows, 1, "currentUser answers with the developer's own row")
	require.Equal(t, developerID, rows[0]["id"])
	require.Equal(t, "developer", rows[0]["role"])

	// 8. THE STANDING READ, asked of the sign-in node through the SDK with
	// the sign-in's own token, as a server holding the sign-in asks it: the
	// sign-in stands, and a second read answers the same revision.
	signInNode := "http://" + signInHTTP
	standing, err := client.ReadStanding(ctx, nil, signInNode, tokens.AccessToken)
	require.NoError(t, err)
	require.False(t, standing.SignedOut)
	require.Len(t, standing.Revision, 64)
	again, err := client.ReadStanding(ctx, nil, signInNode, tokens.AccessToken)
	require.NoError(t, err)
	require.Equal(t, standing, again, "an unchanged sign-in read two answers")

	// 9. THE SIGN-OUT, through the sign-in node's logout: the same token,
	// still within its life, now reads as a sign-in that has ended.
	status, body = postToNode(t, signInHTTP, "/auth/logout", "", map[string]string{"refresh_token": tokens.RefreshToken})
	require.Equal(t, http.StatusNoContent, status, string(body))
	standing, err = client.ReadStanding(ctx, nil, signInNode, tokens.AccessToken)
	require.NoError(t, err)
	require.Equal(t, client.Standing{SignedOut: true}, standing)
}

// claimFreshOwner exercises the public setup and passkey registration routes.
// A second setup request must be closed even to the same caller.
func claimFreshOwner(t *testing.T, ctx context.Context, signInHTTP string) (*nodesPasskey, []byte) {
	t.Helper()
	claimDetails := identityhttp.SetupRequest{
		Domain:         "test",
		BrandName:      "Example Organization",
		OwnerEmail:     "owner@example.test",
		OwnerFirstName: "Instance",
		OwnerLastName:  "Owner",
	}
	var status int
	var body []byte
	// /readyz can precede the startup automation that creates the self account.
	for {
		status, body = postToNode(t, signInHTTP, "/setup", "", claimDetails)
		if status == http.StatusOK || !strings.Contains(string(body), "bootstrap_incomplete") {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for first-owner setup")
		case <-time.After(100 * time.Millisecond):
		}
	}
	require.Equal(t, http.StatusOK, status)
	var claim identityhttp.SetupResponse
	require.NoError(t, json.Unmarshal(body, &claim))
	passkey, handle := completeOwnerPasskey(t, signInHTTP, claim.BootstrapToken)

	status, _ = postToNode(t, signInHTTP, "/setup", "", claimDetails)
	require.Equal(t, http.StatusNotFound, status, "a claimed instance still answered setup")
	return passkey, handle
}

func completeOwnerPasskey(t *testing.T, signInHTTP, enrolment string) (*nodesPasskey, []byte) {
	t.Helper()
	status, body := postToNode(t, signInHTTP, "/auth/webauthn/register/begin", "Bootstrap "+enrolment, map[string]string{})
	require.Equal(t, http.StatusOK, status)
	var creation identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(body, &creation))
	encodedHandle, ok := creation.CreationOptions.Response.User.ID.(string)
	require.True(t, ok, "the user handle is sent as base64url text")
	handle, err := base64.RawURLEncoding.DecodeString(encodedHandle)
	require.NoError(t, err)

	passkey := newNodesPasskey(t)
	credential := passkey.create(t, creation.CreationOptions.Response.Challenge.String())
	// The claim's own writes start automations that write rows it goes on to
	// write: renaming the seeded account starts refreshAccountGroup, which
	// renames the account's group and adds the owner to it, as the claim does.
	// A claim that loses that race answers bootstrap_incomplete, and the client
	// retries the step, which resumes at the same rows with the passkey
	// already recorded.
	for attempt := 1; ; attempt++ {
		status, body = postToNode(t, signInHTTP, "/auth/webauthn/register/finish", "Bootstrap "+enrolment, identityhttp.WebAuthnRegisterFinishRequest{
			ChallengeId: creation.ChallengeId,
			Credential:  credential,
		})
		if status != http.StatusConflict || !strings.Contains(string(body), "bootstrap_incomplete") || attempt == 3 {
			break
		}
		t.Logf("owner claim is still completing, retrying attempt %d", attempt+1)
	}
	require.Equal(t, http.StatusOK, status)

	return passkey, handle
}

// passkeySignIn signs a person in on the sign-in node as a client does: the
// passkey on its page, an auth code on the client's loopback callback, and
// the code redeemed with the PKCE verifier only the client holds.
func passkeySignIn(t *testing.T, ctx context.Context, signInHTTP string, passkey *nodesPasskey, handle, state string) signedInTokens {
	t.Helper()
	secret := make([]byte, 32)
	_, err := rand.Read(secret)
	require.NoError(t, err)
	codeVerifier := base64.RawURLEncoding.EncodeToString(secret)
	codeChallenge := sha256.Sum256([]byte(codeVerifier))
	status, body := postToNode(t, signInHTTP, "/auth/webauthn/login/begin", "", identityhttp.WebAuthnLoginBeginRequest{
		ClientId:            "example-client",
		RedirectURI:         nodesRedirectURI,
		State:               state,
		CodeChallenge:       base64.RawURLEncoding.EncodeToString(codeChallenge[:]),
		CodeChallengeMethod: "S256",
	})
	require.Equal(t, http.StatusOK, status)
	var request identityhttp.WebAuthnLoginBeginResponse
	require.NoError(t, json.Unmarshal(body, &request))

	status, body = postToNode(t, signInHTTP, "/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{
		ChallengeId: request.ChallengeId,
		Credential:  passkey.assert(t, request.RequestOptions.Response.Challenge.String(), handle),
	})
	require.Equal(t, http.StatusOK, status)
	var signedIn identityhttp.WebAuthnLoginFinishResponse
	require.NoError(t, json.Unmarshal(body, &signedIn))
	require.True(t, signedIn.Success, "passkey sign-in was refused")
	callback, err := url.Parse(signedIn.RedirectTo)
	require.True(t, err == nil, "invalid sign-in callback")
	require.Equal(t, state, callback.Query().Get("state"))

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {callback.Query().Get("code")},
		"client_id":     {"example-client"},
		"redirect_uri":  {nodesRedirectURI},
		"code_verifier": {codeVerifier},
	}
	tokenRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+signInHTTP+"/oauth/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	asBehindTheProxy(tokenRequest)
	tokenRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, body = sendToNode(t, tokenRequest)
	require.Equal(t, http.StatusOK, status)
	var tokens signedInTokens
	require.NoError(t, json.Unmarshal(body, &tokens))
	require.Equal(t, "Bearer", tokens.TokenType)
	require.NotEmpty(t, tokens.AccessToken)
	return tokens
}

// signedInTokens is the token endpoint's answer.
type signedInTokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
}

// nodeEnv points the next node at its own addresses: its HTTP server, its
// stream server and its mesh listener. It gives the node an id of its own, as
// each program of a deployment has, so each writes its own node row.
func nodeEnv(t *testing.T, nodeType, httpAddress string) {
	t.Helper()
	t.Setenv("MEMQL_NODE_TYPE", nodeType)
	t.Setenv("MEMQL_NODE_ID", "fresh-"+nodeType)
	t.Setenv("MEMQL_SERVER_ADDRESS", httpAddress)
	t.Setenv("MEMQL_GRPC_ADDRESS", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_SERVICE_ADDRESS", loopbackAddress(t))
}

// startNode builds a node with its builder and runs it in the loop Run runs,
// until the test ends; it returns once every dependency is ready. A node's log
// is printed if the test fails.
func startNode(t *testing.T, ctx context.Context, name string, build func(*slog.Logger, string, Overrides) *App) *App {
	t.Helper()
	a, _ := startNodeLogging(t, ctx, name, build)
	return a
}

// startNodeLogging is startNode, and the node's log, for a test that reads it.
func startNodeLogging(t *testing.T, ctx context.Context, name string, build func(*slog.Logger, string, Overrides) *App) (*App, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the %s node's log:\n%s", name, logs.tail(80))
		}
	})
	a := build(logger, "test", Overrides{
		// A start-up that would end the process ends the test instead. Build
		// runs on the test's goroutine.
		FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			t.Fatalf("the %s node refused to start: %s %v", name, msg, args)
		},
	})

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runApplication(RunConfig{
			Logger:          logger,
			ShutdownTimeout: 30 * time.Second,
			// No drain delay and no in-flight wait: nothing routes to a test
			// node, and its clients are closed before it stops.
			DrainDelay:  -1,
			GracePeriod: -1,
			WaitForSignal: func(ctx context.Context) os.Signal {
				select {
				case <-stop:
					return syscall.SIGTERM
				case <-ctx.Done():
					return nil
				}
			},
		}, a)
	}()
	t.Cleanup(func() {
		close(stop)
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Errorf("the %s node did not stop within 60s", name)
		}
	})

	readyCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	require.NoError(t, waitForDependenciesReady(readyCtx, a.Dependencies, logger), "the %s node did not become ready", name)

	// The start-up seeding runs beside the ready node. Start is idempotent
	// and holds its lock for the whole sweep, so this returns once the
	// node's own sweep is done.
	seeds := a.engine.SeedMaterializer()
	require.NotNil(t, seeds, "the %s node seeds its rows at start", name)
	require.NoError(t, seeds.Start(readyCtx))
	return a, logs
}

// startupRow is the latest version of the row of concept whose short id is id,
// read from the instance's database, or nil while there is none.
func startupRow(t *testing.T, ctx context.Context, db *bun.DB, concept, id string) map[string]any {
	t.Helper()
	var row memorynodes.MemoryNode
	err := db.NewSelect().Model(&row).Where("concept = ?", concept).Where("id = ?", concept+":"+id).
		OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(row.Payload, &payload))
	return payload
}

// waitForStartupRow waits for a row a start-up automation writes. The
// automations run on system.startup, which a node emits once it is ready, so
// the row can come after the node does.
func waitForStartupRow(t *testing.T, ctx context.Context, db *bun.DB, concept, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		if row := startupRow(t, ctx, db, concept, id); row != nil {
			return row
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s row %q a minute after the nodes started: the start-up automations did not run", concept, id)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// keepProcessState puts back, when the test ends, what a running node sets for
// the whole process: the role catalog and the grant and membership sources its
// engine installs, the sign-in node's door resolver, the draining flag its
// shutdown raises and the default logger. Later tests in this package run
// engines on another database, which must not answer through these.
func keepProcessState(t *testing.T) {
	t.Helper()
	catalog := auth.InstalledCapabilityCatalog()
	grants := auth.InstalledGrantSource()
	memberships := auth.InstalledMembershipSource()
	doors := identity.Doors()
	draining := server.IsDraining()
	logger := slog.Default()
	t.Cleanup(func() {
		auth.SetCapabilityCatalog(catalog)
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(memberships)
		identity.InstallDoorResolver(doors)
		server.SetDraining(draining)
		slog.SetDefault(logger)
	})
}

// asBehindTheProxy dresses a request as the TLS-terminating proxy in front of
// the sign-in node forwards it: under the public host, marked as having
// arrived over https.
func asBehindTheProxy(req *http.Request) {
	req.Host = "identity.test"
	req.Header.Set("X-Forwarded-Proto", "https")
}

// postToNode posts a JSON body to one of the sign-in node's routes over its
// HTTP server, as the proxy in front of it forwards it.
func postToNode(t *testing.T, address, path, authorization string, body any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "http://"+address+path, bytes.NewReader(raw))
	require.NoError(t, err)
	asBehindTheProxy(req)
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	return sendToNode(t, req)
}

func sendToNode(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	httpClient := &http.Client{Timeout: 30 * time.Second}
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// lockedBuffer is a log sink several goroutines write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// linesWith is every line written that holds s.
func (b *lockedBuffer) linesWith(s string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, line := range strings.Split(b.buf.String(), "\n") {
		if strings.Contains(line, s) {
			out = append(out, line)
		}
	}
	return out
}

// tail is the last n lines written.
func (b *lockedBuffer) tail(n int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	lines := strings.Split(strings.TrimRight(b.buf.String(), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// The authenticator's flags: the user was present and verified, and the
// credential may be and is backed up. A creation's data also carries the
// attested credential.
const (
	nodesPasskeyFlags    = 0x01 | 0x04 | 0x08 | 0x10
	nodesPasskeyAttested = 0x40
)

// nodesPasskey is a software authenticator: an ES256 key pair that answers a
// WebAuthn creation and an assertion for the sign-in node's relying party as a
// browser's authenticator would. It is identity/http's test authenticator,
// trimmed to the two calls this test makes. origin is the page it is used on.
type nodesPasskey struct {
	key          *ecdsa.PrivateKey
	credentialID []byte
	signCount    uint32
	origin       string
}

func newNodesPasskey(t *testing.T) *nodesPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credentialID := make([]byte, 32)
	_, err = rand.Read(credentialID)
	require.NoError(t, err)
	return &nodesPasskey{key: key, credentialID: credentialID, origin: nodesIdentityOrigin}
}

// authenticatorData is the relying party id's hash, the flags and the
// signature counter, followed by what a creation attests.
func (p *nodesPasskey) authenticatorData(flags byte, attested []byte) []byte {
	rpIDHash := sha256.Sum256([]byte("identity.test"))
	data := append(rpIDHash[:], flags)
	data = binary.BigEndian.AppendUint32(data, p.signCount)
	return append(data, attested...)
}

func (p *nodesPasskey) clientData(t *testing.T, kind, challenge string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"type":        kind,
		"challenge":   challenge,
		"origin":      p.origin,
		"crossOrigin": false,
	})
	require.NoError(t, err)
	return data
}

// credential is the PublicKeyCredential a browser posts.
func (p *nodesPasskey) credential(t *testing.T, response map[string]any) json.RawMessage {
	t.Helper()
	id := base64.RawURLEncoding.EncodeToString(p.credentialID)
	body, err := json.Marshal(map[string]any{
		"id":                     id,
		"rawId":                  id,
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               response,
	})
	require.NoError(t, err)
	return body
}

// create answers navigator.credentials.create with a "none" attestation of the
// new credential's public key.
func (p *nodesPasskey) create(t *testing.T, challenge string) json.RawMessage {
	t.Helper()
	enc, err := cbor.CTAP2EncOptions().EncMode()
	require.NoError(t, err)
	x, y := make([]byte, 32), make([]byte, 32)
	p.key.PublicKey.X.FillBytes(x)
	p.key.PublicKey.Y.FillBytes(y)
	coseKey, err := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	require.NoError(t, err)

	attested := make([]byte, 16) // the AAGUID, all zeros in a "none" attestation
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(p.credentialID)))
	attested = append(attested, p.credentialID...)
	attested = append(attested, coseKey...)
	attestation, err := enc.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": p.authenticatorData(nodesPasskeyFlags|nodesPasskeyAttested, attested),
	})
	require.NoError(t, err)
	return p.credential(t, map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(p.clientData(t, "webauthn.create", challenge)),
		"attestationObject": base64.RawURLEncoding.EncodeToString(attestation),
		"transports":        []string{"internal"},
	})
}

// assert answers navigator.credentials.get: an ES256 signature over the
// authenticator data and the client data's hash, with the user handle the
// credential was created for.
func (p *nodesPasskey) assert(t *testing.T, challenge, userHandle string) json.RawMessage {
	t.Helper()
	p.signCount++
	data := p.authenticatorData(nodesPasskeyFlags, nil)
	clientData := p.clientData(t, "webauthn.get", challenge)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, data...), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	require.NoError(t, err)
	return p.credential(t, map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(data),
		"signature":         base64.RawURLEncoding.EncodeToString(signature),
		"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(userHandle)),
	})
}
