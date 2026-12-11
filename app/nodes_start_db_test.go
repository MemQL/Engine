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
	"encoding/hex"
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
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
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
// The owner is claimed on the sign-in node as the local installer claims one:
// the bootstrap enrolment is begun on the store, where the setup page begins
// it, and finished with a passkey through the node's HTTP server. The owner
// then signs in there -- an auth code bound by PKCE, redeemed at the token
// endpoint -- and opens a stream on the API node, whose verifier fetches the
// sign-in node's key set over HTTP. The claim set up the owner's organization
// through the groups plug-in the sign-in node registered at start, and the API
// node answers for it.
//
// The claim waits for each node's start-up seeding. A node is ready before its
// seeds are written, and until the role rows are all in, the role catalog
// built from them misses grants: a claim that early reads the owner's
// organization as absent and answers "Setup could not finish", for a retry.
func TestTheSignInAndAPINodesStartFromTheEngineAloneOnAFreshDatabase(t *testing.T) {
	keepProcessState(t)
	dsn := brandNewDatabaseDSN(t)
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

	// 3. THE CLAIM, on the sign-in node.
	cfg, err := identity.LoadConfigFromEnv()
	require.NoError(t, err)
	store := &identity.Store{Engine: signIn.engine, Logger: signIn.Logger, DirectDB: func() *sql.DB {
		if db := signIn.directDBGetter()(); db != nil {
			return db.DB
		}
		return nil
	}}
	hasOwner, err := store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.False(t, hasOwner, "a brand-new database has no owner")

	release, err := store.AcquireBootstrapGate(ctx)
	require.NoError(t, err)
	enrolment, err := store.BeginBootstrapEnrollmentLocked(ctx, cfg, identity.ClusterSettingsRow{
		ClusterDomain:      "test",
		BrandName:          "Example Organization",
		BootstrapEmail:     "owner@example.test",
		BootstrapFirstName: "Ada",
		BootstrapLastName:  "Owner",
	}, nil, false)
	release()
	require.NoError(t, err)

	status, body := postToNode(t, signInHTTP, "/auth/webauthn/register/begin", "Bootstrap "+enrolment, map[string]string{})
	require.Equal(t, http.StatusOK, status, string(body))
	var creation identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(body, &creation))
	encodedHandle, ok := creation.CreationOptions.Response.User.ID.(string)
	require.True(t, ok, "the user handle is sent as base64url text")
	handle, err := base64.RawURLEncoding.DecodeString(encodedHandle)
	require.NoError(t, err)

	passkey := newNodesPasskey(t)
	status, body = postToNode(t, signInHTTP, "/auth/webauthn/register/finish", "Bootstrap "+enrolment, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: creation.ChallengeId,
		Credential:  passkey.create(t, creation.CreationOptions.Response.Challenge.String()),
	})
	require.Equal(t, http.StatusOK, status, string(body))

	hasOwner, err = store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.True(t, hasOwner, "the claim made an owner")

	// 4. THE SIGN-IN, on the sign-in node: the passkey on its page, an auth
	// code on the client's loopback callback, and the code redeemed with the
	// PKCE verifier only the client holds.
	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	codeVerifier := base64.RawURLEncoding.EncodeToString(secret)
	codeChallenge := sha256.Sum256([]byte(codeVerifier))
	status, body = postToNode(t, signInHTTP, "/auth/webauthn/login/begin", "", identityhttp.WebAuthnLoginBeginRequest{
		ClientId:            "example-client",
		RedirectURI:         nodesRedirectURI,
		State:               "fresh-nodes",
		CodeChallenge:       base64.RawURLEncoding.EncodeToString(codeChallenge[:]),
		CodeChallengeMethod: "S256",
	})
	require.Equal(t, http.StatusOK, status, string(body))
	var request identityhttp.WebAuthnLoginBeginResponse
	require.NoError(t, json.Unmarshal(body, &request))

	status, body = postToNode(t, signInHTTP, "/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{
		ChallengeId: request.ChallengeId,
		Credential:  passkey.assert(t, request.RequestOptions.Response.Challenge.String(), string(handle)),
	})
	require.Equal(t, http.StatusOK, status, string(body))
	var signedIn identityhttp.WebAuthnLoginFinishResponse
	require.NoError(t, json.Unmarshal(body, &signedIn))
	require.True(t, signedIn.Success, signedIn.Error)
	callback, err := url.Parse(signedIn.RedirectTo)
	require.NoError(t, err)
	require.Equal(t, "fresh-nodes", callback.Query().Get("state"))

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
	require.Equal(t, http.StatusOK, status, string(body))
	var tokens struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	require.NoError(t, json.Unmarshal(body, &tokens))
	require.Equal(t, "Bearer", tokens.TokenType)
	require.NotEmpty(t, tokens.AccessToken)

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
}

// nodeEnv points the next node at its own addresses: its HTTP server, its
// stream server and its mesh listener.
func nodeEnv(t *testing.T, nodeType, httpAddress string) {
	t.Helper()
	t.Setenv("MEMQL_NODE_TYPE", nodeType)
	t.Setenv("MEMQL_SERVER_ADDRESS", httpAddress)
	t.Setenv("MEMQL_GRPC_ADDRESS", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_SERVICE_ADDRESS", loopbackAddress(t))
}

// startNode builds a node with its builder and runs it in the loop Run runs,
// until the test ends; it returns once every dependency is ready. A node's log
// is printed if the test fails.
func startNode(t *testing.T, ctx context.Context, name string, build func(*slog.Logger, string, Overrides) *App) *App {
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
	return a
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

// brandNewDatabaseDSN creates a database for this test alone and returns its
// DSN. Its tables are built by the nodes' own start-up, as on a new instance.
// The package's own database will not do: other tests write people into it,
// and a claim is a claim only on a database that has no owner.
func brandNewDatabaseDSN(t *testing.T) string {
	t.Helper()
	server := dbtest.DSN()
	if server == "" {
		dbtest.Unreachable(t, "two nodes on a brand-new database", server, errors.New("no database server is named"))
		return ""
	}
	probe := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(server)))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := probe.PingContext(ctx)
	cancel()
	_ = probe.Close()
	if err != nil {
		dbtest.Unreachable(t, "two nodes on a brand-new database", server, err)
		return ""
	}

	suffix := make([]byte, 4)
	_, err = rand.Read(suffix)
	require.NoError(t, err)
	name := "fresh_nodes_" + hex.EncodeToString(suffix)
	dsn, err := database.CreateInstanceDatabase(context.Background(), server, name)
	require.NoError(t, err)
	t.Cleanup(func() {
		admin := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(server)))
		defer admin.Close()
		if _, err := admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
			t.Logf("could not drop the test database %s (drop it by hand): %v", name, err)
		}
	})
	return dsn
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
// trimmed to the two calls this test makes.
type nodesPasskey struct {
	key          *ecdsa.PrivateKey
	credentialID []byte
	signCount    uint32
}

func newNodesPasskey(t *testing.T) *nodesPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credentialID := make([]byte, 32)
	_, err = rand.Read(credentialID)
	require.NoError(t, err)
	return &nodesPasskey{key: key, credentialID: credentialID}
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
		"origin":      nodesIdentityOrigin,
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
