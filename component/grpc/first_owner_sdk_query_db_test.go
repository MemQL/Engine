package memql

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
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
	"github.com/MemQL/Engine/sdk/go/client"
)

// firstOwnerIdentityOrigin is identity's public origin in this test, and the
// origin of the page the owner's passkey is used on.
const firstOwnerIdentityOrigin = "https://identity.test"

// THE OWNER OF A BRAND-NEW DATABASE IS CLAIMED, AND A NAMED QUERY ANSWERS
// THROUGH THE GO SDK OVER THE STREAM.
//
// Every piece is the real one, assembled as a node assembles it: the engine on
// PostgreSQL, identity's service and HTTP routes over a store on that engine,
// the stream server admitting bearers through identity's verifier, and the SDK
// dialing it over TCP. Nothing is seeded. The owner exists because the claim
// made them, and the query is answered from the row the claim wrote.
//
// The claim is the local installer's, which asks for no e-mail: the bootstrap
// enrolment is begun on the store, where the setup page begins it, and
// finished with a passkey created through identity's routes. The owner then
// signs in with that passkey as the cockpit does -- an auth code bound by
// PKCE, redeemed at the token endpoint -- and opens the stream with the access
// token it gets. The same client then reads back the organization the claim
// set up: the self account, its group and the owner's place in it.
func TestTheOwnerOfAFreshDatabaseIsClaimedAndANamedQueryAnswersThroughTheSDK(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	db := brandNewDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	eng, err := memqlengine.New(db)
	require.NoError(t, err)
	eng.Logger = quiet
	require.NoError(t, eng.Init(concept.DefaultRegistry()))
	// The groups plug-in, from the registry its package fills at init, as a
	// node's start-up registers it: finishing the claim names the owner's
	// organization through it.
	registerPlugin(t, eng, "groups", quiet)

	// Identity, configured from the environment as a node configures it, with
	// the signing seed an installation generates: the service holds the keys
	// and the issuer, and mounts its key set and the HTTP routes, over a store
	// on the engine, on one mux.
	seed := make([]byte, 32)
	_, err = rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_DEPLOY_PROVIDER":           "docker-local",
		"MEMQL_IDENTITY_ENABLED":          "true",
		"MEMQL_IDENTITY_BASE_URL":         firstOwnerIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BRAND_NAME":       "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test",
		// The cockpit is a client the installation declares, with its
		// loopback callback.
		"MEMQL_IDENTITY_REGISTERED_CLIENTS": `[{"clientId":"cockpit","redirectURIs":["http://127.0.0.1:7421/callback"]}]`,
	} {
		t.Setenv(name, value)
	}
	cfg, err := identity.LoadConfigFromEnv()
	require.NoError(t, err)
	svc, err := identity.NewService(cfg, quiet, nil)
	require.NoError(t, err)
	store := &identity.Store{Engine: eng, Logger: quiet, DirectDB: func() *sql.DB { return db.DB }}
	svc.SetHTTPMounter(&identityhttp.Server{Cfg: cfg, Issuer: svc.Issuer(), Store: store, Logger: quiet})
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	hasOwner, err := store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.False(t, hasOwner, "a brand-new database has no owner")

	// 1. THE CLAIM. Rows it writes carry times from here on.
	claimedFrom := time.Now().UTC().Truncate(time.Second)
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

	rec := callIdentity(t, mux, "/auth/webauthn/register/begin", "Bootstrap "+enrolment, map[string]string{})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var creation identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&creation))
	encodedHandle, ok := creation.CreationOptions.Response.User.ID.(string)
	require.True(t, ok, "the user handle is sent as base64url text")
	handle, err := base64.RawURLEncoding.DecodeString(encodedHandle)
	require.NoError(t, err)

	passkey := newFirstOwnerPasskey(t)
	rec = callIdentity(t, mux, "/auth/webauthn/register/finish", "Bootstrap "+enrolment, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: creation.ChallengeId,
		Credential:  passkey.create(t, creation.CreationOptions.Response.Challenge.String()),
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	hasOwner, err = store.HasOwnerUser(ctx)
	require.NoError(t, err)
	require.True(t, hasOwner, "the claim made an owner")

	// 2. THE SIGN-IN, as the cockpit makes it: the passkey on identity's page,
	// an auth code on the cockpit's loopback callback, and the code redeemed
	// with the PKCE verifier only the cockpit holds.
	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	codeVerifier := base64.RawURLEncoding.EncodeToString(secret)
	codeChallenge := sha256.Sum256([]byte(codeVerifier))
	const redirectURI = "http://127.0.0.1:7421/callback"
	rec = callIdentity(t, mux, "/auth/webauthn/login/begin", "", identityhttp.WebAuthnLoginBeginRequest{
		ClientId:            "cockpit",
		RedirectURI:         redirectURI,
		State:               "first-owner",
		CodeChallenge:       base64.RawURLEncoding.EncodeToString(codeChallenge[:]),
		CodeChallengeMethod: "S256",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var request identityhttp.WebAuthnLoginBeginResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&request))

	rec = callIdentity(t, mux, "/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{
		ChallengeId: request.ChallengeId,
		Credential:  passkey.assert(t, request.RequestOptions.Response.Challenge.String(), string(handle)),
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var signedIn identityhttp.WebAuthnLoginFinishResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&signedIn))
	require.True(t, signedIn.Success, signedIn.Error)
	callback, err := url.Parse(signedIn.RedirectTo)
	require.NoError(t, err)
	require.Equal(t, "first-owner", callback.Query().Get("state"))

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {callback.Query().Get("code")},
		"client_id":     {"cockpit"},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}
	req := httptest.NewRequest(http.MethodPost, firstOwnerIdentityOrigin+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tokens struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&tokens))
	require.Equal(t, "Bearer", tokens.TokenType)
	require.NotEmpty(t, tokens.AccessToken)

	// 3. THE STREAM. Its verifier fetches identity's key set over HTTP and
	// asks the store whether the token's session and person still stand.
	keys := httptest.NewServer(mux)
	t.Cleanup(keys.Close)
	vcfg := verifier.Config{
		BaseURL:             keys.URL,
		ExpectedIssuer:      firstOwnerIdentityOrigin,
		ExpectedAudience:    "memql",
		JWKSRefreshInterval: time.Hour,
		JWKSFetchTimeout:    5 * time.Second,
	}
	cache, err := verifier.NewJWKSCache(vcfg, quiet)
	require.NoError(t, err)
	v, err := verifier.New(vcfg, cache, nil, quiet)
	require.NoError(t, err)
	v.SetStanding(verifier.SessionStanding{Source: store})

	srv := NewServer("127.0.0.1:0", quiet)
	srv.SetEngine(eng)
	srv.SetConceptRegistry(concept.DefaultRegistry())
	srv.SetVerifier(v)
	srv.SetStreamInterceptor(verifier.StreamInterceptor(v, quiet))
	srv.Start(context.Background())
	t.Cleanup(func() { srv.Stop(context.Background()) })
	select {
	case <-srv.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("the stream server did not become ready within 10s")
	}

	// 4. THE NAMED QUERY, through the SDK.
	conn, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: srv.listener.Addr().String(),
		Token:    tokens.AccessToken,
		Logger:   quiet,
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

	// 5. THE ORGANIZATION THE CLAIM SET UP, read by the same signed-in client.
	// The reserved self row can exist before any claim -- the boot seed writes
	// it with a starter name and no configuredAt -- so what shows that
	// configureSelfAccount ran is the claim's name, the claimant as owner and
	// a configuredAt from this claim.
	result, err = queries.ClientAccountById(ctx, client.ClientAccountByIdArgs{AccountId: "self"})
	require.NoError(t, err)
	accounts := result.Rows()
	require.Len(t, accounts, 1, "the claim set up the self account")
	require.Equal(t, "self", accounts[0]["id"])
	require.Equal(t, "Example Organization", accounts[0]["name"], "the name the claim chose")
	require.Equal(t, string(handle), accounts[0]["ownerUserId"], "the claimant owns it")
	require.Equal(t, "active", accounts[0]["status"])
	configuredText, ok := accounts[0]["configuredAt"].(string)
	require.True(t, ok, "configuredAt is set: %#v", accounts[0]["configuredAt"])
	configuredAt, err := time.Parse(time.RFC3339Nano, configuredText)
	require.NoError(t, err)
	require.False(t, configuredAt.Before(claimedFrom), "configuredAt %s is this claim's, from %s", configuredAt, claimedFrom)

	// 6. THE ORGANIZATION'S GROUP. The groups plug-in names it by running the
	// accountGroupPresentation template through the workflow host -- the
	// automation runtime's part in the claim -- and places the owner in it.
	result, err = queries.GroupsForAccount(ctx, client.GroupsForAccountArgs{AccountId: "self"})
	require.NoError(t, err)
	groupRows := result.Rows()
	require.Len(t, groupRows, 1, "the self account has its group")
	require.Equal(t, groups.AccountGroupID("self"), groupRows[0]["id"])
	require.Equal(t, "Example Organization", groupRows[0]["name"])
	require.Equal(t, "Everyone who works on Example Organization.", groupRows[0]["description"], "the template's description")
	require.Equal(t, groups.KindAccount, groupRows[0]["kind"])
	result, err = queries.MembersOfGroup(ctx, client.MembersOfGroupArgs{GroupId: groups.AccountGroupID("self")})
	require.NoError(t, err)
	members := result.Rows()
	require.Len(t, members, 1, "the owner is the group's one member")
	require.Equal(t, string(handle), members[0]["userId"])
	require.Equal(t, groups.StatusActive, members[0]["status"])
}

// brandNewDatabase creates a database for this test alone and builds the
// engine's tables in it, as a new instance's first start does. The package's
// own database will not do: other tests seed an owner into it, and a claim is
// a claim only on a database that has none.
func brandNewDatabase(t *testing.T) *bun.DB {
	t.Helper()
	server := dbtest.DSN()
	if server == "" {
		dbtest.Unreachable(t, "the owner's claim on a brand-new database", server, errors.New("no database server is named"))
		return nil
	}
	probe := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(server)))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := probe.PingContext(ctx)
	cancel()
	_ = probe.Close()
	if err != nil {
		dbtest.Unreachable(t, "the owner's claim on a brand-new database", server, err)
		return nil
	}

	suffix := make([]byte, 4)
	_, err = rand.Read(suffix)
	require.NoError(t, err)
	name := "first_owner_" + hex.EncodeToString(suffix)
	dsn, err := database.CreateInstanceDatabase(context.Background(), server, name)
	require.NoError(t, err)
	t.Cleanup(func() {
		admin := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(server)))
		defer admin.Close()
		if _, err := admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
			t.Logf("could not drop the test database %s (drop it by hand): %v", name, err)
		}
	})

	var base database.Database
	nodes, err := concept.NewMemoryNodesDatabase(database.WithDSN(dsn), base.WithLoggerWriter(io.Discard))
	require.NoError(t, err)
	nodes.Start(context.Background())
	t.Cleanup(func() { nodes.Stop(context.Background()) })
	select {
	case <-nodes.Ready():
	case <-time.After(90 * time.Second):
		t.Fatal("the brand-new database's tables were not built within 90s")
	}
	require.NoError(t, nodes.AssertCriticalSchema(context.Background()), "the migrations must apply cleanly")
	db := nodes.BunDB()
	require.NotNil(t, db)
	return db
}

// callIdentity posts a JSON body to one of identity's routes.
func callIdentity(t *testing.T, mux http.Handler, path, authorization string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, firstOwnerIdentityOrigin+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// The authenticator's flags: the user was present and verified, and the
// credential may be and is backed up. A creation's data also carries the
// attested credential.
const (
	firstOwnerPasskeyFlags    = 0x01 | 0x04 | 0x08 | 0x10
	firstOwnerPasskeyAttested = 0x40
)

// firstOwnerPasskey is a software authenticator: an ES256 key pair that answers
// a WebAuthn creation and an assertion for identity's relying party as a
// browser's authenticator would. It is identity/http's test authenticator,
// trimmed to the two calls this test makes.
type firstOwnerPasskey struct {
	key          *ecdsa.PrivateKey
	credentialID []byte
	signCount    uint32
}

func newFirstOwnerPasskey(t *testing.T) *firstOwnerPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credentialID := make([]byte, 32)
	_, err = rand.Read(credentialID)
	require.NoError(t, err)
	return &firstOwnerPasskey{key: key, credentialID: credentialID}
}

// authenticatorData is the relying party id's hash, the flags and the
// signature counter, followed by what a creation attests.
func (p *firstOwnerPasskey) authenticatorData(flags byte, attested []byte) []byte {
	rpIDHash := sha256.Sum256([]byte("identity.test"))
	data := append(rpIDHash[:], flags)
	data = binary.BigEndian.AppendUint32(data, p.signCount)
	return append(data, attested...)
}

func (p *firstOwnerPasskey) clientData(t *testing.T, kind, challenge string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"type":        kind,
		"challenge":   challenge,
		"origin":      firstOwnerIdentityOrigin,
		"crossOrigin": false,
	})
	require.NoError(t, err)
	return data
}

// credential is the PublicKeyCredential a browser posts.
func (p *firstOwnerPasskey) credential(t *testing.T, response map[string]any) json.RawMessage {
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
func (p *firstOwnerPasskey) create(t *testing.T, challenge string) json.RawMessage {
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
		"authData": p.authenticatorData(firstOwnerPasskeyFlags|firstOwnerPasskeyAttested, attested),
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
func (p *firstOwnerPasskey) assert(t *testing.T, challenge, userHandle string) json.RawMessage {
	t.Helper()
	p.signCount++
	data := p.authenticatorData(firstOwnerPasskeyFlags, nil)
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

// registerPlugin builds the named plug-in from the registry and registers it
// on eng, as a node's start-up does for every registered plug-in.
func registerPlugin(t *testing.T, eng *memqlengine.MemQLEngine, name string, logger *slog.Logger) {
	t.Helper()
	for _, reg := range memqlengine.RegisteredPlugins() {
		if reg.Name != name {
			continue
		}
		provider, err := reg.Factory(memqlengine.PluginContext{Logger: logger, Engine: eng})
		require.NoError(t, err)
		require.NoError(t, eng.RegisterIntegration(provider))
		return
	}
	t.Fatalf("no plug-in named %q is registered", name)
}
