package http

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/driver/pgdriver"
)

// A private schema contains only authentication substrate tables. All graph
// writes use the fixture: these tests never create an installation owner.
func bootstrapTestDB(t *testing.T) *sql.DB {
	t.Helper()
	admin := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN())))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		dbtest.Unreachable(t, "bootstrap enrollment", dbtest.DSN(), err)
		return nil
	}
	schema := fmt.Sprintf("bootstrap_test_%d", time.Now().UnixNano())
	_, err := admin.Exec("CREATE SCHEMA " + schema)
	require.NoError(t, err)
	db := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(map[string]any{"search_path": schema})))
	t.Cleanup(func() { db.Close(); _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE"); admin.Close() })
	for _, name := range []string{"20261211000000_identity", "20261219120000_first_owner"} {
		migration, err := os.ReadFile("../../database/memory-nodes/migrations/" + name + ".up.sql")
		require.NoError(t, err)
		_, err = db.Exec(string(migration))
		require.NoError(t, err)
	}
	return db
}

type bootstrapEngine struct {
	mu sync.Mutex
	passkeyStubEngine
	settings          map[string]any
	users             int
	consumed          bool
	organization      string
	organizationOwner string
	somebody          map[string]any // somebody besides the owner, whom the claim's reads of active people do not find
	fail              string
	lost              string // what holds this is done, and nobody hears of it
}

func (e *bootstrapEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail != "" && strings.Contains(q, e.fail) {
		return nil, errors.New("injected persistence failure")
	}
	switch {
	case strings.HasPrefix(q, "builtin configureSelfAccount("):
		if !auth.OriginFromContext(ctx).IsInternal() {
			return nil, errors.New("organization setup must be internal")
		}
		// As integrations/groups/setup.go does: a blank name is refused. The
		// fake used to accept any name, which is how an installer claim with no
		// organization name -- refused for real, after the passkey was saved --
		// passed every test here.
		if strings.TrimSpace(extractField(q, "name")) == "" {
			return nil, errors.New("organization setup requires a name (at most 200 characters) and an owner")
		}
		e.organization = extractField(q, "name")
		e.organizationOwner = extractField(q, "ownerUserId")
	case strings.Contains(q, "signInIdentitiesForUser(") && strings.Contains(q, "includeHistory: true"):
		if !auth.OriginFromContext(ctx).IsInternal() {
			return nil, errors.New("credential history must be internal")
		}
		for _, credential := range e.byCredentialId {
			return e.nodes(credential)
		}
		return e.nodes(e.signInRoutes...)
	case strings.Contains(q, "clusterSettingsCurrent("):
		if e.settings == nil {
			return e.nodes()
		}
		return e.nodes(e.settings)
	case strings.Contains(q, "activeUsers(") || strings.Contains(q, "userByEmail("):
		// An address is compared as it is written.
		if e.user == nil || strings.Contains(q, "userByEmail(") && extractField(q, "primaryEmail") != e.user["primaryEmail"] {
			return e.nodes()
		}
		return e.nodes(e.user)
	case strings.HasPrefix(q, "query usersByEmailIncludingInactive("):
		var people []map[string]any
		for _, person := range []map[string]any{e.user, e.somebody} {
			if person != nil {
				people = append(people, person)
			}
		}
		return e.nodes(people...)
	case strings.HasPrefix(q, "mutation createUserOnFirstLogin("):
		e.users++
		e.user = map[string]any{"id": extractField(q, "userId"), "primaryEmail": extractField(q, "primaryEmail"), "role": "owner", "internal": true, "active": true}
	case strings.HasPrefix(q, "mutation createPasskeyIdentity("):
		cred := extractField(q, "credentialId")
		// Match the graph's reference resolution; echoing the bare input hid
		// the bootstrap passkey's inability to sign back in after logout.
		userID := "v1:identity:user:" + strings.TrimPrefix(extractField(q, "userId"), "v1:identity:user:")
		e.byCredentialId[cred] = map[string]any{"id": extractField(q, "identityId"), "userId": userID, "active": true, "credentials": map[string]any{"credentialId": cred, "publicKey": extractField(q, "publicKey"), "signCount": float64(0), "backupEligible": true, "backupState": true}}
	case strings.HasPrefix(q, "mutation createClusterSettings(") || strings.HasPrefix(q, "mutation updateClusterSettings("):
		e.settings = map[string]any{"id": "cluster"}
		for _, key := range []string{"brandName", "clusterDomain", "bootstrapEmail", "bootstrapFirstName", "bootstrapLastName", "bootstrappedAt"} {
			e.settings[key] = extractField(q, key)
		}
	case strings.Contains(q, "magicLinkRequestById("):
		row := map[string]any{"id": "request", "email": cmp.Or(e.settings["bootstrapEmail"], any("owner@example.test")), "oauthCtxJSON": `{"bootstrap":true,"adminSession":true}`, "expiresAt": time.Now().Add(time.Hour).Format(time.RFC3339)}
		if e.consumed {
			row["consumedAt"] = time.Now().Format(time.RFC3339)
		}
		return e.nodes(row)
	case strings.HasPrefix(q, "mutation consumeMagicLinkRequest("):
		e.consumed = true
	}
	if e.lost != "" && strings.Contains(q, e.lost) {
		return nil, errors.New("injected loss of an answer")
	}
	return e.passkeyStubEngine.Execute(ctx, q)
}

// LetIn stores the owner as the engine does, whom nobody else's address is given.
func (e *bootstrapEngine) LetIn(ctx context.Context, who memqlengine.Arrival) error {
	e.mu.Lock()
	people := []map[string]any{e.user, e.somebody}
	e.mu.Unlock()
	for _, person := range people {
		if address, _ := person["primaryEmail"].(string); person != nil && strings.EqualFold(address, who.Email) {
			if person["active"] == true {
				return memqlengine.ErrAddressInUse
			}
			return memqlengine.ErrPersonSuspended
		}
	}
	if !who.FirstOwner {
		return memqlengine.ErrNobodyLetsThemIn
	}
	_, err := e.Execute(ctx, fmt.Sprintf(`mutation createUserOnFirstLogin(userId: %q, primaryEmail: %q)`, who.UserID, who.Email))
	return err
}

func bootstrapServers(t *testing.T, provider string) (*Server, *Server, *bootstrapEngine) {
	t.Helper()
	db := bootstrapTestDB(t)
	e := &bootstrapEngine{passkeyStubEngine: passkeyStubEngine{byCredentialId: map[string]map[string]any{}}}
	first := newPasskeyTestServer(t, &e.passkeyStubEngine)
	second := newPasskeyTestServer(t, &e.passkeyStubEngine)
	for _, s := range []*Server{first, second} {
		s.Logger = slog.Default()
		s.Cfg.DeployProvider = provider
		s.Store = &identity.Store{Engine: e, DirectDB: func() *sql.DB { return db }}
		s.ChallengeBackend = nil
	}
	return first, second, e
}
func beginBootstrap(t *testing.T, s *Server, verified bool) string {
	t.Helper()
	return beginBootstrapFor(t, s, "owner@example.test", verified)
}

// beginBootstrapFor begins the claim of an instance whose settings write its owner's address so.
func beginBootstrapFor(t *testing.T, s *Server, address string, verified bool) string {
	t.Helper()
	release, err := s.Store.AcquireBootstrapGate(context.Background())
	require.NoError(t, err)
	defer release()
	token, err := s.Store.BeginBootstrapEnrollmentLocked(context.Background(), s.Cfg, identity.ClusterSettingsRow{ClusterDomain: "test", BrandName: "Example Organization", BootstrapEmail: address, BootstrapFirstName: "Ada", BootstrapLastName: "Owner"}, nil, verified)
	require.NoError(t, err)
	return token
}
func bootstrapRegister(t *testing.T, s *Server, token string, finish bool, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	path := "/auth/webauthn/register/begin"
	handler := s.handleWebAuthnRegisterBegin
	if finish {
		path = "/auth/webauthn/register/finish"
		handler = s.handleWebAuthnRegisterFinish
	}
	r := httptest.NewRequest("POST", "https://identity.test"+path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bootstrap "+token)
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

// signsInItsOwner checks that a claim which this server has finished has signed its owner in as
// who they are, and that the instance's settings have the same address for them.
func signsInItsOwner(t *testing.T, s *Server, done *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, done.Code, done.Body.String())
	cookie := setCookies(done)[adminCookieName]
	require.NotNil(t, cookie, "the claim has signed nobody in")
	claims, err := s.Issuer.VerifyAccessToken(cookie.Value, time.Now().UTC())
	require.NoError(t, err)
	e := s.Store.Engine.(*bootstrapEngine)
	require.Equal(t, []any{e.user["id"], e.user["primaryEmail"], "owner"}, []any{claims.Subject, claims.Email, claims.Role})
	require.Equal(t, e.user["primaryEmail"], e.settings["bootstrapEmail"])
}

func TestBootstrapPasskeySignsInAgainWithoutTheEnrollmentSession(t *testing.T) {
	first, second, e := bootstrapServers(t, "docker-local")
	token := beginBootstrap(t, first, false)
	begin := bootstrapRegister(t, first, token, false, map[string]string{})
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	handleBytes, err := base64.RawURLEncoding.DecodeString(challenge.CreationOptions.Response.User.ID.(string))
	require.NoError(t, err)
	handle := string(handleBytes)
	require.NotContains(t, handle, ":")
	a := newHTTPSoftwareAuthenticator(t)
	a.origin = "https://os.test"
	done := bootstrapRegister(t, second, token, true, WebAuthnRegisterFinishRequest{
		ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String()),
	})
	require.Equal(t, http.StatusOK, done.Code, done.Body.String())
	stored, err := (&webauthn.Store{Engine: e}).LookupByCredentialId(context.Background(), a.credentialIdB64())
	require.NoError(t, err)
	require.Equal(t, "v1:identity:user:"+handle, stored.UserId)

	// A new sign-in has neither the registration session nor the bootstrap
	// cookie. Begin and finish on separate replicas sharing PostgreSQL.
	login := beginPasskeyLogin(t, second, WebAuthnLoginBeginRequest{FirstParty: true})
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	request := decodeLoginBegin(t, login)
	a.signCount = 1
	finish := drivePasskey(t, first, "/auth/webauthn/login/finish", "", WebAuthnLoginFinishRequest{
		ChallengeId: request.ChallengeId, Credential: a.assert(request.RequestOptions.Response.Challenge.String(), handle),
	}, first.handleWebAuthnLoginFinish)
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	require.True(t, decodeLoginFinish(t, finish).Success)
	require.NotEmpty(t, finish.Result().Cookies())
}

func TestBootstrapHostedEmailOnlyNeverCreatesOwnerOrSession(t *testing.T) {
	first, second, e := bootstrapServers(t, "hosted")
	_, err := first.Store.BeginBootstrapEnrollmentLocked(context.Background(), first.Cfg, identity.ClusterSettingsRow{ClusterDomain: "test", BrandName: "Example Organization", BootstrapEmail: "owner@example.test", BootstrapFirstName: "Ada", BootstrapLastName: "Owner"}, nil, false)
	require.Error(t, err)
	e.settings = map[string]any{"id": "cluster", "bootstrapEmail": "owner@example.test", "bootstrapFirstName": "Ada", "bootstrapLastName": "Owner", "clusterDomain": "test", "brandName": "Example Organization", "bootstrappedAt": ""}
	verifier := &magiclink.Verifier{Cfg: first.Cfg, Store: first.Store}
	res, err := verifier.Finish(context.Background(), magiclink.FinishInput{RequestId: "request"})
	require.NoError(t, err)
	require.NotEmpty(t, res.EnrollmentToken)
	require.Empty(t, res.AuthCode)
	require.Empty(t, res.UserId)
	require.Zero(t, e.users)
	require.Empty(t, e.settings["bootstrappedAt"])
	pending, err := second.Store.BootstrapEnrollment(context.Background(), res.EnrollmentToken, second.Cfg)
	require.NoError(t, err)
	require.True(t, pending.EmailVerified)
	// A different owner cannot replace the verified reservation.
	_, err = second.Store.BeginBootstrapEnrollmentLocked(context.Background(), second.Cfg, identity.ClusterSettingsRow{BootstrapEmail: "competitor@example.test"}, nil, true)
	require.Error(t, err)
	// Re-verification rotates only the grant; it keeps the original identity.
	token := beginBootstrap(t, second, true)
	resumed, err := first.Store.BootstrapEnrollment(context.Background(), token, first.Cfg)
	require.NoError(t, err)
	require.Equal(t, pending.UserID, resumed.UserID)
	_, err = first.Store.BootstrapEnrollment(context.Background(), res.EnrollmentToken, first.Cfg)
	require.Error(t, err)
	begin := bootstrapRegister(t, first, token, false, map[string]string{})
	require.Equal(t, 200, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	done := bootstrapRegister(t, second, token, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String())})
	require.Equal(t, 200, done.Code, done.Body.String())
	require.Equal(t, 1, e.users)
	require.Equal(t, "Example Organization", e.organization)
	require.Equal(t, e.user["id"], e.organizationOwner)
	require.NotEmpty(t, e.settings["bootstrappedAt"])
}

func TestBootstrapVerifiedCredentialSurvivesFailureAndLostCookie(t *testing.T) {
	for _, resumeWithAssertion := range []bool{false, true} {
		t.Run(fmt.Sprint(resumeWithAssertion), func(t *testing.T) {
			first, second, e := bootstrapServers(t, "docker-local")
			token := beginBootstrap(t, first, false)
			competing := beginBootstrap(t, second, false)
			a := newHTTPSoftwareAuthenticator(t)
			begin := bootstrapRegister(t, first, token, false, map[string]string{})
			require.Equal(t, 200, begin.Code, begin.Body.String())
			challenge := decodeBegin(t, begin)
			e.fail = "createPasskeyIdentity"
			failed := bootstrapRegister(t, second, token, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String())})
			require.NotEqual(t, 200, failed.Code)
			require.Zero(t, e.users)
			require.Empty(t, failed.Result().Cookies())
			denied := bootstrapRegister(t, first, competing, false, map[string]string{})
			require.NotEqual(t, 200, denied.Code)
			e.fail = ""
			if resumeWithAssertion {
				pending, err := first.Store.ReservedBootstrap(context.Background())
				require.NoError(t, err)
				// The enrollment cookie and grant are absent; only a real signed assertion
				// over a new shared challenge can recover the saved attestation.
				login := beginPasskeyLogin(t, first, WebAuthnLoginBeginRequest{FirstParty: true})
				req := decodeLoginBegin(t, login)
				a.signCount = 1
				done := drivePasskey(t, second, "/auth/webauthn/login/finish", "", WebAuthnLoginFinishRequest{ChallengeId: req.ChallengeId, Credential: a.assert(req.RequestOptions.Response.Challenge.String(), pending.UserID)}, second.handleWebAuthnLoginFinish)
				require.Equal(t, 200, done.Code, done.Body.String())
			} else {
				begin := bootstrapRegister(t, first, token, false, map[string]string{})
				require.Contains(t, begin.Body.String(), `"resume":true`)
				done := bootstrapRegister(t, second, token, true, map[string]string{})
				require.Equal(t, 200, done.Code, done.Body.String())
			}
			require.Equal(t, 1, e.users)
			require.NotEmpty(t, e.settings["bootstrappedAt"])
		})
	}
}

func TestOnlyConfiguredLocalProviderCanSkipEmail(t *testing.T) {
	for _, provider := range []string{"", "hosted", "unknown", "docker-local"} {
		t.Run(provider, func(t *testing.T) {
			cfg := identity.Config{DeployProvider: provider, BaseURL: "https://identity.localhost"}
			require.Equal(t, provider == "docker-local", cfg.LocalPasskeyOnly())
		})
	}
	s, _ := newPasskeyLoginServer(t)
	s.Cfg.DeployProvider = "docker-local"
	issuer := &magiclink.Issuer{Cfg: s.Cfg, Store: s.Store}
	_, err := issuer.Issue(context.Background(), magiclink.IssueInput{Email: "local@example.test", Bootstrap: true})
	require.ErrorContains(t, err, "passkeys only")
	// No forwarded header, browser origin or proposed hostname affects the mode.
	s.Cfg.DeployProvider = "hosted"
	w := bootstrapRegister(t, s, "forged", false, map[string]string{"provider": "docker-local"})
	require.NotEqual(t, 200, w.Code)
}

func TestBootstrapCompetingLocalPasskeysCreateOnlyOneOwner(t *testing.T) {
	first, second, e := bootstrapServers(t, "docker-local")
	tokenA, tokenB := beginBootstrap(t, first, false), beginBootstrap(t, second, false)
	a, b := newHTTPSoftwareAuthenticator(t), newHTTPSoftwareAuthenticator(t)
	ca := decodeBegin(t, bootstrapRegister(t, first, tokenA, false, map[string]string{}))
	cb := decodeBegin(t, bootstrapRegister(t, second, tokenB, false, map[string]string{}))
	bodyA := WebAuthnRegisterFinishRequest{ChallengeId: ca.ChallengeId, Credential: a.create(ca.CreationOptions.Response.Challenge.String())}
	bodyB := WebAuthnRegisterFinishRequest{ChallengeId: cb.ChallengeId, Credential: b.create(cb.CreationOptions.Response.Challenge.String())}
	results := make(chan int, 2)
	start := make(chan struct{})
	go func() { <-start; results <- bootstrapRegister(t, first, tokenA, true, bodyA).Code }()
	go func() { <-start; results <- bootstrapRegister(t, second, tokenB, true, bodyB).Code }()
	close(start)
	codes := []int{<-results, <-results}
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusConflict}, codes)
	require.Equal(t, 1, e.users)
}

func TestBootstrapOrganizationFailureDoesNotSealOrIssueSessionAndResumesAcrossReplica(t *testing.T) {
	first, second, e := bootstrapServers(t, "docker-local")
	token := beginBootstrap(t, first, false)
	begin := bootstrapRegister(t, first, token, false, map[string]string{})
	require.Equal(t, 200, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	e.fail = "configureSelfAccount"
	failed := bootstrapRegister(t, second, token, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String())})
	require.NotEqual(t, 200, failed.Code)
	require.Empty(t, failed.Result().Cookies())
	require.Empty(t, e.settings["bootstrappedAt"])
	require.Empty(t, e.organization)
	require.Equal(t, 1, e.users)
	e.fail = ""
	resumed := bootstrapRegister(t, first, token, true, map[string]string{})
	require.Equal(t, 200, resumed.Code, resumed.Body.String())
	require.Equal(t, 1, e.users)
	require.Equal(t, "Example Organization", e.organization)
	require.Equal(t, e.user["id"], e.organizationOwner)
	require.NotEmpty(t, e.settings["bootstrappedAt"])
	require.NotEmpty(t, resumed.Result().Cookies())
}
