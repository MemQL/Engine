package http

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/refresh"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// session_limit_db_test.go -- a registered client's session limit, held by
// the real issuer: two identity servers, each with its own pool and engine,
// over one database, as two identity processes share it, signing one person
// in through the token endpoint.

const limitRedirectURI = "https://board.example.test/cb"

type limitFixture struct {
	client  string
	person  string
	servers []*Server
	db      *bun.DB
}

// limitReplica is one identity process's store: its own pool and engine, and
// the direct handle the limit's gate locks on.
func limitReplica(t *testing.T) (*identity.Store, *bun.DB) {
	t.Helper()
	dsn := dbtest.DSN()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	ping, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ping); err != nil {
		_ = db.Close()
		dbtest.Unreachable(t, "the session limit", dsn, err)
		return nil, nil
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatal(err)
	}
	engine, err := memqlengine.New(db)
	if err != nil {
		t.Fatal(err)
	}
	engine.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	if err := engine.Init(concept.DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	gates, err := database.NewGatePool(dbtest.DSN(), 0)
	if err != nil {
		t.Fatalf("the pool of the write gates: %v", err)
	}
	t.Cleanup(func() { _ = gates.Close() })
	return &identity.Store{Engine: engine, Logger: engine.Logger, DirectDB: func() *sql.DB { return db.DB }, GateDB: func() *sql.DB { return gates }}, db
}

// newLimitFixture registers one client allowing limit live sessions to each
// person, on two identity servers that share a signing key, and one person.
func newLimitFixture(t *testing.T, limit int) *limitFixture {
	t.Helper()
	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := km.Load(); err != nil {
		t.Fatal(err)
	}
	f := &limitFixture{client: "board-" + id.NewShortId()}
	cfg := identity.Config{
		Enabled:         true,
		BaseURL:         "https://identity.test",
		JWTAudience:     "memql",
		KeyDir:          dir,
		AccessTokenTTL:  identity.DefaultAccessTokenTTLSeconds * time.Second,
		RefreshTokenTTL: identity.DefaultRefreshTokenTTLSeconds * time.Second,
		RegisteredClients: []identity.RegisteredClient{
			{ClientId: f.client, RedirectURIs: []string{limitRedirectURI}, MaxActiveSessions: limit},
		},
	}
	iss, err := identity.NewJWTIssuer(km, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		store, db := limitReplica(t)
		if store == nil {
			return nil
		}
		f.db = db
		f.servers = append(f.servers, &Server{
			Cfg:         cfg,
			Store:       store,
			Issuer:      iss,
			Rotator:     &refresh.Rotator{Cfg: cfg, Store: store, Issuer: iss},
			DeviceCodes: &devicecode.Store{Engine: store.Engine},
		})
	}

	f.person = "v1:identity:user:" + id.NewShortId()
	write := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	if err := authtest.FromBefore(func() error {
		return f.servers[0].Store.CreateUserOnFirstLogin(write, f.person, "Limit",
			"limit-"+id.NewShortId()+"@example.test", "writer", false, identity.UserProfileSeed{})
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = f.db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:user' AND id=?`, f.person)
		_, _ = f.db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND payload->>'subject' IN (?, ?)`,
			f.person, memqlengine.BareShortId(f.person))
		_, _ = f.db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept IN ('v1:identity:authCode', 'v1:identity:deviceCode') AND payload->>'clientId'=?`, f.client)
	})
	return f
}

// code mints an authorization code for the person, as /authorize does after a
// sign-in, and returns it with its PKCE verifier.
func (f *limitFixture) code(t *testing.T) (code, verifier string) {
	t.Helper()
	code = "code-" + id.NewShortId() + id.NewShortId()
	verifier = "verifier-" + id.NewShortId() + id.NewShortId() + id.NewShortId() + id.NewShortId()
	codeId, err := identity.NewRandomId("")
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339Nano)
	if err := f.servers[0].Store.CreateAuthCode(identity.ContextWithSystemActor(context.Background()), codeId, hashCode(code),
		f.client, limitRedirectURI, "state", s256Challenge(verifier), "S256", f.person, "", "", expires); err != nil {
		t.Fatal(err)
	}
	return code, verifier
}

// postMountedToken posts a form to s's token endpoint as a node serves it:
// through the routes s mounts, with the actor those routes give a caller who
// is still signing in.
func postMountedToken(t *testing.T, s *Server, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	s.Mount(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(rec, req)
	return rec
}

// redeem exchanges a code at s's token endpoint.
func (f *limitFixture) redeem(t *testing.T, s *Server, code, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	return postMountedToken(t, s, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {f.client},
		"redirect_uri": {limitRedirectURI}, "code_verifier": {verifier},
	})
}

// signIn redeems a fresh code at s and requires a session.
func (f *limitFixture) signIn(t *testing.T, s *Server) tokenResponse {
	t.Helper()
	code, verifier := f.code(t)
	rec := f.redeem(t, s, code, verifier)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body.String())
	}
	var resp tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// requireRefusedAtTheLimit checks one refused sign-in: the limit's answer,
// and no credentials of any kind.
func requireRefusedAtTheLimit(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Errorf("refusal body %q: %v", rec.Body.String(), err)
		return
	}
	if rec.Code != http.StatusBadRequest || body["error"] != "access_denied" {
		t.Errorf("a sign-in at the limit answered %d %s, want 400 access_denied", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Set-Cookie") != "" || strings.Contains(rec.Body.String(), "token\":\"") {
		t.Errorf("a refused sign-in handed out credentials: %v %s", rec.Header(), rec.Body.String())
	}
}

// tokenSid reads the session id an access token carries.
func tokenSid(t *testing.T, jwt string) string {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sid string `json:"sid"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Sid == "" {
		t.Fatalf("the access token carries no sid: %s", payload)
	}
	return claims.Sid
}

// ONE SLOT LEFT, TWO IDENTITY SERVERS, ONE SESSION. With one slot left,
// sign-ins racing through two server processes create exactly one session;
// every other one is refused and gets no credentials.
func TestSignInsRacingForTheLastSlotThroughTwoServersGetOneSession(t *testing.T) {
	f := newLimitFixture(t, 2)
	if f == nil {
		return
	}
	f.signIn(t, f.servers[0])

	const racers = 6
	type attempt struct{ code, verifier string }
	attempts := make([]attempt, racers)
	for i := range attempts {
		attempts[i].code, attempts[i].verifier = f.code(t)
	}
	start := make(chan struct{})
	recs := make([]*httptest.ResponseRecorder, racers)
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			recs[i] = f.redeem(t, f.servers[i%2], attempts[i].code, attempts[i].verifier)
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for _, rec := range recs {
		if rec.Code == http.StatusOK {
			won++
			continue
		}
		requireRefusedAtTheLimit(t, rec)
	}
	if won != 1 {
		t.Fatalf("%d sign-ins took the last slot, want exactly 1", won)
	}
}

// A REFRESH AT THE LIMIT KEEPS ITS SESSION. The same session continuing is
// not a new sign-in: on either server it keeps its id, takes no second slot
// and frees none, so the next sign-in is still refused.
func TestARefreshAtTheLimitKeepsItsSessionAndItsSlot(t *testing.T) {
	f := newLimitFixture(t, 1)
	if f == nil {
		return
	}
	first := f.signIn(t, f.servers[0])

	rec := postMountedToken(t, f.servers[1], url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {f.client},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("a refresh at the limit: %d %s", rec.Code, rec.Body.String())
	}
	var refreshed tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	if before, after := memqlengine.BareShortId(tokenSid(t, first.AccessToken)), memqlengine.BareShortId(tokenSid(t, refreshed.AccessToken)); before != after {
		t.Fatalf("the refresh moved the session from %q to %q", before, after)
	}

	code, verifier := f.code(t)
	requireRefusedAtTheLimit(t, f.redeem(t, f.servers[1], code, verifier))
}

// THE DEVICE GRANT KEEPS THE SAME LIMIT. A session a device sign-in issues to
// the client takes a slot like any other, so at the limit the device is
// refused too, after its person approved it.
func TestTheDeviceGrantIsRefusedAtTheLimit(t *testing.T) {
	authtest.EverybodyStandsAt(t, auth.PlaceMember)
	f := newLimitFixture(t, 1)
	if f == nil {
		return
	}
	f.signIn(t, f.servers[0])

	s := f.servers[1]
	plain := "device-" + id.NewShortId() + id.NewShortId()
	codeId, err := devicecode.NewId()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeviceCodes.Create(identity.ContextWithSystemActor(context.Background()), devicecode.CreateInput{
		Id:             codeId,
		ClientId:       f.client,
		DeviceCodeHash: devicecode.HashDeviceCode(plain),
		UserCodeHash:   devicecode.HashDeviceCode("user-" + plain),
		ExpiresAt:      time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeviceCodes.Approve(auth.ContextWithUserActor(context.Background(), f.person), codeId); err != nil {
		t.Fatal(err)
	}

	requireRefusedAtTheLimit(t, postMountedToken(t, s, url.Values{
		"grant_type": {DeviceGrantType}, "device_code": {plain}, "client_id": {f.client},
	}))
}
