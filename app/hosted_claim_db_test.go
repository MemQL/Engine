package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/stretchr/testify/require"
)

// Only a loopback listener ever receives the claim in this test. The server
// requires TLS, authentication and the operator's exact envelope addresses.
func claimMailbox(t *testing.T) <-chan string {
	t.Helper()
	test := httptest.NewTLSServer(http.NotFoundHandler())
	defer test.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: test.Certificate().Raw}), 0600))
	server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: test.TLS.Certificates})
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_ADDR", server.Addr().String())
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_CA_FILE", ca)
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_USERNAME", "mailer")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_PASSWORD", rand.Text())
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "sender@example.test")
	out := make(chan string, 5)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			tp := textproto.NewConn(conn)
			_ = tp.PrintfLine("220 local")
			authed, mailed, recipient := false, false, false
			for {
				line, err := tp.ReadLine()
				if err != nil {
					break
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					_ = tp.PrintfLine("250-local\r\n250 AUTH PLAIN")
				case strings.HasPrefix(line, "AUTH PLAIN "):
					authed = true
					_ = tp.PrintfLine("235 accepted")
				case authed && line == "MAIL FROM:<sender@example.test>":
					mailed = true
					_ = tp.PrintfLine("250 OK")
				case mailed && strings.EqualFold(line, "RCPT TO:<owner@example.test>"):
					recipient = true
					_ = tp.PrintfLine("250 OK")
				case recipient && line == "DATA":
					_ = tp.PrintfLine("354 send")
					message, err := tp.ReadDotBytes()
					if err == nil {
						out <- string(message)
					}
					_ = tp.PrintfLine("250 OK")
				case line == "QUIT":
					_ = tp.PrintfLine("221 bye")
				default:
					_ = tp.PrintfLine("550 refused")
				}
			}
			_ = tp.Close()
		}
	}()
	return out
}

// hostedInstance sets a new hosted instance's environment, on a database of its
// own, and returns what its claim mailbox receives.
func hostedInstance(t *testing.T, purpose string) <-chan string {
	t.Helper()
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME": "memql", "MEMQL_DATABASE_DSN": dbtest.EmptyDatabase(t, purpose),
		"MEMQL_DEPLOY_PROVIDER": "kubernetes", "MEMQL_IDENTITY_ENABLED": "true",
		"MEMQL_IDENTITY_BASE_URL": nodesIdentityOrigin, "MEMQL_IDENTITY_BRAND_NAME": "Example Organization",
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test", "MEMQL_IDENTITY_BOOTSTRAP_OWNER_EMAIL": "owner@example.test",
		"MEMQL_IDENTITY_BOOTSTRAP_OWNER_FIRST_NAME": "Instance", "MEMQL_IDENTITY_BOOTSTRAP_OWNER_LAST_NAME": "Owner",
		"MEMQL_IDENTITY_BOOTSTRAP_REGISTRATION_MODE": "invite_only", "MEMQL_IDENTITY_BOOTSTRAP_CLAIM_REVISION": "1",
		"MEMQL_IDENTITY_REGISTERED_CLIENTS": `[{"clientId":"example-client","redirectURIs":["` + nodesRedirectURI + `"]}]`,
	} {
		t.Setenv(name, value)
	}
	return claimMailbox(t)
}

// claimCode is the one-time code of the next message the claim mailbox receives.
func claimCode(t *testing.T, mail <-chan string) string {
	t.Helper()
	select {
	case message := <-mail:
		require.False(t, strings.Contains(message, "?ml="))
		for _, line := range strings.Split(message, "\n") {
			if code, ok := strings.CutPrefix(line, "Code: "); ok && len(strings.TrimSpace(code)) == 43 {
				return strings.TrimSpace(code)
			}
		}
		t.Fatal("missing one-time code")
	case <-time.After(time.Second):
		t.Fatal("no bootstrap message reached the loopback server")
	}
	return ""
}

func TestHostedOwnerRequiresTheProvisionedMailboxAndAPasskey(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	mail := hostedInstance(t, "hosted first owner")
	// Whoever installs an instance may write its owner's address with capitals.
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_OWNER_EMAIL", "Owner@Example.test")
	nextCode := func() string { return claimCode(t, mail) }
	restart := func(t *testing.T) {
		nodeEnv(t, "identity", loopbackAddress(t))
		startNode(t, ctx, "hosted restart", buildSignInNode)
	}
	t.Run("initial delivery", restart)
	first := nextCode()
	t.Run("no duplicate on restart", restart)
	require.Empty(t, len(mail))
	t.Run("no change of mailbox", func(t *testing.T) {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_OWNER_EMAIL", "other@example.test")
		restart(t)
	})
	require.Empty(t, len(mail))
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_CLAIM_REVISION", "2")
	addr := loopbackAddress(t)
	nodeEnv(t, "identity", addr)
	node, logs := startNodeLogging(t, ctx, "hosted sign-in", buildSignInNode)
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+addr)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api := startNode(t, ctx, "API", buildAPINode)
	for _, n := range []*App{node, api} {
		require.NoError(t, n.engine.ReloadCapabilityCatalog(ctx))
	}
	waitForStartupRow(t, ctx, node.BunDB(), "v1:accounts:account", "self")
	store := &identity.Store{Engine: node.engine, Logger: node.Logger}
	owner := func(want bool) {
		has, err := store.HasOwnerUser(ctx)
		require.NoError(t, err)
		require.Equal(t, want, has)
	}
	status, _ := postToNode(t, addr, "/setup", "", map[string]string{"ownerEmail": "other@example.test"})
	require.Equal(t, http.StatusNotFound, status)
	owner(false)
	code := nextCode()
	claim := func(value string) (int, []byte) {
		return postToNode(t, addr, "/setup/claim", "", map[string]string{"code": value})
	}
	status, _ = claim(first)
	require.Equal(t, http.StatusForbidden, status)
	status, _ = claim(rand.Text())
	require.Equal(t, http.StatusForbidden, status)
	status, _ = postToNode(t, addr, "/setup/claim", "", map[string]string{"code": code, "email": "other@example.test"})
	require.NotEqual(t, http.StatusOK, status)
	type answer struct {
		status int
		body   []byte
		err    error
	}
	request, err := json.Marshal(map[string]string{"code": code})
	require.NoError(t, err)
	results := make(chan answer, 2)
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/setup/claim", bytes.NewReader(request))
		require.NoError(t, err)
		asBehindTheProxy(req)
		req.Header.Set("Content-Type", "application/json")
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				results <- answer{err: err}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			results <- answer{resp.StatusCode, body, err}
		}()
	}
	winner, loser := <-results, <-results
	require.NoError(t, winner.err)
	require.NoError(t, loser.err)
	if winner.status != http.StatusOK {
		winner, loser = loser, winner
	}
	require.Equal(t, http.StatusOK, winner.status)
	require.Equal(t, http.StatusForbidden, loser.status)
	var setup identityhttp.SetupResponse
	require.NoError(t, json.Unmarshal(winner.body, &setup))
	require.True(t, setup.BootstrapToken != "")
	owner(false)
	status, _ = claim(code)
	require.NotEqual(t, http.StatusOK, status)
	passkey, handle := completeOwnerPasskey(t, addr, setup.BootstrapToken)
	owner(true)
	them, err := store.LookupUserByEmail(ctx, "owner@example.test") // as for a sign-in letter
	require.NoError(t, err)
	require.NotNil(t, them, "a sign-in letter finds the owner")
	require.Equal(t, personKind+":"+string(handle), them.ID)
	status, _ = claim(code)
	require.NotEqual(t, http.StatusOK, status)
	passkeySignIn(t, ctx, addr, passkey, string(handle), "owner")
	_, named := namesItself(t, addr)
	require.False(t, named, "an instance that accepts no assistant announces nothing for one")
	page := func(path string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
		require.NoError(t, err)
		asBehindTheProxy(req)
		status, body := sendToNode(t, req)
		return status, string(body)
	}
	// A tool on the person's own computer has its page here as well. The settings give
	// this one no name, so it goes by its id.
	status, asks := page(toolAsks("example-client"))
	require.Equal(t, http.StatusOK, status, asks)
	require.Contains(t, asks, "<bdi>example-client</bdi> on this computer wants to sign in as you.")
	status, _ = page("/connections")
	require.Equal(t, http.StatusNotFound, status, "there is no assistant whose connection a person could end")
	for _, theirs := range []string{"/passkeys", "/recover"} {
		status, _ = page(theirs)
		require.Equal(t, http.StatusOK, status, "%s is there all the same", theirs)
	}
	t.Run("no reissue after claim", func(t *testing.T) {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_CLAIM_REVISION", "3")
		restart(t)
	})
	require.Empty(t, len(mail))
	require.True(t, len(logs.linesWith(code)) == 0 && len(logs.linesWith(setup.BootstrapToken)) == 0)
}
