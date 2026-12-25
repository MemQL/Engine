package testapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/app"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// The sign-in node's public origin, as a proxy in front of it serves it.
const signInOrigin = "https://identity.test"

// TestTheBoardJoinsTheEngineThroughTheSeamAlone starts the sign-in node, the
// API node and the board's own node on one new database, as three programs
// of an instance run, and shows the board:
//
//   - is told, on its own node, of a notice written on the API node, reads
//     it as the instance, and serves it to anyone;
//   - has its guard judge every write to a notice, on the named path and on
//     the direct one, and a write it refuses is never stored;
//   - takes a notice off the board when its status changes;
//   - keeps its signed-in route closed to a caller with no credential, on
//     both nodes, serves its public route on its own node alone, and is not
//     wired on the sign-in node at all;
//   - runs no engine API on its own node;
//   - stops cleanly, its node first.
func TestTheBoardJoinsTheEngineThroughTheSeamAlone(t *testing.T) {
	dsn := dbtest.EmptyDatabase(t, "the board's node beside the engine's")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	signingSeed := make([]byte, 32)
	_, err := rand.Read(signingSeed)
	require.NoError(t, err)
	meshSecret := make([]byte, 24)
	_, err = rand.Read(meshSecret)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":              "memql",
		"MEMQL_DATABASE_DSN":              dsn,
		"MEMQL_DEPLOY_PROVIDER":           "docker-local",
		"MEMQL_IDENTITY_ENABLED":          "true",
		"MEMQL_IDENTITY_BASE_URL":         signInOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(signingSeed),
		"MEMQL_IDENTITY_BRAND_NAME":       "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test",
		// The nodes mint their own mesh credential from the sign-in node,
		// which this test reaches over plain HTTP on the loopback.
		"MEMQL_NODE_BOOTSTRAP_TOKEN":              hex.EncodeToString(meshSecret),
		"MEMQL_IDENTITY_ALLOW_INSECURE_BOOTSTRAP": "1",
	} {
		t.Setenv(name, value)
	}

	// The node type comes from MEMQL_NODE_TYPE, because a test binary carries
	// no build tag.
	signInHTTP := loopbackAddress(t)
	nodeEnv(t, "identity", signInHTTP)
	signIn := startNode(t, ctx, "sign-in")

	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+signInHTTP)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", signInOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	apiHTTP := loopbackAddress(t)
	apiMesh := nodeEnv(t, "bff", apiHTTP)
	api := startNode(t, ctx, "API")

	boardHTTP := loopbackAddress(t)
	nodeEnv(t, boardNodeType, boardHTTP)
	t.Setenv("MEMQL_PARENT_ADDRESS", apiMesh)
	boardStream := loopbackAddress(t)
	t.Setenv("MEMQL_GRPC_ADDRESS", boardStream)
	boardNode := startNode(t, ctx, "board")
	require.Equal(t, boardNodeType, boardNode.Type())

	writer, err := memql.ContextAsInstance(ctx, "system:testapp-writer")
	require.NoError(t, err)
	post := func(id, title string) (string, error) {
		res, err := api.Engine().Execute(writer, fmt.Sprintf(`mutation postNotice(noticeId: %q, title: %q, body: "On the board.")`, id, title))
		if err != nil {
			return "", err
		}
		require.Len(t, res.Bundle.Nodes, 1)
		return res.Bundle.Nodes[0].GetId(), nil
	}

	// The board's node dials the API node as it starts. A change is told to
	// the nodes linked when it is written, so the test posts until one
	// arrives: from then on the two are linked.
	deadline := time.Now().Add(2 * time.Minute)
	for i := 0; !servedWithin(t, boardHTTP, mustPost(t, post, fmt.Sprintf("link-%d", i)), 2*time.Second); i++ {
		require.True(t, time.Now().Before(deadline), "the board's node was never told of a notice written on the API node")
	}

	// 1. A NOTICE WRITTEN ON THE API NODE IS SERVED BY THE BOARD'S NODE, to a
	// caller with no credential.
	water, err := post("water", "Water off on the third floor")
	require.NoError(t, err)
	n := eventuallyServed(t, boardHTTP, water)
	require.Equal(t, notice{Title: "Water off on the third floor", Body: "On the board."}, n)

	// 2. THE GUARD JUDGES EVERY WRITE, on the named path and the direct one,
	// and a write it refuses is not stored.
	_, err = post("untitled", " ")
	require.ErrorContains(t, err, "a notice needs a title")
	_, err = api.Engine().Execute(writer, `mutation setNoticeStatus(noticeId: "water", status: "pinned")`)
	require.ErrorContains(t, err, "a notice is posted or taken down")
	_, err = api.Engine().Execute(writer, fmt.Sprintf(`insert(%q, id=%q, payload={"status":"pinned"})`, noticeConcept, water))
	require.ErrorContains(t, err, "a notice is posted or taken down")
	rows, err := api.Engine().Execute(memql.ContextWithFreshRead(writer), `concept==`+noticeConcept+` && (title==" " || status=="pinned")`)
	require.NoError(t, err)
	require.Empty(t, rows.Bundle.GetNodes(), "a write the guard refused was stored")
	n = eventuallyServed(t, boardHTTP, water)
	require.Equal(t, "Water off on the third floor", n.Title, "a refused write reached the board")

	// 3. A NOTICE TAKEN DOWN LEAVES THE BOARD.
	_, err = api.Engine().Execute(writer, `mutation setNoticeStatus(noticeId: "water", status: "takenDown")`)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		status, _ := getNotice(t, boardHTTP, water)
		return status == http.StatusNotFound
	}, time.Minute, 200*time.Millisecond, "the board still serves a notice taken down")

	// 4. THE SIGNED-IN ROUTE IS CLOSED TO A CALLER WITH NO CREDENTIAL OR A
	// FORGED ONE, on both nodes; the public route is served on the board's
	// node alone.
	for _, address := range []string{apiHTTP, boardHTTP} {
		status, _ := send(t, http.MethodGet, "http://"+address+"/bulletin/me", "")
		require.Equal(t, http.StatusUnauthorized, status, "the signed-in route answered no credential on %s", address)
		status, _ = send(t, http.MethodGet, "http://"+address+"/bulletin/me", "Bearer forged.token.value")
		require.Equal(t, http.StatusUnauthorized, status, "the signed-in route answered a forged credential on %s", address)
	}
	status, _ := send(t, http.MethodGet, "http://"+apiHTTP+"/bulletin/notices/"+url.PathEscape(water), "")
	require.NotEqual(t, http.StatusOK, status, "the API node serves the board's public route")
	// The sign-in node runs no app's wiring: it checks no credential, so a
	// signed-in route there would answer anyone.
	status, _ = send(t, http.MethodGet, "http://"+signInHTTP+"/bulletin/me", "")
	require.Equal(t, http.StatusNotFound, status, "the sign-in node serves an app's route")

	// 5. THE BOARD'S NODE RUNS NO ENGINE API: nothing listens where the API
	// node serves its stream.
	_, err = net.DialTimeout("tcp", boardStream, time.Second)
	require.Error(t, err, "the board's node serves the engine's stream")

	// 6. IT STOPS CLEANLY, its node first, and its routes go with it.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	defer stopCancel()
	require.NoError(t, boardNode.Stop(stopCtx), "the board's node did not stop")
	_, err = net.DialTimeout("tcp", boardHTTP, time.Second)
	require.Error(t, err, "the board's node still serves once stopped")
	require.NoError(t, api.Stop(stopCtx), "the API node did not stop")
	require.NoError(t, signIn.Stop(stopCtx), "the sign-in node did not stop")
}

// nodeEnv points the next node at its own addresses, and returns its mesh
// address. Each node has an id of its own, as each pod has its own host
// name: the mesh tells nodes apart by it. It holds no master key: the settings
// of whoever runs the tests may hold one, and a node reads both when it starts.
func nodeEnv(t *testing.T, nodeType, httpAddress string) string {
	t.Helper()
	mesh := loopbackAddress(t)
	t.Setenv(secret.EnvMasterKey, "")
	t.Setenv(secret.EnvSecondMasterKey, "")
	t.Setenv("MEMQL_NODE_ID", nodeType+"-1")
	t.Setenv("MEMQL_NODE_TYPE", nodeType)
	t.Setenv("MEMQL_SERVER_ADDRESS", httpAddress)
	t.Setenv("MEMQL_GRPC_ADDRESS", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_SERVICE_ADDRESS", mesh)
	t.Setenv("MEMQL_NODE_ADDRESS", mesh)
	return mesh
}

// startNode starts the node the environment names, as a program would, and
// stops it when the test ends if the test has not. Its log is printed if the
// test fails.
func startNode(t *testing.T, ctx context.Context, name string) *app.Node {
	t.Helper()
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the %s node's log:\n%s", name, logs.tail(80))
		}
	})
	n, err := app.Start(ctx, logger)
	require.NoError(t, err, "the %s node did not start", name)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := n.Stop(stopCtx); err != nil {
			t.Errorf("the %s node did not stop: %v", name, err)
		}
	})
	require.NoError(t, n.SeedsDone(ctx), "the %s node did not seed its rows", name)
	return n
}

func mustPost(t *testing.T, post func(id, title string) (string, error), id string) string {
	t.Helper()
	stored, err := post(id, "Linked")
	require.NoError(t, err)
	return stored
}

// servedWithin reports whether the board's node serves the notice within the
// wait.
func servedWithin(t *testing.T, address, id string, wait time.Duration) bool {
	t.Helper()
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if status, _ := getNotice(t, address, id); status == http.StatusOK {
			return true
		}
	}
	return false
}

func getNotice(t *testing.T, address, id string) (int, []byte) {
	t.Helper()
	return send(t, http.MethodGet, "http://"+address+"/bulletin/notices/"+url.PathEscape(id), "")
}

// eventuallyServed waits for the board's node to serve the notice.
func eventuallyServed(t *testing.T, address, id string) notice {
	t.Helper()
	var n notice
	require.Eventually(t, func() bool {
		status, body := getNotice(t, address, id)
		return status == http.StatusOK && json.Unmarshal(body, &n) == nil
	}, time.Minute, 200*time.Millisecond, "the board's node never served %s", id)
	return n
}

func send(t *testing.T, method, target, authorization string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// loopbackAddress returns a free loopback address for one of a node's
// listeners.
func loopbackAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := l.Addr().String()
	require.NoError(t, l.Close())
	return address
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

// tail is the log's last lines.
func (b *lockedBuffer) tail(lines int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	all := strings.Split(strings.TrimRight(b.buf.String(), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}
