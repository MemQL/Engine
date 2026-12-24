package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/memql"
	nodev1 "github.com/MemQL/Engine/component/node/gen"
	"github.com/MemQL/Engine/component/server"
)

// routesOn is every route on a node's mux. net/http lists them nowhere, so they
// are read from the index it looks for conflicts in, which has them all: what the
// start-up recorded, and what the HTTP server, the concepts and the sign-in
// service mounted by themselves.
func routesOn(node *App) []string {
	routes := map[string]bool{}
	keep := func(patterns reflect.Value) {
		for i := range patterns.Len() {
			routes[patterns.Index(i).Elem().FieldByName("str").String()] = true
		}
	}
	index := reflect.ValueOf(node.mux).Elem().FieldByName("index")
	keep(index.FieldByName("multis"))
	for patterns := index.FieldByName("segments").MapRange(); patterns.Next(); {
		keep(patterns.Value())
	}
	return slices.Sorted(maps.Keys(routes))
}

// AN ASSISTANT'S TOKEN IS WORTH NOTHING AWAY FROM ITS DOOR.
//
// Both nodes are asked for everything they serve: as anybody asks, and then the
// same with a good token of an assistant, in each place where a node looks for a
// person's. The two answers have to be the same. What there is to ask for is read
// from the nodes, so a route, a stream method or an operation that is added later is
// asked for without anybody adding it here.
//
// A REQUEST DOES NOT FIND OUT ALL OF IT. Each route is asked with one body, with x for
// a wildcard, with GET and POST when its pattern names no method, and with the token
// in eight places. One that looks at something else first gives everybody the same
// answer here, and what listens at an address of its own is not asked. Whatever takes a
// token there is named by TestWhoeverTakesATokenIsNamed in component/identity, which
// reads the whole repository. A middleware that answers a path of its own has to say so
// (TestEveryMiddlewareRegistrationIsAccountedFor), and is asked for it here then. A
// node stops at a route that is mounted once it serves (requireUnsealedSurface), and
// TestRoutesRegisterThroughRecordingHelpers leaves no way round that.
//
// The assistant's person is the instance's owner, who may do the most. Everything is
// shown three of its tokens: an access token that a refresh gave, as nearly all are,
// the very first one, whose digest its session keeps, and its refresh token. After
// all this the access token still opens the door, and the refresh token still gets it
// new ones. So nothing was refused for being ended, and nothing ended it.
func TestAnAssistantTokenIsWorthNothingAwayFromItsDoor(t *testing.T) {
	serveNoticeboard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	streams := map[*App]*grpc.Server{}
	instance := startFreshInstance(t, ctx, "an assistant's token shown to everything there is", func(a *App) {
		a.grpcServer.RegisterService(func(s *grpc.Server) { streams[a] = s })
	})
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	passkey, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	own := passkeySignIn(t, ctx, instance.signInHTTP, passkey, string(handle), "own").AccessToken
	owner := &person{handle: string(handle), passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}, outside: world}
	assistant := owner.connects(t, helperDoor)
	tokens := map[string]string{"first access token": assistant.AccessToken}
	assistant.gets(t, assistant.refreshing())
	assistant.requireLetIn(t)
	tokens["access token"], tokens["refresh token"] = assistant.AccessToken, assistant.RefreshToken

	// ask sends one request and returns the answer without what differs between
	// two that say the same. Each request is another client's, or a limit on how
	// often one may ask would answer instead of the node.
	const call = `"query":"query noticesForMe()"`
	same := regexp.MustCompile(`ERR-[0-9a-f]{32}|"activeStreams":\d+`)
	clients := 0
	ask := func(route, host, token string, carry func(*http.Request, string)) answered {
		t.Helper()
		method, path, _ := strings.Cut(route, " ")
		body := ""
		if method == http.MethodPost {
			body = "{" + call + "}"
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+host+path, strings.NewReader(body))
		require.NoError(t, err)
		clients++
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("10.%d.%d.%d", clients>>16, clients>>8&255, clients&255))
		req.Header.Set("Content-Type", "application/json")
		if slices.Contains(server.MemqlWebsocketPaths(), path) {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Version", "13")
			req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(make([]byte, 16)))
		}
		if carry != nil {
			carry(req, token)
		}
		resp, err := world.RoundTrip(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		for _, cookie := range resp.Cookies() {
			require.True(t, cookie.Value == "", "%s on %s sets the cookie %s", route, host, cookie.Name)
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return answered{status: resp.StatusCode} // the body is the open socket
		}
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return answered{status: resp.StatusCode, body: same.ReplaceAll(answer, nil)}
	}

	// Beside the places where a person's access token may be (carriers), the
	// sign-in node looks for a token in two cookies of its own and in the body.
	places := slices.Clone(carriers)
	for _, cookie := range []string{"memql_admin", "memql_refresh"} {
		places = append(places, carrier{cookie + " cookie", func(r *http.Request, token string) {
			r.AddCookie(&http.Cookie{Name: cookie, Value: token})
		}})
	}
	places = append(places, carrier{"body", func(r *http.Request, token string) {
		// The gateway refuses a body with a field that is not its own, whatever it says.
		if r.Method == http.MethodPost && !strings.HasSuffix(r.URL.Path, memqlgrpc.GatewayPath) {
			body := "{" + call + `,"refresh_token":"` + token + `"}`
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		}
	}})

	// kept is what the instance has of sign-ins, and what its two trails say of
	// somebody. Two refusals are written there on purpose, and are left out: of an
	// access token where a person's is wanted, and of the refresh token where a
	// browser's is.
	kept := func() map[string]int {
		t.Helper()
		rows := signInRows(t, ctx, instance)
		delete(rows, "v1:identity:authActivity")
		var entries []string
		require.NoError(t, instance.signIn.BunDB().NewRaw(`SELECT concat_ws(' ', payload->>'action', payload->>'failureReason') FROM "MemoryNodes"
			WHERE concept IN ('v1:identity:auditEvent', 'v1:identity:authActivity') AND payload->>'actorUserId' <> ''`).Scan(ctx, &entries))
		for _, entry := range entries {
			rows[entry]++
		}
		delete(rows, "assistant_token_refused caller_class_assistant")
		delete(rows, "session_refresh_blocked not_a_browser_session")
		return rows
	}
	before := kept()
	wildcard := regexp.MustCompile(`\{[^}]+\}`)
	for _, node := range []struct {
		name, host string
		app        *App
		// tells are some of the routes where the token is told that a person's is
		// wanted: it was read there, and it is a good one.
		tells []string
	}{
		{"the sign-in node", "identity.test", instance.signIn, []string{"GET /auth/standing", "POST /auth/badge/grant", "POST /auth/webauthn/register/begin"}},
		{"the API node", "api.test", instance.api, []string{"GET /memql/ws", "POST /memql/query", "GET /noticeboard", "GET /nobody/serves/this"}},
	} {
		served := routesOn(node.app)
		require.Subset(t, served, node.app.registeredRoutes, "%s has routes on its mux that were not found", node.name)
		var routes []string
		for _, pattern := range slices.Concat(served, node.app.middlewareRoutes, []string{"GET /nobody/serves/this"}) {
			method, host, path := splitPattern(pattern)
			require.Empty(t, host, "%s is on a host of its own, and is not asked for there", pattern)
			if strings.HasSuffix(path, "/") {
				path += "x" // it answers for everything below
			}
			path = wildcard.ReplaceAllString(strings.TrimSuffix(path, "{$}"), "x")
			// The gateway takes every path that ends in its own.
			routes = append(routes, http.MethodPost+" "+path+memqlgrpc.GatewayPath)
			if method != "" {
				routes = append(routes, method+" "+path)
			} else {
				routes = append(routes, http.MethodGet+" "+path, http.MethodPost+" "+path)
			}
		}
		slices.Sort(routes)

		told := map[string]bool{}
		for _, route := range slices.Compact(routes) {
			anybody := ask(route, node.host, "", nil)
			if string(ask(route, node.host, "", nil).body) != string(anybody.body) {
				// It is never twice the same, so its status is what tells.
				require.Equal(t, "GET /metrics", route, "it answers the same request in two ways, so there is nothing to compare")
				anybody.body = nil
			}
			for _, place := range places {
				for what, token := range tokens {
					got := ask(route, node.host, token, place.carry)
					says := fmt.Sprintf("%s, %s with the %s in its %s: %d %s", node.name, route, what, place.name, got.status, got.body)
					if route == "POST /mcp" && what != "refresh token" && place.name == "authorization header" {
						require.Equal(t, http.StatusOK, got.status, says) // the door
						continue
					}
					require.Equal(t, anybody.status, got.status, says)
					if anybody.body == nil || string(got.body) == string(anybody.body) {
						continue
					}
					// The one thing it is told and nobody else is.
					require.Equal(t, strings.Replace(string(anybody.body), `"unauthenticated"`, `"caller_class_rejected"`, 1), string(got.body), says)
					told[route] = true
				}
			}
		}
		require.Subset(t, slices.Collect(maps.Keys(told)), node.tells, node.name)
		require.Equal(t, before, kept(), "%s kept something of what it was asked", node.name)

		// Where it was told so, the person's own token is taken.
		for route := range told {
			require.NotEqual(t, http.StatusUnauthorized, ask(route, node.host, own, carryInHeader).status, "%s, %s", node.name, route)
		}
		before = kept()
	}

	// THE STREAMS ON THE NETWORK. Inside the API node there is one line on which
	// the token opens a stream, for what the door runs. It has no address.
	refused := func(address, method string) {
		t.Helper()
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		defer conn.Close()
		for _, what := range []string{"no token", "access token", "first access token", "refresh token"} {
			token := tokens[what]
			// One that is let in waits here instead of being told why not.
			ctx, cancel := context.WithTimeout(ctx, patient)
			defer cancel()
			if token != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
			}
			stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method)
			require.NoError(t, err)
			err = stream.RecvMsg(&emptypb.Empty{})
			require.Equal(t, codes.Unauthenticated, status.Code(err), "%s at %s with %s: %v", method, address, what, err)
		}
	}
	require.Len(t, streams, 2)
	for node, serves := range streams {
		for service, info := range serves.GetServiceInfo() {
			for _, method := range info.Methods {
				refused(node.grpcServer.Address(), "/"+service+"/"+method.Name)
			}
		}
	}
	// The channel between nodes, which the API node serves. It started last.
	refused(os.Getenv("MEMQL_NODE_SERVICE_ADDRESS"), nodev1.NodeService_Stream_FullMethodName)

	// THE OPERATIONS AT THE DOOR ITSELF. The app hands on every one it is asked
	// for, and the person may have most of them run. The door runs the one that the
	// app named when the node started.
	var operations []string
	instance.api.engine.Functions().Range(func(name string, fn *memql.Function) bool {
		operations = append(operations, name, fn.Name)
		return true
	})
	require.Subset(t, operations, []string{"noticesForMe", "revokeUserSession", "roleCreate"})
	says := read[saysNoticeboard](t, world.post(t, helperDoor, "Bearer "+assistant.AccessToken, asksNoticeboard{operations}))
	for _, operation := range operations {
		if operation != "noticesForMe" {
			require.Contains(t, says.Refused[operation], "the app did not name the operation")
		}
	}
	require.Equal(t, []string{"noticesForMe"}, slices.Collect(maps.Keys(says.Ran)))

	assistant.requireLetIn(t)
	assistant.gets(t, assistant.refreshing())
}
