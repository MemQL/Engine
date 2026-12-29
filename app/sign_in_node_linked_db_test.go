package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/sdk/go/client"
)

// heardFromOthers keeps the events that reached a node from the others.
type heardFromOthers struct {
	mu     sync.Mutex
	events []events.Event
}

func (h *heardFromOthers) listen(a *App) {
	a.eventBus.Subscribe("#", func(event events.Event) {
		if event.IsRemote() {
			h.mu.Lock()
			h.events = append(h.events, event)
			h.mu.Unlock()
		}
	})
}

func (h *heardFromOthers) all() []events.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.events)
}

func (h *heardFromOthers) has(topic string) bool {
	return slices.ContainsFunc(h.all(), func(event events.Event) bool { return event.Topic == topic })
}

// THE SIGN-IN NODE SAYS WHERE IT IS, AND THE API NODE LINKS ITSELF WITH IT. Then each hears
// of the other what it needs and no more. The API node hears of a new person, and of no
// sign-in, link or credential. The sign-in node hears that an answer it keeps is out of
// date and that a role changed, and of nothing else that happens on the API node.
func TestTheSignInNodeIsLinkedWithTheAPINode(t *testing.T) {
	bothWays(t, theSignInNodeIsLinkedWithTheAPINode)
}

func theSignInNodeIsLinkedWithTheAPINode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	nodesGetTokens(t)
	var bySignIn, byAPI heardFromOthers
	instance := startFreshInstance(t, ctx, "the sign-in node is linked", func(a *App) {
		a.nodeIdentity.Address = nodePort(t, a)
		if a.nodeType == node.NodeTypeIdentity {
			bySignIn.listen(a)
		} else {
			byAPI.listen(a)
		}
	})
	for name, of := range map[string]*App{"fresh-bff": instance.signIn, "fresh-identity": instance.api} {
		require.Eventually(t, func() bool {
			return slices.ContainsFunc(bridgeOf(t, of).MeshReport().Links, func(link node.MeshLink) bool { return link.Node == name })
		}, 40*time.Second, 50*time.Millisecond, "nobody linked %s", name)
	}

	passkey, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	tokens := passkeySignIn(t, ctx, instance.signInHTTP, passkey, string(handle), "linked")
	owner, err := client.Connect(ctx, client.ConnectConfig{Endpoint: instance.apiStream, Token: tokens.AccessToken, Logger: instance.api.Logger})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	person, personsHandle := bringIn(t, ctx, owner, instance.signInHTTP, client.CreateUserArgs{UserId: "linked-person", DisplayName: "A Person", PrimaryEmail: "person@example.test", Role: "writer"})
	theirs := passkeySignIn(t, ctx, instance.signInHTTP, person, personsHandle, "linked-person")

	// The sign-in node's kept answer about the organization, before the owner renames it on
	// the API node.
	name := func() string {
		result, err := instance.signIn.engine.Execute(identity.ContextWithSystemActor(ctx), `query clientAccountById(accountId: "self")`)
		require.NoError(t, err)
		require.Len(t, result.Bundle.Nodes, 1)
		return result.Bundle.Nodes[0].GetPayload().GetFields()["name"].GetStringValue()
	}
	// What the claim itself set off is through once the answer has stayed for a moment.
	require.Equal(t, "Example Organization", name())
	time.Sleep(time.Second)
	require.Equal(t, "Example Organization", name())
	queries := client.NewQueryClient(owner.Dispatcher())
	_, err = queries.UpdateClientAccount(ctx, client.UpdateClientAccountArgs{AccountId: "self", Name: "Renamed Organization"})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return name() == "Renamed Organization" }, 10*time.Second, 50*time.Millisecond, "the sign-in node answers with the name from before")
	if auth.PlacesDecide() {
		// Nobody makes a role there. The instance itself does.
		for _, call := range []string{
			rendered("mutation", "createRole", map[string]any{"slug": "linked", "name": "Linked", "rank": 150}),
			rendered("mutation", "createCapability", map[string]any{"roleSlug": "linked", "verb": "read", "resourceType": "data"}),
		} {
			_, err = instance.api.engine.Execute(auth.ContextWithInternalOrigin(identity.ContextWithSystemActor(ctx)), call)
			require.NoError(t, err, call)
		}
	} else {
		made, err := queries.RoleCreate(ctx, client.RoleCreateArgs{Slug: "linked", Name: "Linked", Rank: 150, Grants: []map[string]any{{"verb": "read", "resource": "data"}}})
		require.NoError(t, err)
		require.Len(t, made.Rows(), 1)
	}
	for _, topic := range []string{"graph.node.created.v1:rbac:role", "graph.node.created.v1:rbac:capability"} {
		require.Eventually(t, func() bool { return bySignIn.has(topic) }, 10*time.Second, 50*time.Millisecond, "the sign-in node did not hear %s", topic)
	}

	// The person came in on the API node, and the owner on the sign-in node.
	require.Eventually(t, func() bool { return byAPI.has("graph.node.created.v1:identity:user") }, 10*time.Second, 50*time.Millisecond)
	for _, event := range bySignIn.all() {
		require.True(t, strings.HasPrefix(event.Topic, "cache.invalidate.") || strings.HasPrefix(event.Topic, "graph.node.created.v1:rbac:") || strings.HasPrefix(event.Topic, "graph.node.updated.v1:rbac:"),
			"the sign-in node heard %s", event.Topic)
	}
	for _, event := range byAPI.all() {
		require.Equal(t, "fresh-identity", event.OriginNodeId)
		said, err := json.Marshal(event.Payload)
		require.NoError(t, err)
		if strings.HasPrefix(event.Topic, "cache.invalidate.") {
			require.JSONEq(t, `{"concept": "`+strings.TrimPrefix(event.Topic, "cache.invalidate.")+`"}`, string(said))
			continue
		}
		require.True(t, slices.ContainsFunc([]string{
			"v1:cluster:", "v1:rbac:role", "v1:rbac:capability", "v1:accounts:account",
			"v1:identity:user", "v1:identity:invitation", "v1:identity:group", "v1:identity:account", "v1:identity:auditEvent",
		}, func(kind string) bool { return strings.Contains(event.Topic, "."+kind) }), "the API node heard %s of the sign-in node", event.Topic)
		for _, secret := range []string{tokens.AccessToken, tokens.RefreshToken, theirs.AccessToken, theirs.RefreshToken, nodesBootstrapSecret} {
			require.NotContains(t, string(said), secret)
			require.NotContains(t, string(said), identity.HashSessionToken(secret))
		}
	}
}

func bridgeOf(t *testing.T, a *App) *node.EventBridge {
	t.Helper()
	for _, dependency := range a.Dependencies {
		if bridge, ok := dependency.(*node.EventBridge); ok {
			return bridge
		}
	}
	t.Fatal("the node has no event bridge")
	return nil
}
