package app

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/sdk/go/client"
)

// WHERE IT STANDS IS TOLD TO AN OWNER ALONE, on the two routes a client has: the
// answer names every credential the instance holds. Nobody else is told so much
// as the state. The declaration asks for a right that only the owner's role has,
// and what answers asks for the role once more, so that a role somebody has made
// and given that right is told nothing either. And an owner whose session is in a
// client account is there as one of its people.
func TestTheOwnerAloneReadsWhereItStands(t *testing.T) {
	n := startRuleNode(t)
	ctx := context.Background()
	made, _ := decided(t, n.owner.overTheStream(t, `builtin roleCreate(slug: "keeper", name: "Keeper", rank: 60, `+
		`grants: [{verb: "read", resource: "data"}, {verb: "read", resource: "app:cluster/master-key"}])`))
	require.True(t, made)
	require.NoError(t, n.app.engine.ReloadCapabilityCatalog(ctx))
	keeper := n.someone(t, "keeper")
	require.True(t, keeper.may(t, "read", "app:cluster/master-key"))

	// An instance on which a replacement is over, with one secret that was sealed
	// again.
	t.Setenv(secret.EnvMasterKey, madeUpKey(t))
	t.Setenv(secret.EnvSecondMasterKey, madeUpKey(t))
	keys, err := secret.NewReplacement()
	require.NoError(t, err)
	const kind, name = "v1:platform:globalSecret", "A_PASSWORD_OF_THIS_TEST"
	_, err = n.app.engine.Execute(standingWriter(), bareInsert(t, kind, "sealed-again", map[string]any{"name": name, "encryptedValue": "nothing", "fingerprint": "...ing"}))
	require.NoError(t, err)
	_, err = n.db.ExecContext(ctx, `WITH done AS (INSERT INTO master_key_replacement (from_mark, to_mark, started_by, started_at, finished_at, pass, sealed_again)
		VALUES (?, ?, 'somebody', now() - interval '1 hour', now(), 2, 1) RETURNING id)
		INSERT INTO master_key_replaced_record SELECT id, ?, ? FROM done`, keys.From(), keys.To(), kind, kind+":sealed-again")
	require.NoError(t, err)

	const ask = `builtin masterKeyReplacement()`
	told := func(got ruleAnswer) (s masterkey.Status) {
		t.Helper()
		raw, err := json.Marshal(replyOf(t, got))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &s))
		assert.Contains(t, got.text, `"id":"masterKeyReplacement"`, "the owner over %s", got.route)
		return s
	}
	for _, got := range n.owner.everyRoute(t, ask) {
		s := told(got)
		assert.Equal(t, "done", s.State, "over %s", got.route)
		assert.Equal(t, []string{keys.From(), keys.To()}, []string{s.From, s.To}, "over %s", got.route)
		assert.Equal(t, []masterkey.Credential{{Kind: kind, Name: name}}, s.Credentials, "over %s", got.route)
		assert.NotNil(t, s.FinishedAt, "over %s", got.route)
		assert.Empty(t, s.Page, "over %s: this node does not know where people sign in", got.route)
	}
	// It is told that by its settings, or like an API node of a deployment by the
	// instance's own.
	require.NoError(t, n.store.PersistClusterSettings(standingWriter(), identity.ClusterSettingsRow{ClusterDomain: "example.test"}))
	for _, got := range n.owner.everyRoute(t, ask) {
		assert.Equal(t, "https://identity.example.test/master-key", told(got).Page, "over %s", got.route)
	}
	// What it says is of now, and not of the last time somebody asked.
	t.Setenv(secret.EnvMasterKey, madeUpKey(t))
	for _, got := range n.owner.everyRoute(t, ask) {
		assert.Equal(t, "not_ready", told(got).State, "over %s", got.route)
	}

	refused := func(p *rulePerson, got ruleAnswer, why string) {
		t.Helper()
		assert.Contains(t, got.refused, why, "the %s over %s", p.role, got.route)
		assert.Empty(t, got.rows, "the %s over %s", p.role, got.route)
		for _, told := range []string{"not_ready", "both keys", keys.From(), name} {
			assert.NotContains(t, got.text, told, "the %s over %s", p.role, got.route)
		}
	}
	for _, p := range []*rulePerson{n.developer, n.admin, n.writer, n.reader} {
		for _, got := range p.everyRoute(t, ask) {
			refused(p, got, "app:cluster/master-key")
		}
	}
	forAnOwner := func(p *rulePerson, got ruleAnswer) {
		t.Helper()
		refused(p, got, "is for an owner of this instance alone")
		// The client can tell it from a failure of the node.
		assert.Contains(t, got.text, "PermissionDenied", "the %s over %s", p.role, got.route)
		assert.Contains(t, got.text, "owner_only", "the %s over %s", p.role, got.route)
	}
	for _, got := range keeper.everyRoute(t, ask) {
		forAnOwner(keeper, got)
	}

	// The owner goes over into a client account. That ends the stream, and the next
	// one of the same session is in that account.
	for _, statement := range []string{
		`mutation createClientAccount(accountId: "client", name: "Client", domain: "client.example")`,
		`builtin accountSwitch(accountId: "client")`,
	} {
		require.Empty(t, n.owner.overTheStream(t, statement).refused, statement)
	}
	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: n.app.grpcServer.Address(), Token: n.owner.first, Logger: n.app.Logger})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	n.owner.conn, n.owner.queries = conn, client.NewQueryClient(conn.Dispatcher())
	for _, got := range n.owner.everyRoute(t, ask) {
		forAnOwner(n.owner, got)
	}
}
