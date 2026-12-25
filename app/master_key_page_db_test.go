package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/sdk/go/client"
)

// master_key_page_db_test.go -- an owner replaces the instance's master key on the
// sign-in node's own page: the whole way, and how far anybody else gets.
//
// Everybody stands outside, as in the tests of an assistant's whole way, and does what
// the page's script does. WHAT THE INSTANCE SAYS IS KEPT: every answer of the sign-in
// node with its headers, and what both nodes log at any level. The test knows both
// keys, and in the end it looks for them there and in every row that is stored.

// masterKeyPage is the page's address.
const masterKeyPage = nodesIdentityOrigin + "/master-key"

// kept is what the instance has stored, sealed with the key that goes.
const kept = "a password of this test"

// keyedInstance is an instance whose nodes hold two master keys, as they do before an
// owner starts, and the owner who has claimed it.
type keyedInstance struct {
	*freshInstance
	outside
	comes, goes string // the two keys: the nodes seal with the first, and only open with the second
	sealed      string // what is kept, as the key that goes has sealed it
	owner       *person
	own         string             // an access token of the owner's session
	stream      *client.Connection // the owner's connection with the API node
	answers     func() []string    // everything the sign-in node has answered
}

func startKeyedInstance(t *testing.T, ctx context.Context, why string, settings map[string]string) *keyedInstance {
	t.Helper()
	k := &keyedInstance{comes: madeUpKey(t), goes: madeUpKey(t)}
	t.Setenv(secret.EnvMasterKey, k.goes)
	t.Setenv(secret.EnvSecondMasterKey, "")
	var err error
	k.sealed, _, err = secret.Encrypt(kept)
	require.NoError(t, err)

	both := map[string]string{secret.EnvMasterKey: k.comes, secret.EnvSecondMasterKey: k.goes}
	maps.Copy(both, settings)
	k.freshInstance = startInstanceWith(t, ctx, why, slog.LevelDebug, both)
	k.signInHTTP, k.answers = overhear(t, k.signInHTTP)
	k.outside = outside{"identity.test": k.signInHTTP, "id.memql.acme.test": k.signInHTTP, "elsewhere.test": k.signInHTTP, "api.test": k.apiHTTP}
	passkey, handle := claimFreshOwner(t, ctx, k.signInHTTP)
	k.owner = &person{outside: k.outside, handle: string(handle), passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}}
	k.own = passkeySignIn(t, ctx, k.signInHTTP, passkey, string(handle), "own").AccessToken
	k.stream, err = client.Connect(ctx, client.ConnectConfig{Endpoint: k.apiStream, Token: k.own, Logger: k.api.Logger})
	require.NoError(t, err)
	t.Cleanup(k.stream.Close)
	return k
}

// overhear stands in front of a node, and keeps every answer the node gives. A request
// that does not say where it is from is another client's each time, or a limit on how
// often one may ask would answer instead of the node.
func overhear(t *testing.T, node string) (address string, answers func() []string) {
	t.Helper()
	var mu sync.Mutex
	var said []string
	clients := 0
	front := httptest.NewServer(&httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: node})
			r.Out.Host, r.Out.Header = r.In.Host, r.In.Header.Clone()
			if r.Out.Header.Get("X-Forwarded-For") == "" {
				mu.Lock()
				clients++
				r.Out.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.%d.%d", clients>>8, clients&255))
				mu.Unlock()
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			answer, err := httputil.DumpResponse(resp, true)
			mu.Lock()
			defer mu.Unlock()
			said = append(said, resp.Request.Method+" "+resp.Request.URL.Path+"\n"+string(answer))
			return err
		},
	})
	t.Cleanup(front.Close)
	return front.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(said)
	}
}

// forTheKey is what the page's script asks for a touch with.
var forTheKey = map[string]string{"purpose": "master-key"}

// touchesForTheKey has somebody touch their passkey on the page.
func (k *keyedInstance) touchesForTheKey(t *testing.T, p *person) answered {
	t.Helper()
	page, err := url.Parse(masterKeyPage)
	require.NoError(t, err)
	return p.touches(t, page, forTheKey)
}

// asks is what the page sends with its ticket, to be told where it stands or to start.
func (k *keyedInstance) asks(t *testing.T, what, ticket string) answered {
	t.Helper()
	return k.post(t, masterKeyPage+"/"+what, "", identityhttp.MasterKeyRequest{Ticket: ticket})
}

// toldOfTheKey is what an owner is answered.
type toldOfTheKey struct {
	MasterKey    masterkey.Status
	Ticket       string
	NothingBegan *struct{ WaitsFor []masterkey.NodeKeys } // after a start that has begun nothing
}

// until waits until something is so of the replacement.
func (k *keyedInstance) until(t *testing.T, ctx context.Context, what string) {
	t.Helper()
	for since, is := time.Now(), false; ; time.Sleep(100 * time.Millisecond) {
		require.NoError(t, k.signIn.BunDB().NewRaw(`SELECT coalesce(bool_and(`+what+`), false) FROM master_key_replacement`).Scan(ctx, &is))
		if is {
			return
		}
		require.Less(t, time.Since(since), 2*time.Minute, "two minutes, and it is not so that %s", what)
	}
}

// trail is what the audit trail has of the master key: a line for each event.
func (k *keyedInstance) trail(t *testing.T, ctx context.Context) (events []string) {
	t.Helper()
	require.NoError(t, k.signIn.BunDB().NewRaw(`SELECT concat_ws(' ', payload->>'action', payload->>'category', payload->>'outcome', nullif(payload->>'failureReason', ''),
		nullif(payload->>'actorUserId', ''), nullif(payload->>'actorIdentityId', ''), nullif(payload->>'detail', '{}'))
		FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' LIKE 'master_key%' ORDER BY "createdAt"`).Scan(ctx, &events))
	return events
}

// passkeyOf is the row of somebody's passkey.
func (k *keyedInstance) passkeyOf(t *testing.T, ctx context.Context, p *person) (id string) {
	t.Helper()
	require.NoError(t, k.signIn.BunDB().NewRaw(`SELECT DISTINCT id FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' AND payload#>>'{credentials,credentialId}' = ?`,
		base64.RawURLEncoding.EncodeToString(p.passkeys[nodesIdentityOrigin].credentialID)).Scan(ctx, &id))
	return id
}

// storedIn is every table in which one of some texts is stored.
func (k *keyedInstance) storedIn(t *testing.T, ctx context.Context, texts ...string) (tables []string) {
	t.Helper()
	db := k.signIn.BunDB()
	var all []string
	require.NoError(t, db.NewRaw(`SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`).Scan(ctx, &all))
	require.Contains(t, all, `public."MemoryNodes"`)
	for _, table := range all {
		for _, text := range texts {
			var is bool
			require.NoError(t, db.NewRaw(`SELECT EXISTS (SELECT FROM `+table+` AS r WHERE strpos(r::text, ?) > 0)`, text).Scan(ctx, &is), table)
			if is {
				tables = append(tables, table)
			}
		}
	}
	return tables
}

// gaveNothingAway looks for both keys and for every ticket in all that the run has
// left behind: what was answered, what was logged and what is stored. A ticket is in
// the one answer that gives it to its page.
func (k *keyedInstance) gaveNothingAway(t *testing.T, ctx context.Context) {
	t.Helper()
	said := k.answers()
	var tickets []string
	for _, answer := range said {
		for _, given := range regexp.MustCompile(`"ticket":"[^"#]*#([^"]+)"`).FindAllStringSubmatch(answer, -1) {
			tickets = append(tickets, given[1])
		}
	}
	require.NotEmpty(t, tickets, "no answer has a ticket in it, or this test does not see it")
	for _, log := range k.logs {
		said = append(said, log.tail(1<<30))
	}
	for i, text := range said {
		for _, key := range []string{k.comes, k.goes} {
			require.False(t, showsPartOf(text, key, 12), "what was said shows a part of a key (%d)", i)
		}
	}
	for _, ticket := range tickets {
		n := 0
		for _, text := range said {
			n += strings.Count(text, ticket)
		}
		require.Equal(t, 1, n, "a ticket is said somewhere else than to its page")
	}
	require.Empty(t, k.storedIn(t, ctx, append(tickets, k.comes, k.goes)...), "a key or a ticket is stored")
}

// AN OWNER REPLACES THE MASTER KEY WHILE THE INSTANCE RUNS, AND WATCHES IT END.
//
// The instance accepts no assistant: the page is there without one, and the page of a
// person's connections is not. Both nodes do the work, and an owner who asks the API
// node is told what the page shows, and where the page is.
func TestAnOwnerReplacesTheMasterKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	k := startKeyedInstance(t, ctx, "an owner who replaces the master key", map[string]string{"MEMQL_ASSISTANT_CLIENTS": "", "MEMQL_ASSISTANT_DOOR_URL": ""})
	db := k.signIn.BunDB()

	// What the instance has stored: a credential, which people know by its name, and two
	// rows in a table of an app's.
	const kind, name = "v1:platform:globalSecret", "A_PASSWORD_OF_THIS_TEST"
	_, err := k.signIn.engine.Execute(standingWriter(), bareInsert(t, kind, "kept", map[string]any{"name": name, "encryptedValue": k.sealed, "fingerprint": "...est"}))
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `CREATE TABLE app_notes AS SELECT n AS id, ?::text AS note FROM generate_series(1, 2) AS n`, k.sealed)
	require.NoError(t, err)

	// The page, with all it is made of.
	page := k.get(t, masterKeyPage)
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	require.Contains(t, string(page.body), "The master key of this instance")
	files := regexp.MustCompile(`"(/assistant/static/[^"]+)"`).FindAllStringSubmatch(string(page.body), -1)
	require.Len(t, files, 2)
	for _, file := range append(files, []string{"", "/assistant/static/page.js"}) {
		require.Equal(t, http.StatusOK, k.get(t, nodesIdentityOrigin+file[1]).status, file[1])
	}
	require.Equal(t, http.StatusNotFound, k.get(t, nodesIdentityOrigin+"/connections").status)

	// The owner touches their passkey, and is told that both nodes hold both keys.
	first := read[toldOfTheKey](t, k.touchesForTheKey(t, k.owner))
	marks, err := secret.HeldKeys()
	require.NoError(t, err)
	ready := masterkey.Status{State: "ready", Next: "Every node holds both keys. An owner can start the replacement now.", Page: masterKeyPage,
		From: marks.Opens, To: marks.Seals, Nodes: []masterkey.NodeKeys{
			{ID: k.api.nodeIdentity.ID, Type: "bff", Seals: marks.Seals, Opens: marks.Opens, Says: true},
			{ID: k.signIn.nodeIdentity.ID, Type: "identity", Seals: marks.Seals, Opens: marks.Opens, Says: true},
		}}
	require.Equal(t, ready, first.MasterKey)
	overTheAPI := func() (is masterkey.Status) {
		t.Helper()
		result, err := client.NewQueryClient(k.stream.Dispatcher()).ExecuteNamed(ctx, "asked", `builtin masterKeyReplacement()`)
		require.NoError(t, err)
		require.Len(t, result.Rows(), 1)
		raw, err := json.Marshal(result.Rows()[0])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &is))
		return is
	}
	require.Equal(t, ready, overTheAPI())

	// They have the page open twice, and both buttons are pressed at the same moment.
	// One replacement begins, both pages show it, and the other is told that it had.
	second := read[toldOfTheKey](t, k.touchesForTheKey(t, k.owner))
	var pressed [2]answered
	var both sync.WaitGroup
	for i, ticket := range []string{first.Ticket, second.Ticket} {
		both.Go(func() { pressed[i] = k.asks(t, "start", ticket) })
	}
	both.Wait()
	begun := 0
	for _, got := range pressed {
		told := read[toldOfTheKey](t, got)
		require.Equal(t, []string{"running", marks.Opens, marks.Seals}, []string{told.MasterKey.State, told.MasterKey.From, told.MasterKey.To})
		if told.NothingBegan == nil {
			begun++
		} else {
			require.Empty(t, told.NothingBegan.WaitsFor)
		}
	}
	require.Equal(t, 1, begun, "how many are told that they have begun it")
	var startedBy []string
	require.NoError(t, db.NewRaw(`SELECT started_by FROM master_key_replacement`).Scan(ctx, &startedBy))
	require.Equal(t, []string{"v1:identity:user:" + k.owner.handle}, startedBy)

	// Everything is sealed again, and the page says what that was: the credential by its
	// name, and of the others how many.
	k.until(t, ctx, `pass = 1 AND position_table IS NULL AND sealed_again > 0`)
	is := read[toldOfTheKey](t, k.asks(t, "state", first.Ticket)).MasterKey
	require.Equal(t, "running", is.State)
	require.Nil(t, is.FinishedAt)
	require.EqualValues(t, 3, is.SealedAgain)
	named, counted := []masterkey.Credential{{Kind: kind, Name: name}}, []masterkey.Counted{{Kind: "app_notes", Records: 2}}
	require.Equal(t, named, is.Credentials)
	require.Equal(t, counted, is.Counted)

	// The work rests for minutes now, until nothing can be on its way any more. Nobody
	// sets the server's clock, so the replacement grows older instead.
	_, err = db.ExecContext(ctx, `UPDATE master_key_replacement SET started_at = started_at - ago, pass_started_at = pass_started_at - ago,
		last_found_at = last_found_at - ago, got_on_at = got_on_at - ago, lease_until = clock_timestamp() FROM (SELECT interval '5 minutes' AS ago) AS older`)
	require.NoError(t, err)
	k.until(t, ctx, `finished_at IS NOT NULL`)
	is = read[toldOfTheKey](t, k.asks(t, "state", second.Ticket)).MasterKey
	require.Equal(t, "done", is.State)
	require.NotNil(t, is.FinishedAt)
	require.EqualValues(t, 3, is.SealedAgain)
	require.Equal(t, named, is.Credentials)
	require.Equal(t, counted, is.Counted)
	require.Equal(t, is, overTheAPI())

	// The key that went opens nothing here any more, and what it had sealed is gone.
	places, err := k.signIn.masterKey.Look(ctx)
	require.NoError(t, err)
	require.Empty(t, places)
	require.Empty(t, k.storedIn(t, ctx, k.sealed))

	// Another node has its old key taken away. It is done all the same, and nobody can
	// look again: whoever tries is told that nothing has begun, and because of which node.
	_, err = db.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload)
		SELECT 'v1:cluster:node:another', now(), 'system:node-self-status-writer', 'v1:cluster:node', 'object', '{}', jsonb_build_object('nodeType', 'bff', 'health', 'healthy', 'lastSeen', now(),
		'keys', jsonb_build_object('seals', ?::text, 'opens', '', 'at', now()))`, marks.Seals)
	require.NoError(t, err)
	third := read[toldOfTheKey](t, k.touchesForTheKey(t, k.owner))
	again := read[toldOfTheKey](t, k.asks(t, "start", third.Ticket))
	for _, is := range []masterkey.Status{third.MasterKey, again.MasterKey} {
		require.Equal(t, "done", is.State)
		require.Equal(t, []string{"another"}, is.HeldBy)
	}
	require.Nil(t, third.NothingBegan)
	require.NotNil(t, again.NothingBegan, "it is not said that nothing has begun")
	require.Equal(t, []masterkey.NodeKeys{{ID: "another", Type: "bff", Seals: marks.Seals, Says: true}}, again.NothingBegan.WaitsFor)

	// Then it is taken away from every node, and the sign-in node can begin nothing itself.
	t.Setenv(secret.EnvSecondMasterKey, "")
	alone := k.asks(t, "start", third.Ticket)
	require.Equal(t, http.StatusConflict, alone.status, "%s", alone.body)
	require.Contains(t, string(alone.body), `"no_second_key"`)

	between := fmt.Sprintf(`{"to": %q, "from": %q}`, marks.Seals, marks.Opens)
	byTheOwner := " v1:identity:user:" + k.owner.handle + " " + k.passkeyOf(t, ctx, k.owner)
	require.Equal(t, []string{
		"master_key_replacement_started configuration success" + byTheOwner + " " + between,
		"master_key_replacement_finished configuration success " + between,
		"master_key_replacement_refused configuration blocked no_second_key" + byTheOwner,
	}, k.trail(t, ctx))
	k.gaveNothingAway(t, ctx)

	// And the new key alone gives back what was kept.
	var stored string
	require.NoError(t, db.NewRaw(`SELECT payload->>'encryptedValue' FROM "MemoryNodes" WHERE concept = ? ORDER BY "createdAt" DESC LIMIT 1`, kind).Scan(ctx, &stored))
	words, err := secret.Decrypt(stored)
	require.True(t, err == nil && words == kept, "the new key does not open what is stored now")
}

// NOBODY BUT AN OWNER GETS PAST THE FIRST BUTTON, AND NOBODY IS TOLD WHY.
//
// The instance accepts an assistant, and an account of it has a front door. Whoever
// is no owner is answered to the letter as somebody whose passkey the node has never
// seen, and so is an owner who is one no more, or who was on another page. A ticket is
// good for this page and for its time, and no token that anybody holds is good for
// anything here.
func TestNobodyButAnOwnerIsToldOfTheMasterKey(t *testing.T) {
	const theirDoor = "https://id.memql.acme.test"
	openFrontDoor := declareFrontDoors(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	k := startKeyedInstance(t, ctx, "whoever is no owner, and the master key", map[string]string{
		"MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS": nodesShellOrigin, "MEMQL_IDENTITY_PASSKEY_LOGIN_PER_HOUR": "20",
	})
	db := k.signIn.BunDB()
	openFrontDoor(ctx, k.signIn, "memql.acme.test", "v1:accounts:account:self")
	assistant := k.owner.connects(t, helperDoor)

	// An instance has one owner, and only a transfer makes another. So whoever is one here
	// beside them, or is one no more, has it written into their row as it is stored.
	change := func(id, fields string) {
		t.Helper()
		_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE concept = 'v1:identity:user' AND id = ?`, fields, "v1:identity:user:"+id)
		require.NoError(t, err)
	}
	bring := func(id, role string) *person {
		t.Helper()
		first := role
		if role == "owner" {
			first = "admin"
		}
		passkey, handle := bringIn(t, ctx, k.stream, k.signInHTTP, client.CreateUserArgs{UserId: id, DisplayName: id, PrimaryEmail: id + "@example.test", Role: first})
		if role == "owner" {
			change(id, `{"role": "owner"}`)
		}
		return &person{outside: k.outside, handle: handle, passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}}
	}
	asOwner := func(statement string, args ...any) map[string]any {
		t.Helper()
		result, err := client.NewQueryClient(k.stream.Dispatcher()).ExecuteNamed(ctx, "asked", fmt.Sprintf(statement, args...))
		require.NoError(t, err, statement)
		if len(result.Rows()) == 0 {
			return nil
		}
		return result.Rows()[0]
	}

	// plain is an answer without what no two have in common.
	reference := regexp.MustCompile(`ERR-[0-9a-f]{32}`)
	plain := func(a answered) string {
		header := a.header.Clone()
		header.Del("Date")
		return fmt.Sprintf("%d %v %s", a.status, header, reference.ReplaceAll(a.body, nil))
	}
	stranger := &person{outside: k.outside, handle: "nobody-here", passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: newNodesPasskey(t)}}
	unknown := k.touchesForTheKey(t, stranger)
	require.Equal(t, http.StatusUnauthorized, unknown.status, "%s", unknown.body)
	require.Contains(t, string(unknown.body), `"assertion_rejected"`)
	require.Empty(t, k.trail(t, ctx))

	// Whoever they are, and whatever they own.
	people := map[string]*person{}
	for id, role := range map[string]string{"dev": "developer", "ada": "admin", "wim": "writer", "rea": "reader", "carol": "viewer", "olaf": "owner"} {
		people[id] = bring(id, role)
	}
	asOwner(`mutation createClientAccount(accountId: "client", name: "Client", domain: "client.example")`)
	for _, does := range []string{`operation: "members", userIds: ["carol"], role: "member"`, `operation: "transfer", userId: "carol"`} {
		asOwner(`builtin accountAccessUpdate(accountId: "client", revision: %q, `+does+`)`, asOwner(`builtin accountAccess(accountId: "client")`)["revision"])
	}
	require.Equal(t, "v1:identity:user:carol", startupRow(t, ctx, db, "v1:accounts:account", "client")["ownerUserId"])
	change("olaf", `{"active": false}`)
	var refusals []string
	for _, id := range slices.Sorted(maps.Keys(people)) {
		require.Equal(t, plain(unknown), plain(k.touchesForTheKey(t, people[id])), id)
		why := "not_an_owner"
		if id == "olaf" {
			why = "person_inactive"
		}
		refusals = append(refusals, "master_key_replacement_refused configuration blocked "+why+" v1:identity:user:"+id+" "+k.passkeyOf(t, ctx, people[id]))
	}
	require.Equal(t, refusals, k.trail(t, ctx))

	// An owner touches their passkey, and is one no more. Their page still has its
	// ticket, which is told what the stranger was told, and starts nothing.
	olga := bring("olga", "owner")
	theirs := read[toldOfTheKey](t, k.touchesForTheKey(t, olga))
	require.Equal(t, "ready", theirs.MasterKey.State)
	for _, now := range []string{`{"role": "admin"}`, `{"role": "owner", "active": false}`} {
		change("olga", now)
		for _, what := range []string{"state", "start"} {
			require.Equal(t, plain(unknown), plain(k.asks(t, what, theirs.Ticket)), "%s, once she is %s", what, now)
		}
	}

	// Nor does it count when the owner touched it on the shell's page, which does not say
	// what this one says.
	elsewhere := *k.owner.passkeys[nodesIdentityOrigin]
	elsewhere.origin = nodesShellOrigin
	require.Equal(t, plain(unknown), plain(k.touchesForTheKey(t, &person{outside: k.outside, handle: k.owner.handle, passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: &elsewhere}})))
	trail := k.trail(t, ctx)
	require.Contains(t, trail[len(trail)-1], "blocked assistant_elsewhere v1:identity:user:"+k.owner.handle)

	// The page is on the instance's own host, and nothing of it is on any other: not on
	// that of a front door, whose people have a page for their assistants there.
	require.Equal(t, http.StatusOK, k.get(t, theirDoor+"/connections").status)
	for _, origin := range []string{theirDoor, "https://elsewhere.test"} {
		for _, got := range []answered{k.get(t, origin+"/master-key"),
			k.post(t, origin+"/master-key/state", "", identityhttp.MasterKeyRequest{Ticket: theirs.Ticket}),
			k.post(t, origin+"/master-key/start", "", identityhttp.MasterKeyRequest{Ticket: theirs.Ticket})} {
			require.Equal(t, http.StatusNotFound, got.status, "%s: %s", got.at, got.body)
		}
		require.Equal(t, http.StatusBadRequest, k.post(t, origin+"/auth/webauthn/login/begin", "", forTheKey).status, origin)
	}

	// The ticket for one page is none for another.
	ticket := read[toldOfTheKey](t, k.touchesForTheKey(t, k.owner)).Ticket
	refused := func(why string, got answered) {
		t.Helper()
		require.Equal(t, http.StatusBadRequest, got.status, "%s: %s", why, got.body)
		require.Contains(t, string(got.body), `"invalid_ticket"`, why)
	}
	connections := k.owner.connections(t, nodesIdentityOrigin)
	require.Len(t, connections.Connections, 1)
	refused("a ticket for connections", k.asks(t, "state", connections.Ticket))
	refused("a ticket for connections", k.asks(t, "start", connections.Ticket))
	refused("a ticket for the master key", k.post(t, nodesIdentityOrigin+"/connections/end", "", identityhttp.EndConnectionRequest{Ticket: ticket, SessionId: connections.Connections[0].ID}))
	refused("a ticket for the master key", k.post(t, nodesIdentityOrigin+"/authorize/approve", "", identityhttp.AssistantApproveRequest{Ticket: ticket, AccountId: "self"}))
	require.Len(t, k.owner.connections(t, nodesIdentityOrigin).Connections, 1)

	// It starts for five minutes, and is told where it stands for an hour. Nobody waits
	// for that here: it grows older.
	works := func(left time.Duration) {
		t.Helper()
		done, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{expiresAt}', to_jsonb(?::text))
			WHERE concept = 'v1:identity:connectTicket' AND payload->>'ticketHash' = ?`, time.Now().Add(left).UTC().Format(time.RFC3339Nano), identity.HashSessionToken(ticket))
		require.NoError(t, err)
		n, err := done.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
	}
	works(55*time.Minute - time.Second)
	refused("after five minutes", k.asks(t, "start", ticket))
	require.Equal(t, "ready", read[toldOfTheKey](t, k.asks(t, "state", ticket)).MasterKey.State)
	works(-time.Second)
	refused("after an hour", k.asks(t, "state", ticket))
	works(time.Hour)

	// No token changes what is answered: not with a ticket, not without one, and not to a
	// touch. The owner's own does not open the page, and no other shuts it.
	plainToken, digest, err := pat.Mint()
	require.NoError(t, err)
	asOwner(`mutation createPATIdentity(identityId: "a-program", userId: %q, label: "A program", keyHash: %q)`, "v1:identity:user:"+k.owner.handle, digest)
	nodes, _, err := k.signIn.identityService.Issuer().IssueNodeAccessToken(identity.NodeIssueInput{IdentityId: "v1:identity:identity:a-node", NodeId: k.api.nodeIdentity.ID, NodeType: "bff"}, time.Now())
	require.NoError(t, err)
	finishes := func(p *person, authorization string) answered {
		t.Helper()
		begun := read[identityhttp.WebAuthnLoginBeginResponse](t, k.post(t, nodesIdentityOrigin+"/auth/webauthn/login/begin", authorization, forTheKey))
		return k.post(t, nodesIdentityOrigin+"/auth/webauthn/login/finish", authorization, identityhttp.WebAuthnLoginFinishRequest{
			ChallengeId: begun.ChallengeId,
			Credential:  p.passkeys[nodesIdentityOrigin].assert(t, begun.RequestOptions.Response.Challenge.String(), p.handle),
		})
	}
	each := func(authorization string) (got []string) {
		t.Helper()
		for _, what := range []string{"state", "start"} {
			got = append(got, plain(k.post(t, masterKeyPage+"/"+what, authorization, identityhttp.MasterKeyRequest{Ticket: "made-up"})))
		}
		return append(got, plain(k.post(t, masterKeyPage+"/state", authorization, identityhttp.MasterKeyRequest{Ticket: ticket})),
			plain(finishes(people["ada"], authorization)), plain(k.send(t, http.MethodGet, masterKeyPage, "", authorization, "")))
	}
	without := each("")
	require.Equal(t, plain(unknown), without[3])
	for whose, token := range map[string]string{"the owner's own": k.own, "an assistant's": assistant.AccessToken, "a program's": plainToken, "a node's": nodes} {
		require.Equal(t, without, each("Bearer "+token), "with %s", whose)
	}

	// Two owners watch from one address, each in five windows. Each may ask sixty times in
	// a minute, and neither counts for the other or for the passkeys that are touched from
	// there.
	office := func(path string, body any) (status int) {
		t.Helper()
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, nodesIdentityOrigin+path, bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "192.0.2.7")
		resp, err := k.RoundTrip(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode
	}
	for _, id := range []string{"orla", "otto"} {
		ticket := read[toldOfTheKey](t, k.touchesForTheKey(t, bring(id, "owner"))).Ticket
		var mu sync.Mutex
		var windows sync.WaitGroup
		answers := map[int]int{}
		for range 5 {
			windows.Go(func() {
				for range 200 {
					status := office("/master-key/state", identityhttp.MasterKeyRequest{Ticket: ticket})
					mu.Lock()
					answers[status]++
					mu.Unlock()
					if status != http.StatusOK {
						return
					}
				}
			})
		}
		windows.Wait()
		require.Equal(t, 5, answers[http.StatusTooManyRequests], "%s is not told to wait in every window: %v", id, answers)
		require.GreaterOrEqual(t, answers[http.StatusOK], 60, "%s is told to wait too soon", id)
	}
	require.Equal(t, http.StatusOK, office("/auth/webauthn/login/begin", forTheKey))

	var replacements int
	require.NoError(t, db.NewRaw(`SELECT count(*) FROM master_key_replacement`).Scan(ctx, &replacements))
	require.Zero(t, replacements, "somebody has started a replacement")
	k.gaveNothingAway(t, ctx)
}
