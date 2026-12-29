package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/memql"
)

// managedNodes is a running instance with an Owner and a Manager: two sign-in nodes, which send
// letters with an adapter.
type managedNodes struct {
	signIn  [2]string
	nodes   []*App
	log     []*lockedBuffer
	owner   *nodesPasskey
	handle  string
	manager *nodesPasskey
}

const theManager = "the-manager"

func startManaged(t *testing.T, ctx context.Context) *managedNodes {
	t.Helper()
	m := &managedNodes{}
	_, m.owner, m.handle = olderInstance(t, ctx)
	opened := runNodeProgram(ctx, "owner-roles", "separate") // the page where an instance is handed on
	require.Equal(t, 0, opened.code, opened.output)
	ownerInvitations(t, true)
	withoutClaimMailbox(t)
	signInSender(t, "letterMailer")
	for n := range m.signIn {
		m.signIn[n] = loopbackAddress(t)
		nodeEnv(t, "identity", m.signIn[n])
		t.Setenv("MEMQL_NODE_ID", "way-back-"+string(rune('a'+n)))
		node, log := startNodeLogging(t, ctx, "sign-in", buildSignInNode)
		m.nodes, m.log = append(m.nodes, node), append(m.log, log)
	}
	server := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(ctx))
	store := &identity.Store{Engine: m.nodes[0].engine, Logger: m.nodes[0].Logger}
	again := auth.SetPlacesDecide(false) // they are here from before
	err := store.CreateUserOnFirstLogin(server, theManager, "Manager", "manager@example.test", "viewer", false, identity.UserProfileSeed{})
	again()
	require.NoError(t, err)
	_, err = m.nodes[0].BunDB().ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"place": "manager"}' WHERE id = 'v1:identity:user:the-manager'`)
	require.NoError(t, err)
	plain, hash, err := enrolment.Mint()
	require.NoError(t, err)
	require.NoError(t, (&enrolment.Store{Engine: m.nodes[0].engine}).Create(server, "first", "v1:identity:user:"+theManager, hash, "v1:identity:user:"+m.handle, time.Now().Add(time.Hour), ""))
	var status int
	m.manager, status = addsPasskey(t, m.signIn[0], plain)
	require.Equal(t, http.StatusOK, status)
	return m
}

// addsPasskey opens a link for a passkey, as its page does, and adds one.
func addsPasskey(t *testing.T, node, code string) (*nodesPasskey, int) {
	t.Helper()
	status, body := postToNode(t, node, "/auth/webauthn/register/begin", "Enrolment "+code, map[string]string{})
	if status != http.StatusOK {
		return nil, status
	}
	var begun identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(body, &begun))
	passkey := newNodesPasskey(t)
	status, _ = postToNode(t, node, "/auth/webauthn/register/finish", "Enrolment "+code, identityhttp.WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId, Credential: passkey.create(t, begun.CreationOptions.Response.Challenge.String())})
	return passkey, status
}

func wayBackOnNode(t *testing.T, address, token string, request map[string]any) (int, []byte) {
	t.Helper()
	return shellAsksNode(t, address, "/auth/way-back", token, request)
}

// waysBackOnNode is wayBackOnNode with the ways that stand.
func waysBackOnNode(t *testing.T, address, token string, request map[string]any) []memql.WayBack {
	t.Helper()
	status, body := wayBackOnNode(t, address, token, request)
	require.Equal(t, http.StatusOK, status, string(body))
	require.NotContains(t, string(body), "@")
	require.NotContains(t, string(body), "mql_enr_")
	var answer struct{ WaysBack []memql.WayBack }
	require.NoError(t, json.Unmarshal(body, &answer))
	return answer.WaysBack
}

// nextLetter is the next one that the nodes send, which has to go to the Owner.
func nextLetter(t *testing.T, subject string) ownerLetter {
	t.Helper()
	select {
	case letter := <-mailedLetters:
		require.Equal(t, []string{"owner@example.test", subject}, []string{letter.to, letter.subject})
		return letter
	case <-time.After(30 * time.Second):
		t.Fatal("no letter came")
		return ownerLetter{}
	}
}

// aDayPasses has the last letter be a day older.
func (m *managedNodes) aDayPasses(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, statement := range []string{
		`UPDATE identity_way_back SET letter_at = letter_at - interval '24 hours' WHERE ended_at IS NULL`,
		`UPDATE identity_letter SET due_at = due_at - interval '24 hours' WHERE settled_at IS NULL`,
	} {
		_, err := m.nodes[0].BunDB().ExecContext(ctx, statement)
		require.NoError(t, err)
	}
}

var linkForAPasskey = regexp.MustCompile(regexp.QuoteMeta(nodesShellOrigin+"/identity/enroll#code=") + `(\S+)`)

// THE MANAGER HELPS THE OWNER BACK IN, on running nodes. What stands and what ends it is tried in
// component/memql. Here the link goes to the Owner's address alone, it adds a passkey, and one
// that a sign-in ended adds none.
func TestTheManagerHelpsTheOwnerBackIn(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	m := startManaged(t, ctx)
	manager := passkeySignIn(t, ctx, m.signIn[0], m.manager, theManager, "manager").AccessToken
	start := map[string]any{"action": "start", "kind": "link"}

	status, _ := wayBackOnNode(t, m.signIn[0], "", start)
	require.Equal(t, http.StatusUnauthorized, status)
	letterOut := func() []memql.WayBack {
		t.Helper()
		require.Len(t, waysBackOnNode(t, m.signIn[0], manager, start), 1)
		require.NotContains(t, nextLetter(t, "You are being helped back in").text, "enroll")
		var ways []memql.WayBack
		require.Eventually(t, func() bool {
			ways = waysBackOnNode(t, m.signIn[1], manager, map[string]any{"action": "read"})
			return len(ways) == 1 && ways[0].LetterAt != ""
		}, 10*time.Second, 50*time.Millisecond)
		return ways
	}
	link := func() string {
		t.Helper()
		m.aDayPasses(t, ctx)
		waysBackOnNode(t, m.signIn[1], manager, start)
		found := linkForAPasskey.FindStringSubmatch(nextLetter(t, "Your link for a new passkey").text)
		require.Len(t, found, 2)
		code, err := url.QueryUnescape(found[1])
		require.NoError(t, err)
		return code
	}
	at, err := time.Parse(time.RFC3339, letterOut()[0].LinkAt)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(24*time.Hour), at, time.Minute)
	require.Empty(t, mailedLetters)

	first := link()
	added, status := addsPasskey(t, m.signIn[1], first)
	require.Equal(t, http.StatusOK, status)
	_, status = addsPasskey(t, m.signIn[0], first)
	require.Equal(t, http.StatusConflict, status, "once")
	require.Empty(t, waysBackOnNode(t, m.signIn[0], manager, map[string]any{"action": "read"}))
	owner := passkeySignIn(t, ctx, m.signIn[0], added, m.handle, "owner").AccessToken

	status, body := wayBackOnNode(t, m.signIn[0], owner, start)
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, string(body), "manager_required")
	letterOut()
	require.Len(t, waysBackOnNode(t, m.signIn[0], owner, map[string]any{"action": "read"}), 1, "the Owner reads it in an open window")
	second := link()
	passkeySignIn(t, ctx, m.signIn[1], added, m.handle, "owner")
	_, status = addsPasskey(t, m.signIn[0], second)
	require.Equal(t, http.StatusForbidden, status, "a sign-in ended it")
	require.Empty(t, waysBackOnNode(t, m.signIn[0], manager, map[string]any{"action": "read"}))

	limited := false
	for range 70 {
		if status, _ = wayBackOnNode(t, m.signIn[1], manager, map[string]any{"action": "end", "kind": "link"}); status == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	require.True(t, limited, "nobody asks on and on")
	require.Empty(t, waysBackOnNode(t, m.signIn[1], manager, map[string]any{"action": "read"}))

	for _, log := range m.log {
		for _, secret := range []string{first, second} {
			require.Empty(t, log.linesWith(secret))
		}
	}
	for _, table := range []string{`"MemoryNodes"`, "identity_letter", "identity_way_back"} {
		var stored bool
		require.NoError(t, m.nodes[0].BunDB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` x WHERE position(? IN x::text) > 0 OR position(? IN x::text) > 0)`, first, second).Scan(&stored))
		require.False(t, stored, table)
	}
}

// Where roles decide there is no such call.
func TestThereIsNoWayBackWhereRolesDecide(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	address, passkey, handle := olderInstance(t, ctx)
	token := passkeySignIn(t, ctx, address, passkey, handle, "owner").AccessToken
	status, _ := wayBackOnNode(t, address, token, map[string]any{"action": "read"})
	require.Equal(t, http.StatusNotFound, status)
}

// touches sends a request that needs a passkey: asked once, the node answers with a challenge.
func (m *managedNodes) touches(t *testing.T, address, token string, passkey *nodesPasskey, handle string, request map[string]any) (int, []byte) {
	t.Helper()
	status, body := wayBackOnNode(t, address, token, request)
	require.Equal(t, http.StatusOK, status, string(body))
	var asked struct {
		Challenge string
		Options   struct {
			PublicKey struct{ Challenge string }
		}
	}
	require.NoError(t, json.Unmarshal(body, &asked))
	require.NotEmpty(t, asked.Challenge, string(body))
	passkey.origin = nodesShellOrigin
	defer func() { passkey.origin = nodesIdentityOrigin }()
	touched := map[string]any{"challenge": asked.Challenge, "credential": passkey.assert(t, asked.Options.PublicKey.Challenge, handle)}
	for key, value := range request {
		touched[key] = value
	}
	return wayBackOnNode(t, address, token, touched)
}

// AN INSTANCE WITHOUT ITS OWNER GOES TO ITS MANAGER, on running nodes: they touch their passkey
// to ask and to take it, the Owner is written to, and the new Owner gets a recovery key.
func TestTheManagerTakesAnInstanceWithoutItsOwner(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	m := startManaged(t, ctx)
	manager := passkeySignIn(t, ctx, m.signIn[0], m.manager, theManager, "manager").AccessToken
	start, finish := map[string]any{"action": "start", "kind": "instance"}, map[string]any{"action": "finish", "kind": "instance"}

	status, body := m.touches(t, m.signIn[0], manager, m.owner, m.handle, start)
	require.Equal(t, http.StatusForbidden, status, "the passkey of another")
	require.Contains(t, string(body), "passkey_refused")
	status, body = m.touches(t, m.signIn[0], manager, m.manager, theManager, start)
	require.Equal(t, http.StatusOK, status, string(body))
	require.Contains(t, nextLetter(t, "The Manager asked to become the Owner").text, "in 30 days.")
	require.Eventually(t, func() bool {
		ways := waysBackOnNode(t, m.signIn[1], manager, map[string]any{"action": "read"})
		return len(ways) == 1 && ways[0].LetterAt != "" && ways[0].Needed == 30
	}, 10*time.Second, 50*time.Millisecond)
	status, body = wayBackOnNode(t, m.signIn[1], manager, finish)
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, string(body), "way_back_too_early")

	_, err := m.nodes[0].BunDB().ExecContext(ctx, `INSERT INTO identity_letter (id, kind, about, round, recipient_user_id, due_at, settled_at, settled)
		SELECT 'week-' || n, 'take-over', w.id, 'week-' || n, w.owner_user_id, now(), now() - make_interval(days => 7 * n), 'sent' FROM identity_way_back w, generate_series(1, 5) n`)
	require.NoError(t, err)
	status, body = m.touches(t, m.signIn[1], manager, m.manager, theManager, finish)
	require.Equal(t, http.StatusOK, status, string(body))
	require.JSONEq(t, `{"waysBack": [], "taken": true}`, string(body))
	require.Contains(t, nextLetter(t, "Somebody else owns the instance now").text, "hand the instance back to you")
	var owner string
	require.NoError(t, m.nodes[0].BunDB().QueryRowContext(ctx, `SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM "MemoryNodes" WHERE concept = 'v1:identity:user' ORDER BY id, "createdAt" DESC) n
		WHERE payload->>'role' = 'owner'`).Scan(&owner))
	require.Equal(t, "v1:identity:user:"+theManager, owner)
	var keys int
	require.NoError(t, m.nodes[0].BunDB().QueryRowContext(ctx, `SELECT count(*) FROM (SELECT DISTINCT ON (id) payload FROM "MemoryNodes" WHERE concept = 'v1:identity:identity' ORDER BY id, "createdAt" DESC) n
		WHERE payload->>'identityType' = 'recovery_key' AND payload->>'active' = 'true' AND payload->>'userId' LIKE '%the-manager'`).Scan(&keys))
	require.Equal(t, 1, keys)
	passkeySignIn(t, ctx, m.signIn[0], m.owner, m.handle, "former") // they are the Manager, and come in as that
}
