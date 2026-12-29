package app

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/sdk/go/client"
)

// twoOwners is a running instance with an owner of its own and another of its organization:
// two sign-in nodes, which send their letters with an adapter, and an API node.
type twoOwners struct {
	signIn         [2]string // where the sign-in nodes listen
	api            string    // where the API node serves its stream
	db             *bun.DB
	log            []*lockedBuffer
	instance       *nodesPasskey
	instanceHandle string
	organization   signedInTokens
}

func startTwoOwners(t *testing.T, ctx context.Context, mailer string) *twoOwners {
	t.Helper()
	i := &twoOwners{}
	_, i.instance, i.instanceHandle = olderInstance(t, ctx)
	run := runNodeProgram(ctx, "owner-roles", "separate")
	require.Equal(t, 0, run.code, run.output)
	ownerInvitations(t, true)
	withoutClaimMailbox(t)
	signInSender(t, mailer)
	for n := range i.signIn {
		i.signIn[n] = loopbackAddress(t)
		nodeEnv(t, "identity", i.signIn[n])
		t.Setenv("MEMQL_NODE_ID", "recovery-"+string(rune('a'+n)))
		node, log := startNodeLogging(t, ctx, "sign-in", buildSignInNode)
		i.db, i.log = node.BunDB(), append(i.log, log)
	}
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_ID", "recovery-api")
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+i.signIn[0])
	startNode(t, ctx, "API", buildAPINode)
	i.api = os.Getenv("MEMQL_GRPC_ADDRESS")

	owner := i.instanceOwner(t, ctx)
	proof := i.invites(t, i.signIn[0], owner, "organization", "organization@example.test")
	next := newNodesPasskey(t)
	handle := confirmOwnership(t, i.signIn[1], "", next, "", map[string]any{"action": "accept", "name": "Organization Owner", "proof": proof})
	i.organization = passkeySignIn(t, ctx, i.signIn[1], next, handle, "organization")
	return i
}

// instanceOwner signs the owner of the instance in.
func (i *twoOwners) instanceOwner(t *testing.T, ctx context.Context) signedInTokens {
	t.Helper()
	return passkeySignIn(t, ctx, i.signIn[0], i.instance, i.instanceHandle, "instance")
}

// invites has the owner of the instance touch their passkey at the page of the owners, for an
// invitation to one of the two roles. It returns what the link of the letter opens.
func (i *twoOwners) invites(t *testing.T, node string, owner signedInTokens, scope, address string) (proof string) {
	t.Helper()
	confirmOwnership(t, node, owner.AccessToken, i.instance, i.instanceHandle, map[string]any{"action": "invite", "scope": scope, "email": address})
	select {
	case invitation := <-mailedInvitations:
		return strings.TrimPrefix(invitation.Link, nodesShellOrigin+"/identity/setup#handoff=")
	case <-time.After(5 * time.Second):
		t.Fatal("the invitation did not reach the sender")
		return ""
	}
}

// as connects to the API node as somebody.
func (i *twoOwners) as(t *testing.T, ctx context.Context, who signedInTokens) *client.Connection {
	t.Helper()
	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: i.api, Token: who.AccessToken})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	return conn
}

// waits brings a key to a sign-in node, where it opens nothing yet, and answers since when it
// does, and when an earlier request was called off.
func (i *twoOwners) waits(t *testing.T, node, key string) (opensAt, calledOffAt time.Time) {
	t.Helper()
	status, body := postToNode(t, node, "/auth/webauthn/register/begin", "Recovery "+key, map[string]string{})
	require.Equal(t, http.StatusForbidden, status, string(body))
	var answer struct {
		ErrorCode            string
		OpensAt, CalledOffAt time.Time
	}
	require.NoError(t, json.Unmarshal(body, &answer))
	require.Equal(t, "recovery_waits", answer.ErrorCode)
	return answer.OpensAt, answer.CalledOffAt
}

// news is what the API node has a screen tell somebody about recovery keys.
func (i *twoOwners) news(t *testing.T, ctx context.Context, conn *client.Connection) any {
	t.Helper()
	said, err := client.NewQueryClient(conn.Dispatcher()).ExecuteNamed(ctx, "myAccounts", "builtin accounts.myAccounts()")
	require.NoError(t, err)
	rows := said.Rows()
	require.Len(t, rows, 1)
	return rows[0]["recoveryKey"]
}

// THE RECOVERY KEY OF THE INSTANCE OWNER, on running nodes. What a key does is tried in
// component/memql and component/identity/http: this is what comes together in the programs.
func TestTheRecoveryKeyOfAnInstanceWithTwoOwners(t *testing.T) {
	rolesDecide(t)
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	i := startTwoOwners(t, ctx, "letterMailer")
	owner := i.instanceOwner(t, ctx)
	atInstance, atOrganization := i.as(t, ctx, owner), i.as(t, ctx, i.organization)
	require.Equal(t, map[string]any{"missing": true}, i.news(t, ctx, atInstance), "the key that a node made by itself is nobody's")
	key := administer(t, ctx, atInstance, &memqlv1.IdentityAdminMsg{RequestId: "key",
		Request: &memqlv1.IdentityAdminMsg_RotateRecoveryKey{RotateRecoveryKey: &memqlv1.RotateRecoveryKeyRequest{}}}).GetRecoveryKey()
	require.NotEmpty(t, key)
	require.Nil(t, i.news(t, ctx, atInstance))

	began := time.Now()
	opensAt, _ := i.waits(t, i.signIn[0], key)
	require.WithinDuration(t, began.Add(24*time.Hour), opensAt, time.Minute)
	again, _ := i.waits(t, i.signIn[1], key)
	require.Equal(t, opensAt, again, "the day is the same at each node")

	// Both owners hear of it, by a letter each and where they are signed in.
	bothRead := func(opensAt time.Time) {
		t.Helper()
		told := map[string]string{}
		for range 2 {
			select {
			case letter := <-mailedLetters:
				require.Equal(t, "signin@example.test", letter.from)
				require.Contains(t, letter.text, opensAt.UTC().Format("2 January 2006, 15:04 MST"))
				require.NotContains(t, letter.subject+letter.text, "@")
				require.NotContains(t, letter.text, key)
				told[letter.to] = letter.subject
			case <-time.After(5 * time.Second):
				t.Fatal("a letter about the key did not reach the sender")
			}
		}
		require.Equal(t, map[string]string{"owner@example.test": "Somebody used your recovery key", "organization@example.test": "Somebody used the recovery key of the Instance Owner"}, told)
	}
	bothRead(opensAt)
	for own, conn := range map[bool]*client.Connection{true: atInstance, false: atOrganization} {
		news, _ := i.news(t, ctx, conn).(map[string]any)
		opens, err := time.Parse(time.RFC3339, news["opensAt"].(string))
		require.NoError(t, err)
		require.WithinDuration(t, opensAt, opens, time.Second)
		require.Equal(t, []any{own, "instance"}, []any{news["own"], news["owns"]})
	}

	// A touch at the page of the owners calls it off, as one at every other page does.
	status, body := ownershipOnNode(t, i.signIn[1], owner.AccessToken, map[string]any{"action": "read"})
	require.Equal(t, http.StatusOK, status, string(body))
	_, calledOff := i.waits(t, i.signIn[0], key)
	require.Zero(t, calledOff, "no touch, and it goes on")
	require.Empty(t, mailedLetters, "whoever asks again tells nobody anew")
	i.invites(t, i.signIn[1], owner, "instance", "next@example.test")
	require.Nil(t, i.news(t, ctx, atOrganization), "there is nothing to stop any more")
	var steps []string
	require.NoError(t, i.db.NewRaw(`SELECT payload->>'action' FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' LIKE 'recovery_key_%'
		AND payload->>'actorUserId' = ? ORDER BY "createdAt"`, "v1:identity:user:"+i.instanceHandle).Scan(ctx, &steps))
	require.Equal(t, []string{"recovery_key_rotated", "recovery_key_asked", "recovery_key_called_off"}, steps)
	opensAt, calledOff = i.waits(t, i.signIn[0], key)
	require.WithinDuration(t, time.Now(), calledOff, time.Minute)
	bothRead(opensAt) // another day, of which they hear as well
	for _, log := range i.log {
		require.Empty(t, log.linesWith(key))
	}
}
