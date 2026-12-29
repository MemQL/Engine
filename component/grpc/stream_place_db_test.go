package memql

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// jobsTree is an app whose server writes what its jobs do. The people of a run's account read
// it, and no organization owns the kind.
var jobsTree = fstest.MapFS{
	dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
	"concepts.memql": {Data: []byte(`
/// One run of a job.
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, stated)
concept run {
  ownerUserId  string
  accountId    string
  step         string
}
`)},
}

// A STREAM BRINGS THE ROWS OF THE ACCOUNTS THAT ITS PERSON IS IN NOW. They are in two, and their
// session acts in one of them. When their place in the other is taken, its rows stop within
// seconds, and when they get it back, they come again. Meanwhile the stream stays open, and the
// rows of the account that the session acts in go on coming.
func TestAStreamBringsTheRowsOfTheAccountsItsPersonIsInNow(t *testing.T) {
	authtest.RolesDecide(t)
	kinds := concept.All()
	memqldsl.RegisterTree("jobs", jobsTree)
	t.Cleanup(func() { memqldsl.UnregisterTree("jobs"); concept.ReplaceAll(kinds) })
	p := newPlacedPeople(t)
	const person, owner, session, here, elsewhere = "v1:identity:user:kit", "v1:identity:user:a-owner", "session-of-kit", "acme", "beta"
	p.write(t, "v1:identity:user", "kit", map[string]any{"displayName": "Kit", "primaryEmail": "kit@example.test", "role": "viewer", "active": true})
	for _, account := range []string{here, elsewhere} {
		p.write(t, "v1:accounts:account", account, map[string]any{"name": account, "ownerUserId": owner, "status": "active", "domainStatus": "unverified"})
		p.write(t, "v1:identity:group", "acct-"+account, map[string]any{"name": account, "kind": "account", "accountId": "v1:accounts:account:" + account, "status": "active", "ownerUserId": ""})
		p.write(t, "v1:identity:groupMembership", "acct-"+account+"-kit", map[string]any{
			"groupId": "v1:identity:group:acct-" + account, "userId": person, "accountId": "v1:accounts:account:" + account, "origin": "added", "status": "active", "organizationRole": "viewer"})
	}

	// Their own sign-in, on a stream that asks every second whether it stands.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := newStreamStandingFixture(t)
	sessions := &identity.Store{Engine: p.engine, Logger: testLogger()}
	f.v.SetStanding(verifier.SessionStanding{Source: sessions})
	token, expires, err := f.iss.IssueAccessToken(identity.IssueInput{UserId: person, SessionId: session, Role: "viewer"}, time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, sessions.CreateAuthSession(identity.ContextWithSystemActor(ctx), session, person, identity.HashSessionToken(token), "bff_exchange", person, "", "test", expires.Format(time.RFC3339Nano)))
	_, _, err = p.engine.SwitchSessionAccount(ctx, session, person, here)
	require.NoError(t, err)
	bus := events.NewBus()
	t.Cleanup(bus.Close)
	svc := &service{engine: p.engine, logger: testLogger(), eventBus: bus, verifier: f.v, standingInterval: time.Second,
		identityResolver: auth.NewIdentityResolver(&engineQueryRunner{engine: p.engine}, testLogger())}
	client := &bindingStream{captureStream: &captureStream{ctx: f.admitted(t, ctx, token)},
		first: &memqlv1.MemqlClientMessage{MessageId: "runs", Payload: &memqlv1.MemqlClientMessage_Subscribe{Subscribe: &memqlv1.SubscribeMsg{
			SubscriptionId: "runs", Kind: memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS, Concept: "v1:jobs:run"}}}}
	ended := make(chan error, 1)
	go func() { ended <- svc.Stream(client) }()
	require.Eventually(t, func() bool { return bus.SubscriberCount() > 0 }, generous, 5*time.Millisecond, "the stream subscribes")

	// brings has a job run in each of the two accounts, and is whether the stream brought the run
	// in the other one. The runs come in their order, so that is known once the second is there.
	runs := 0
	brings := func() bool {
		t.Helper()
		runs++
		for _, account := range []string{elsewhere, here} {
			bus.PublishSync(graphEvent("v1:jobs:run", fmt.Sprintf("v1:jobs:run:%s-%d", account, runs), map[string]any{
				"ownerUserId": owner, "accountId": "v1:accounts:account:" + account, "step": "running"}))
		}
		sent := func(account string) bool {
			client.mu.Lock()
			defer client.mu.Unlock()
			for _, msg := range client.sent {
				if strings.HasSuffix(msg.GetEvent().GetPayload().GetFields()["id"].GetStringValue(), fmt.Sprintf("%s-%d", account, runs)) {
					return true
				}
			}
			return false
		}
		require.Eventually(t, func() bool { return sent(here) }, generous, time.Millisecond, "the stream brings no run of the account that the session acts in")
		return sent(elsewhere)
	}
	// comesTo waits until the stream brings the runs in the other account, or brings none of them.
	comesTo := func(want bool, when string) {
		t.Helper()
		for deadline := time.Now().Add(generous); brings() != want; time.Sleep(50 * time.Millisecond) {
			require.True(t, time.Now().Before(deadline), "%s, and the stream goes by where they were", when)
		}
	}
	place := func(remove bool) {
		t.Helper()
		by := auth.ContextWithToken(auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: owner, Role: auth.RoleOwner}), &auth.TokenInfo{Subject: owner})
		require.NoError(t, p.ask(t, by, "builtin accountAccessUpdate", map[string]any{
			"accountId": elsewhere, "revision": p.stored(t, "v1:accounts:account:"+elsewhere, "accessRevision"),
			"operation": "members", "userIds": []string{"kit"}, "role": "viewer", "remove": remove}))
	}

	require.True(t, brings(), "they are in both accounts")
	place(true)
	comesTo(false, "their place is taken")
	// Longer than any answer is kept.
	for until := time.Now().Add(2500 * time.Millisecond); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		require.False(t, brings(), "run %d, in an account that they are not in", runs)
	}
	place(false)
	comesTo(true, "their place is given back")
	select {
	case err := <-ended:
		assert.Fail(t, "the stream ended", "%v", err)
	default:
	}
}
