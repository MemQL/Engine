package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/memql"
)

// approvals_db_test.go -- who gets an approval, over a real engine and database: an
// API node whose app asks. The person's answer is written as the sign-in node writes
// it. The whole way over both nodes is in approvals_flow_db_test.go.

// askingNode is a node with a door, whose app asks for approvals.
type askingNode struct {
	*doorNode
	approvals *Approvals
}

func newAskingNode(t *testing.T) *askingNode {
	t.Helper()
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	n := &askingNode{doorNode: newDoorNode(t)}
	approvals, err := (&Wiring{app: n.app, name: "notices"}).Approvals()
	require.NoError(t, err)
	n.approvals = approvals
	t.Cleanup(func() {
		_, _ = n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:approvalRequest'`)
	})
	return n
}

// inside has the app do something with a request that came in at the door of a host.
func (n *askingNode) inside(t *testing.T, host, token string, does func(*http.Request)) {
	t.Helper()
	came := false
	n.app.mux = http.NewServeMux()
	n.app.mux.HandleFunc("POST /mcp", func(_ http.ResponseWriter, r *http.Request) { came = true; does(r) })
	rec := askNode(n.app, http.MethodPost, host, "/mcp", func(r *http.Request) { carryInHeader(r, token) })
	require.True(t, came, "the request did not come to the app: %d %s", rec.Code, rec.Body)
}

func (n *askingNode) asks(t *testing.T, token string, ask ApprovalAsk) (asked PendingApproval) {
	t.Helper()
	n.inside(t, "api.example.test", token, func(r *http.Request) {
		var err error
		asked, err = n.approvals.Ask(r, ask)
		require.NoError(t, err)
	})
	return asked
}

func (n *askingNode) takes(t *testing.T, token, id, digest string) (state ApprovalState) {
	t.Helper()
	n.inside(t, "api.example.test", token, func(r *http.Request) {
		var err error
		state, err = n.approvals.Take(r, id, digest)
		require.NoError(t, err)
	})
	return state
}

func (n *askingNode) takesAnyone(t *testing.T, id, digest string) (state ApprovalState, person string) {
	t.Helper()
	state, person, err := n.approvals.TakeAnyone(context.Background(), id, digest)
	require.NoError(t, err)
	return state, person
}

// row is the request as it is kept.
func (n *askingNode) row(t *testing.T, id string) *identity.ApprovalRequestRow {
	t.Helper()
	row, err := n.store.LookupApprovalRequest(standingWriter(), identity.HashSessionToken(id))
	require.NoError(t, err)
	require.NotNil(t, row)
	return row
}

// approve has a person approve it, and decline has one decline it.
func (n *askingNode) approve(t *testing.T, id, person string) {
	t.Helper()
	require.NoError(t, n.store.ApproveApprovalRequest(standingWriter(), n.row(t, id), time.Now(), person, "v1:identity:identity:pk", ""))
}

func (n *askingNode) decline(t *testing.T, id string) {
	t.Helper()
	require.NoError(t, n.store.DeclineApprovalRequest(standingWriter(), n.row(t, id), time.Now()))
}

// A REQUEST IS FOR THE PERSON, THE ACCOUNT AND THE SESSION OF THE ASSISTANT THAT
// ASKED, and its page is on the host where that person's passkey works.
func TestAnAssistantAsksForItsPerson(t *testing.T) {
	n := newAskingNode(t)
	standInLiveDoor(n.app, "memql.acme.test", "a2")
	for _, tc := range []struct{ host, door, account, page string }{
		{"api.example.test", exampleDoor, "a1", exampleSignIn},
		{"api.memql.acme.test", clientDoor, "a2", "https://id.memql.acme.test"},
	} {
		var asked PendingApproval
		before := time.Now()
		n.inside(t, tc.host, n.token(t, func(in *identity.AssistantIssueInput) { in.Door, in.Account = tc.door, tc.account }), func(r *http.Request) {
			var err error
			asked, err = n.approvals.Ask(r, lending())
			require.NoError(t, err)
		})
		require.Equal(t, tc.page+"/approve?request="+asked.ID, asked.URL)
		require.GreaterOrEqual(t, len(asked.ID), 26, "128 bits, in base32")
		require.WithinRange(t, asked.Expires, before.Add(10*time.Minute), time.Now().Add(10*time.Minute))

		row := n.row(t, asked.ID)
		require.NotContains(t, []string{row.ID, memql.BareShortId(row.ID), row.RequestHash}, asked.ID, "the row opens the request")
		require.True(t, row.ExpiresAt.Equal(asked.Expires.Truncate(time.Microsecond)) || row.ExpiresAt.Equal(asked.Expires), "%s, %s", row.ExpiresAt, asked.Expires)
		require.Equal(t, []string{lending().Says, "Until tomorrow at 18:00", aDigest, "notices.noticeLend", "", "waiting"},
			[]string{row.Says, row.Details[0], row.Digest, row.Subject, row.Number, row.State})
		// The connection's own name for the assistant, which the person knows it by.
		require.Equal(t, []string{"test", memql.BareShortId(n.user), "s1", tc.account},
			[]string{row.Assistant, memql.BareShortId(row.UserId), memql.BareShortId(row.SessionId), memql.BareShortId(row.Account)})
		require.Equal(t, "Acme", row.AccountName)
		require.Empty(t, n.log.linesWith(asked.ID), "the id is on the log")
	}
}

// AN APPROVAL IS GIVEN OUT ONCE, to the session that asked and for what was approved.
// Whoever else asks for it learns nothing, and does not use it up.
func TestAnApprovalIsForWhoAskedAndForWhatWasApproved(t *testing.T) {
	n := newAskingNode(t)
	other := n.person(t, "writer")
	n.connect(t, "s2", n.user)
	n.connect(t, "s3", other)
	own := n.token(t, nil)
	nobodyElseGets := func(state string, asked PendingApproval) {
		t.Helper()
		row := n.row(t, asked.ID)
		for name, f := range map[string]struct{ token, id, digest string }{
			"another digest":             {own, asked.ID, anotherDigest},
			"no digest":                  {own, asked.ID, ""},
			"another session":            {n.token(t, func(in *identity.AssistantIssueInput) { in.SessionId = "s2" }), asked.ID, aDigest},
			"another account":            {n.token(t, func(in *identity.AssistantIssueInput) { in.Account = "a2" }), asked.ID, aDigest},
			"another person":             {n.token(t, func(in *identity.AssistantIssueInput) { in.UserId, in.SessionId = other, "s3" }), asked.ID, aDigest},
			"no such request":            {own, "nobodys", aDigest},
			"no id":                      {own, "", aDigest},
			"the id of the row":          {own, row.ID, aDigest},
			"what the row has of the id": {own, row.RequestHash, aDigest},
		} {
			want := ApprovalEnded
			// A "no" is the answer to who asked, also when they want something else by now.
			if state == "declined" && f.token == own && f.id == asked.ID {
				want = ApprovalDeclined
			}
			require.Equal(t, want, n.takes(t, f.token, f.id, f.digest), "%s, %s", state, name)
		}
		got, person := n.takesAnyone(t, asked.ID, aDigest)
		require.Equal(t, ApprovalEnded, got, "%s: a device got what an assistant asked for", state)
		require.Empty(t, person)
	}

	asked := n.asks(t, own, lending())
	nobodyElseGets("waiting", asked)
	require.Equal(t, ApprovalWaiting, n.takes(t, own, asked.ID, aDigest))
	n.approve(t, asked.ID, n.user)
	nobodyElseGets("approved", asked)
	require.Equal(t, ApprovalApproved, n.takes(t, own, asked.ID, aDigest))
	require.Equal(t, ApprovalEnded, n.takes(t, own, asked.ID, aDigest), "the approval was given out again")

	declined := n.asks(t, own, lending())
	require.NotEqual(t, asked.ID, declined.ID)
	n.decline(t, declined.ID)
	nobodyElseGets("declined", declined)
	require.Equal(t, ApprovalDeclined, n.takes(t, own, declined.ID, aDigest))
	require.Empty(t, n.log.linesWith(asked.ID), "the id is on the log")
	require.Empty(t, n.log.linesWith(declined.ID), "the id is on the log")
}

func TestOfManyThatTakeAnApprovalOneGetsIt(t *testing.T) {
	n := newAskingNode(t)
	own := n.token(t, nil)
	asked := n.asks(t, own, lending())
	n.approve(t, asked.ID, n.user)
	got := make([]ApprovalState, 8)
	n.inside(t, "api.example.test", own, func(r *http.Request) {
		var all sync.WaitGroup
		for i := range got {
			all.Go(func() {
				var err error
				if got[i], err = n.approvals.Take(r, asked.ID, aDigest); err != nil {
					t.Error(err)
				}
			})
		}
		all.Wait()
	})
	counted := map[ApprovalState]int{}
	for _, state := range got {
		counted[state]++
	}
	require.Equal(t, map[ApprovalState]int{ApprovalApproved: 1, ApprovalEnded: len(got) - 1}, counted)
}

// WHOEVER APPROVED STILL HAS TO BE HERE WHEN THE APPROVAL IS TAKEN. Their assistant
// does not come through the door any more, but a device has no session to end.
func TestNobodyTakesTheApprovalOfAPersonWhoIsOut(t *testing.T) {
	n := newAskingNode(t)
	own := n.token(t, nil)
	asked := n.asks(t, own, lending())
	n.approve(t, asked.ID, n.user)
	device, err := n.approvals.AskAnyone(context.Background(), lending())
	require.NoError(t, err)
	n.approve(t, device.ID, n.user)

	// A poll that came in before may still be waiting.
	n.inside(t, "api.example.test", own, func(r *http.Request) {
		n.deactivate(t, n.user)
		state, err := n.approvals.Take(r, asked.ID, aDigest)
		require.NoError(t, err)
		require.Equal(t, ApprovalEnded, state)
	})
	state, person := n.takesAnyone(t, device.ID, aDigest)
	require.Equal(t, ApprovalEnded, state)
	require.Empty(t, person)
}

// THE CONNECTION HAS TO STAND WHEN ITS APPROVAL IS TAKEN, and not only when the request
// came in: the app may wait for the person's answer with that one request. Whoever ended
// the connection meanwhile, or was given another role, has the change of nobody made.
func TestNobodyTakesTheApprovalOfAConnectionThatEnded(t *testing.T) {
	n := newAskingNode(t)
	for i, tc := range []struct {
		name, why string
		ends      func(session string)
	}{
		{"the person ended it", "session revoked", func(session string) {
			ended, err := n.store.RevokeAuthSession(standingWriter(), session, "user_action")
			require.NoError(t, err)
			require.True(t, ended)
		}},
		// Last: no token of theirs from before opens the door after it.
		{"their role changed", "token revoked", func(string) { n.change(t, n.user, map[string]any{"role": "reader"}) }},
	} {
		session := fmt.Sprintf("ending-%d", i)
		n.connect(t, session, n.user)
		own := n.token(t, func(in *identity.AssistantIssueInput) { in.SessionId = session })
		asked := n.asks(t, own, lending())
		n.approve(t, asked.ID, n.user)
		n.inside(t, "api.example.test", own, func(r *http.Request) {
			tc.ends(session)
			state, err := n.approvals.Take(r, asked.ID, aDigest)
			require.NoError(t, err, tc.name)
			require.Equal(t, ApprovalEnded, state, tc.name)
		})
		row := n.row(t, asked.ID)
		require.Equal(t, identity.ApprovalGiven, row.State, "%s: the approval was used up, and nobody got it", tc.name)
		lines := n.log.linesWith(row.ID)
		require.Len(t, lines, 1, tc.name)
		require.Contains(t, lines[0], tc.why, tc.name)
	}
}

// Whether the connection stands cannot always be read. Then nothing is said, and the
// approval is there for the next try.
func TestAnApprovalWaitsWhileNobodyCanSayWhetherTheConnectionStands(t *testing.T) {
	n := newAskingNode(t)
	own := n.token(t, nil)
	asked := n.asks(t, own, lending())
	n.approve(t, asked.ID, n.user)
	n.inside(t, "api.example.test", own, func(r *http.Request) {
		n.app.identityVerifier.SetStanding(noStanding{})
		state, err := n.approvals.Take(r, asked.ID, aDigest)
		require.ErrorContains(t, err, "the table is locked")
		require.Empty(t, state)
	})
	n.app.identityVerifier.SetStanding(verifier.SessionStanding{Source: n.store})
	require.Equal(t, ApprovalApproved, n.takes(t, own, asked.ID, aDigest))
}

// noStanding cannot say of anybody whether they are still let in.
type noStanding struct{}

func (noStanding) CheckStanding(context.Context, *verifier.VerifiedClaims) error {
	return &verifier.StandingUnavailableError{Err: errors.New("the table is locked")}
}

// A DEVICE'S REQUEST IS APPROVED BY WHOEVER TOUCHES, and the device is told who that
// was, once.
func TestADeviceLearnsWhoApproved(t *testing.T) {
	n := newAskingNode(t)
	ask := lending()
	ask.Number = "042917"
	asked, err := n.approvals.AskAnyone(context.Background(), ask)
	require.NoError(t, err)
	require.Equal(t, exampleSignIn+"/approve?request="+asked.ID, asked.URL)
	row := n.row(t, asked.ID)
	require.Equal(t, "042917", row.Number)
	require.Empty(t, row.Assistant+row.UserId+row.SessionId+row.Account)

	is := func(want ApprovalState, wantPerson, id, digest string) {
		t.Helper()
		state, person := n.takesAnyone(t, id, digest)
		require.Equal(t, want, state)
		require.Equal(t, wantPerson, person)
	}
	is(ApprovalWaiting, "", asked.ID, aDigest)
	n.approve(t, asked.ID, memql.BareShortId(n.user))
	is(ApprovalEnded, "", asked.ID, anotherDigest)
	require.Equal(t, ApprovalEnded, n.takes(t, n.token(t, nil), asked.ID, aDigest), "an assistant got what a device asked for")
	// The person as AssistantFrom names them.
	is(ApprovalApproved, n.user, asked.ID, aDigest)
	is(ApprovalEnded, "", asked.ID, aDigest)

	declined, err := n.approvals.AskAnyone(context.Background(), ask)
	require.NoError(t, err)
	n.decline(t, declined.ID)
	is(ApprovalDeclined, "", declined.ID, aDigest)
	is(ApprovalDeclined, "", declined.ID, anotherDigest)
}

// A device whose number was typed wrong too often is told what it is told when the person
// declines, and does not wait for the rest of the ten minutes.
func TestADeviceWhoseNumberWasTypedWrongIsDeclined(t *testing.T) {
	n := newAskingNode(t)
	ask := lending()
	ask.Number = "042917"
	asked, err := n.approvals.AskAnyone(context.Background(), ask)
	require.NoError(t, err)
	for i := range identity.ApprovalNumberTries {
		state, _ := n.takesAnyone(t, asked.ID, aDigest)
		require.Equal(t, ApprovalWaiting, state, "after %d wrong tries", i)
		right, err := n.store.TryApprovalNumber(standingWriter(), n.row(t, asked.ID), time.Now(), "111111")
		require.NoError(t, err)
		require.False(t, right)
	}
	state, person := n.takesAnyone(t, asked.ID, aDigest)
	require.Equal(t, ApprovalDeclined, state)
	require.Empty(t, person)
}

// AFTER TEN MINUTES THERE IS NOTHING TO TAKE, whatever the person answered.
func TestARequestThatIsOverHasEnded(t *testing.T) {
	n := newAskingNode(t)
	for _, state := range []string{"waiting", "approved", "declined"} {
		id := "over-" + state
		require.NoError(t, n.store.CreateApprovalRequest(standingWriter(), identity.ApprovalRequestRow{
			ID: "q-" + state, RequestHash: identity.HashSessionToken(id), Says: "Lend a Mac", Digest: aDigest, Subject: "notices.noticeLend",
			ExpiresAt: time.Now().Add(time.Second),
		}))
		switch state {
		case "approved":
			n.approve(t, id, n.user)
		case "declined":
			n.decline(t, id)
		}
	}
	time.Sleep(time.Second)
	for _, state := range []string{"waiting", "approved", "declined"} {
		got, person := n.takesAnyone(t, "over-"+state, aDigest)
		require.Equal(t, ApprovalEnded, got, state)
		require.Empty(t, person)
	}
}

// NOT READ IS NOT ENDED. An app that was told "ended" would ask the person again for
// something that waits, or is approved already.
func TestWhatCannotBeReadIsAnError(t *testing.T) {
	n := newAskingNode(t)
	own := n.token(t, nil)
	asked := n.asks(t, own, lending())
	n.approve(t, asked.ID, n.user)
	engine := n.app.engine
	n.inside(t, "api.example.test", own, func(r *http.Request) {
		n.app.engine = nil
		defer func() { n.app.engine = engine }()
		state, err := n.approvals.Take(r, asked.ID, aDigest)
		require.Error(t, err)
		require.Empty(t, state)
		_, err = n.approvals.Ask(r, lending())
		require.Error(t, err)
	})
	require.Equal(t, ApprovalApproved, n.takes(t, own, asked.ID, aDigest))
}

// A node that does not know where people sign in cannot send anybody there, so it asks
// for nothing.
func TestWithoutASignInAddressNobodyIsAsked(t *testing.T) {
	n := newAskingNode(t)
	t.Setenv("MEMQL_IDENTITY_BASE_URL", "not an address")
	_, err := n.approvals.AskAnyone(context.Background(), lending())
	require.ErrorContains(t, err, "MEMQL_IDENTITY_BASE_URL")
	var kept int
	require.NoError(t, n.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept='v1:identity:approvalRequest'`).Scan(context.Background(), &kept))
	require.Zero(t, kept)
}

// The line under which an approval was not given out says what was wrong with the
// question, for whoever wonders why an app is told "ended".
func TestAnApprovalAskedForWronglyIsOnTheLog(t *testing.T) {
	n := newAskingNode(t)
	own := n.token(t, nil)
	asked := n.asks(t, own, lending())
	row := n.row(t, asked.ID)
	require.Equal(t, ApprovalEnded, n.takes(t, own, asked.ID, anotherDigest))
	lines := n.log.linesWith(row.ID)
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "something else than the person was asked")
	_, _ = n.takesAnyone(t, asked.ID, aDigest)
	lines = n.log.linesWith(row.ID)
	require.Len(t, lines, 2)
	require.Contains(t, lines[1], "somebody who did not ask")
	for _, line := range lines {
		require.NotContains(t, line, asked.ID)
		require.NotContains(t, line, "Mac")
	}
}

// AN APP'S OWN NODE ASKS WHOEVER TOUCHES, AND NEVER SOMEBODY'S ASSISTANT. A device's
// request comes to a public route, which only such a node has. It has no door, so
// nobody's assistant comes in there, whatever a request says of itself.
func TestAnAppsOwnNodeAsksForADeviceAlone(t *testing.T) {
	api := newAskingNode(t)
	t.Setenv(assistantDoorSetting, exampleDoor)
	own := newStandingNode(t, api.cluster)
	own.app.nodeType, own.app.appNode = "notices", true
	approvals, err := (&Wiring{app: own.app, name: "notices"}).Approvals()
	require.NoError(t, err)

	asked, err := approvals.AskAnyone(context.Background(), lending())
	require.NoError(t, err)
	require.Equal(t, exampleSignIn+"/approve?request="+asked.ID, asked.URL)
	state, person, err := approvals.TakeAnyone(context.Background(), asked.ID, aDigest)
	require.NoError(t, err)
	require.Equal(t, ApprovalWaiting, state)
	require.Empty(t, person)
	api.approve(t, asked.ID, api.user)

	// An assistant's request, as the API node lets it in, and as anybody could make one
	// up on a node that has no door.
	assistants := api.asks(t, api.token(t, nil), lending())
	api.approve(t, assistants.ID, api.user)
	claims := &verifier.VerifiedClaims{Class: verifier.ClassAssistant, UserId: api.user, SessionId: "s1", Assistant: "helper", Account: "a1", Door: exampleDoor}
	plain := httptest.NewRequest(http.MethodPost, "https://api.example.test/mcp", nil)
	for name, r := range map[string]*http.Request{
		"nobody's request":                     plain,
		"one that has an assistant's identity": plain.WithContext(verifier.AttachToContext(plain.Context(), claims)),
	} {
		_, err := approvals.Ask(r, lending())
		require.ErrorIs(t, err, errNotOfAnAssistant, name)
		for _, id := range []string{asked.ID, assistants.ID} {
			state, err := approvals.Take(r, id, aDigest)
			require.ErrorIs(t, err, errNotOfAnAssistant, name)
			require.Empty(t, state, name)
		}
	}
	var kept int
	require.NoError(t, api.db.NewRaw(`SELECT count(DISTINCT id) FROM "MemoryNodes" WHERE concept='v1:identity:approvalRequest'`).Scan(context.Background(), &kept))
	require.Equal(t, 2, kept, "a request was made for somebody")

	state, person, err = approvals.TakeAnyone(context.Background(), assistants.ID, aDigest)
	require.NoError(t, err)
	require.Equal(t, ApprovalEnded, state, "an app's own node got what an assistant asked for")
	require.Empty(t, person)
	state, person, err = approvals.TakeAnyone(context.Background(), asked.ID, aDigest)
	require.NoError(t, err)
	require.Equal(t, ApprovalApproved, state)
	require.Equal(t, api.user, person)
	require.Equal(t, ApprovalApproved, api.takes(t, api.token(t, nil), assistants.ID, aDigest))
}
