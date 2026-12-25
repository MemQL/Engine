package http

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// approval_number_test.go -- the digits that a device shows, which the person types on
// the page of its request before they touch their passkey (approvals.go).

// types begins a touch with digits that the person typed, as the page does.
func (c *atApprovals) types(plain, digits string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain, Number: digits})
}

// NOTHING IS TOUCHED BEFORE THE DEVICE'S NUMBER IS TYPED. A wrong one is told apart from
// a request that has ended, starts nothing, and holds none of the right one.
func TestATouchIsBegunWithTheNumberOfTheDevice(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, row := c.asked(ofADevice)
	// What cannot be a number that a device shows is no try, and is asked for again.
	for _, typed := range []string{"", "04291", "0429170", "042 917", "abcdef", "٠٤٢٩١٧"} {
		rec := c.types(plain, typed)
		event := c.notApproved(rec, http.StatusBadRequest, "number_missing", "number_missing")
		require.Equal(t, identity.AuditOutcomeBlocked, event.Outcome)
		require.NotContains(t, rec.Body.String(), "challenge")
	}
	require.Zero(t, c.is(plain).WrongNumbers)

	wrong := c.types(plain, "042918")
	event := c.notApproved(wrong, http.StatusForbidden, "number_wrong", "number_wrong")
	require.Equal(t, row.ID, memqlengine.BareShortId(event.TargetId))
	require.Equal(t, map[string]any{"subject": "notices.noticeAnswer"}, event.Detail)
	require.NotContains(t, wrong.Body.String(), "challenge")
	require.NotContains(t, wrong.Body.String(), "042917")
	require.Equal(t, 1, c.is(plain).WrongNumbers)

	begun := c.types(plain, "042917")
	require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
	require.NotContains(t, begun.Body.String(), "042917")
	require.Equal(t, identity.ApprovalWaiting, c.is(plain).State)
	c.approved(c.approves(plain))

	// Declining takes no number.
	other, _ := c.asked(ofADevice)
	require.Equal(t, http.StatusOK, c.declines(other).Code)
	require.Equal(t, identity.ApprovalRefused, c.is(other).State)
}

// A request without a number is approved as before, and digits that come with it are
// neither compared nor counted.
func TestDigitsForARequestWithoutANumberChangeNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(func(row *identity.ApprovalRequestRow) { row.Number = "" })
	before := c.is(plain)
	for _, typed := range []string{"", "042917", "none"} {
		require.Equal(t, http.StatusOK, c.types(plain, typed).Code, typed)
	}
	require.Equal(t, before, c.is(plain))
	c.approved(c.approves(plain))
}

// THE FIFTH WRONG NUMBER ENDS THE REQUEST, on whichever node each was typed. A touch
// that was begun before with the right one approves nothing then either.
func TestTheFifthWrongNumberEndsTheRequest(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(ofADevice)
	begun := c.beginsFor(plain)
	for i := range identity.ApprovalNumberTries - 1 {
		c.node = c.nodes[i%2]
		c.notApproved(c.types(plain, "000000"), http.StatusForbidden, "number_wrong", "number_wrong")
	}
	c.notApproved(c.types(plain, "000000"), http.StatusConflict, "approval_ended", "number_wrong_too_often")
	c.notApproved(c.touch(begun), http.StatusConflict, "approval_ended", "number_wrong_too_often")
	for _, c.node = range c.nodes {
		c.notApproved(c.types(plain, "042917"), http.StatusConflict, "approval_ended", "number_wrong_too_often")
		c.notApproved(c.declines(plain), http.StatusConflict, "approval_ended", "number_wrong_too_often")
	}
	require.Zero(t, c.events("approval_given"))
	require.Equal(t, identity.ApprovalRefused, c.is(plain).StateAt(c.clock))
}

// ANY NUMBER OF TRIES AT ONCE COUNT AS IF THEY CAME ONE AFTER THE OTHER, on two nodes and
// in any number of tabs: five of them are compared, and the others find a request that has
// ended. With the right number among them, it is right only if fewer than five wrong ones
// came before it.
func TestTriesAtOnceAreCountedOneByOne(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	const racers = 16
	for _, withTheRightOne := range []bool{false, true, true, true} {
		plain, _ := c.asked(ofADevice)
		start, answers := make(chan struct{}), make([]*httptest.ResponseRecorder, racers)
		var wg sync.WaitGroup
		for i := range racers {
			typed := "111111"
			if withTheRightOne && i == racers/2 {
				typed = "042917"
			}
			there := *c.connecting
			there.node = c.nodes[i%2]
			try := there.request("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: "approve", Request: plain, Number: typed})
			wg.Go(func() {
				<-start
				answers[i] = there.send(try)
			})
		}
		close(start)
		wg.Wait()
		codes := map[int]int{}
		for i, rec := range answers {
			codes[rec.Code]++
			if rec.Code == http.StatusOK {
				require.True(t, withTheRightOne && i == racers/2, "a wrong number began a touch")
			}
		}
		require.Equal(t, identity.ApprovalNumberTries-1, codes[http.StatusForbidden], "%v", codes)
		require.Equal(t, racers-identity.ApprovalNumberTries+1-codes[http.StatusOK], codes[http.StatusConflict], "%v", codes)
		now := c.is(plain)
		require.Equal(t, identity.ApprovalNumberTries, now.WrongNumbers)
		require.Equal(t, identity.ApprovalRefused, now.StateAt(c.clock))
		c.notApproved(c.types(plain, "042917"), http.StatusConflict, "approval_ended", "number_wrong_too_often")
	}
}
