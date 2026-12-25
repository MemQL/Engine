package http

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/secret"
)

// approval_link_test.go -- the link that an approved change leaves for the person, as
// the page at /approve reads it after the touch (approvals.go).

// newAtLinks is a person at the page of a request, on nodes that can read a link.
func newAtLinks(t *testing.T) *atApprovals {
	t.Helper()
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	c := newAtApprovals(t)
	if c == nil {
		return nil
	}
	for _, node := range c.nodes {
		node.Store.DirectDB = func() *sql.DB { return c.db.DB }
	}
	return c
}

// leaves is the change having run on another node: it took the approval, and left a link
// for ben.
func (c *atApprovals) leaves(plain string) identity.ApprovalLink {
	c.t.Helper()
	store := c.nodes[1].Store
	require.NoError(c.t, store.TakeApprovalRequest(asNode(), c.is(plain), c.clock))
	request := c.is(plain)
	link := identity.ApprovalLink{URL: "https://id.example.test/invitation?code=the-secret", For: "ben@example.test", Until: c.clock.Add(72 * time.Hour).UTC().Truncate(time.Second)}
	require.NoError(c.t, store.LeaveApprovalLink(asNode(), request, link))
	return link
}

// reads asks for the link of a request, as the page does.
func (c *atApprovals) reads(plain, key string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/approve/link", map[string]string{"request": plain, "key": key})
}

// ONLY THE BROWSER THAT TOUCHED READS THE LINK, once, on any node. Whoever else has the
// address of the page gets the same answer as for a request that has ended.
func TestOnlyTheBrowserThatTouchedReadsTheLink(t *testing.T) {
	c := newAtLinks(t)
	if c == nil {
		return
	}
	plain, row := c.asked(nil)
	other, _ := c.asked(nil)
	key, anothers := c.approved(c.approves(plain)), c.approved(c.approves(other))
	require.NotEmpty(t, key)
	require.NotEqual(t, key, anothers)
	require.Equal(t, identity.HashSessionToken(key), c.is(plain).ReaderHash)

	waits := c.reads(plain, key)
	require.Equal(t, http.StatusOK, waits.Code)
	require.JSONEq(t, `{"success": true}`, waits.Body.String(), "before the change ran")
	require.Equal(t, "no-store", waits.Header().Get("Cache-Control"))

	link := c.leaves(plain)
	before := len(c.audit.snapshot())
	for name, wrong := range map[string]string{"no value": "", "another request's": anothers, "its digest": identity.HashSessionToken(key), "a made-up one": "AAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		answered(t, c.reads(plain, wrong), http.StatusConflict, codedShape, "approval_ended", "")
		require.Len(t, c.audit.snapshot(), before, name)
	}
	answered(t, c.reads("made-up-request", key), http.StatusConflict, codedShape, "approval_ended", "")
	require.JSONEq(t, `{"success": true}`, c.reads(other, anothers).Body.String(), "another request")

	c.node = c.nodes[1]
	read := c.reads(plain, key)
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	require.Equal(t, "no-store", read.Header().Get("Cache-Control"))
	setsNoCookie(t, "a link", read)
	var says struct {
		Success bool
		Link    identity.ApprovalLink
	}
	require.NoError(t, json.Unmarshal(read.Body.Bytes(), &says))
	require.True(t, says.Success)
	require.Equal(t, link, says.Link)

	given := c.lastEvent()
	require.Equal(t, "approval_link_read", given.Action)
	require.Equal(t, identity.AuditOutcomeSuccess, given.Outcome)
	require.Equal(t, c.person, given.ActorUserId)
	require.Equal(t, map[string]any{"subject": row.Subject, "assistant": "Helper", "account": "a1"}, given.Detail)

	require.JSONEq(t, `{"success": true}`, c.reads(plain, key).Body.String(), "it is read once")
	require.Len(t, c.audit.snapshot(), before+1, "asking without getting a link is no event")

	// Neither the link nor the value that reads it is anywhere.
	events, err := json.Marshal(c.audit.snapshot())
	require.NoError(t, err)
	var rows string
	require.NoError(t, c.db.NewRaw(`SELECT coalesce(string_agg(payload::text, ' '), '') FROM "MemoryNodes"`).Scan(context.Background(), &rows))
	for _, told := range []string{c.log.buf.String(), string(events), rows} {
		for _, hidden := range []string{"the-secret", key, anothers} {
			require.NotContains(t, told, hidden)
		}
	}
}

// A LINK IS READ WHILE THE TIME OF ITS REQUEST LASTS, and only of one that was approved.
// The page waits past the ten minutes for a change that was taken within them, and for
// nothing else.
func TestALinkIsReadWithinTheTimeOfItsRequest(t *testing.T) {
	c := newAtLinks(t)
	if c == nil {
		return
	}
	over, _ := c.asked(nil)
	key := c.approved(c.approves(over))
	c.leaves(over)
	last, _ := c.asked(nil)
	lastKey := c.approved(c.approves(last))
	link := c.leaves(last)
	untaken, _ := c.asked(nil)
	untakenKey := c.approved(c.approves(untaken))
	ends := c.is(untaken).ExpiresAt

	waiting, _ := c.asked(nil)
	answered(t, c.reads(waiting, ""), http.StatusConflict, codedShape, "approval_ended", "")
	declined, _ := c.asked(nil)
	c.declines(declined)
	answered(t, c.reads(declined, ""), http.StatusConflict, codedShape, "approval_ended", "")
	device, _ := c.asked(ofADevice)
	require.Empty(t, c.approved(c.approves(device)), "a device's request leaves no link, and nobody can read one")
	answered(t, c.reads(device, ""), http.StatusConflict, codedShape, "approval_ended", "")

	c.clock = ends
	answered(t, c.reads(untaken, untakenKey), http.StatusConflict, codedShape, "approval_ended", "")
	c.clock = c.is(last).ServesUntil().Add(-time.Second)
	require.Contains(t, c.reads(last, lastKey).Body.String(), link.URL)
	c.clock = c.is(over).ServesUntil()
	answered(t, c.reads(over, key), http.StatusConflict, codedShape, "approval_ended", "")
}

// What cannot be read now may be read at the next try, and the answer says no more.
func TestALinkThatCannotBeReadIsNoEnd(t *testing.T) {
	c := newAtLinks(t)
	if c == nil {
		return
	}
	plain, _ := c.asked(nil)
	key := c.approved(c.approves(plain))
	c.leaves(plain)
	c.node.Store.DirectDB = nil
	answered(t, c.reads(plain, key), http.StatusInternalServerError, codedShape, "lookup_failed", "")
	engine := &unreliable{EngineExecutor: c.node.Store.Engine, statement: "query approvalRequestByHash"}
	c.node.Store.Engine = engine
	answered(t, c.reads(plain, key), http.StatusInternalServerError, codedShape, "lookup_failed", "")
	c.node = c.nodes[1]
	require.Contains(t, c.reads(plain, key).Body.String(), "the-secret")
}

// The page asks again and again, so it has a budget of its own: it leaves the one for
// signing in alone. It is held to TLS and to an instance that has its owner as well.
func TestReadingALinkIsGuarded(t *testing.T) {
	t.Setenv(envPasskeyLoginPerHour, "1")
	c := newConnecting(t, acme)
	read := func() *httptest.ResponseRecorder {
		return c.post("/approve/link", map[string]string{"request": "r", "key": "k"})
	}
	c.page = "http://identity.example.test"
	answered(t, read(), http.StatusForbidden, codedShape, "insecure_transport", "")
	c.page = instancePage
	c.node.FirstOwner = &FirstOwner{Origin: instanceShell}
	require.Equal(t, http.StatusForbidden, read().Code, "an instance without its owner")
	c.node.FirstOwner = nil

	// The budget fills up again by one a second, and asking for all of it takes some.
	asked, limited := 0, read()
	for ; limited.Code != http.StatusTooManyRequests && asked < 2*approvalLinksPerHour; asked++ {
		limited = read()
	}
	require.GreaterOrEqual(t, asked, approvalLinksPerHour-1)
	answered(t, limited, http.StatusTooManyRequests, codedShape, "rate_limited", "")
	require.NotEmpty(t, limited.Header().Get("Retry-After"))
	require.NotEqual(t, http.StatusTooManyRequests, c.post("/approve/decline", map[string]string{"request": "r"}).Code)
}
