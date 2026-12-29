package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHOEVER HAS NO PLACE HEARS OF THEIR OWN ROWS AND OF NOTHING ELSE, also of a kind that
// everybody reads, on a stream that they open and on one that was open before they were taken out.
func TestWhoeverHasNoPlaceHearsOfTheirOwnRowsAlone(t *testing.T) {
	f := newRevokeFixture(t)
	before := auth.InstalledStandingSource()
	auth.SetStandingSource(f.engine)
	undo := auth.SetPlacesDecide(true)
	t.Cleanup(func() { undo(); auth.SetStandingSource(before) })

	belongs := func(user, status string) {
		person := memqlengine.BareShortId(user)
		id := "v1:identity:groupMembership:acct-self-" + person
		payload, err := json.Marshal(map[string]any{"groupId": "v1:identity:group:acct-self", "userId": user, "accountId": "v1:accounts:account:self", "origin": "added", "status": status})
		require.NoError(t, err)
		_, err = f.db.NewInsert().Model(&concept.MemoryNode{ID: id, Concept: "v1:identity:groupMembership", Type: concept.NodeTypeObject, CreatedAt: time.Now(), CreatedBy: "test", Payload: payload}).Exec(context.Background())
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id=?`, id) })
	}
	listens := func(user string) (*streamSession, *captureStream) {
		_, token := f.signIn(t, user)
		s, cs := f.streamOn(t, token)
		require.NotNil(t, s.ensureAccess(cs.Context()))
		s.subscriptions.Store("all", &subscriptionInfo{patterns: []string{"#"}})
		return s, cs
	}
	hears := func(s *streamSession, cs *captureStream, event events.Event) bool {
		n := len(cs.sent)
		s.handleBusEvent(event)
		return len(cs.sent) > n
	}
	const variable, session, account = "v1:platform:globalVariable", "v1:identity:authSession", "v1:accounts:account"

	member, outside, manager := f.person(t), f.person(t), f.person(t)
	for _, user := range []string{member, outside, manager} {
		belongs(user, "active")
	}
	_, err := f.engine.Execute(auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test")),
		fmt.Sprintf(`mutation updateUser(userId: %q, payload: {place: "manager"})`, manager))
	require.NoError(t, err)
	open, sent := listens(outside)
	leads, told := listens(manager)
	signedIn := events.NewEvent(events.TopicSessionOpened, events.KindMessage, map[string]any{})
	require.True(t, hears(open, sent, graphEvent(variable, variable+":a", map[string]any{"name": "a", "value": "b"})), "while they are on the team")
	require.True(t, hears(leads, told, signedIn))
	belongs(outside, "removed")
	belongs(manager, "removed")
	open.rankCtx, leads.rankCtx = nil, nil // the window is over

	s, cs := listens(outside)
	for name, one := range map[string]struct {
		*streamSession
		*captureStream
	}{"open before": {open, sent}, "opened after": {s, cs}} {
		assert.False(t, hears(one.streamSession, one.captureStream, graphEvent(variable, variable+":a", map[string]any{"name": "a", "value": "b"})), "%s: a setting", name)
		assert.False(t, hears(one.streamSession, one.captureStream, graphEvent(account, account+":self", map[string]any{"name": "Ours"})), "%s: the organization", name)
		assert.False(t, hears(one.streamSession, one.captureStream, graphEvent(session, session+":x", map[string]any{"userId": member})), "%s: a colleague's session", name)
		assert.False(t, hears(one.streamSession, one.captureStream, graphEvent("v1:identity:user", member, map[string]any{"displayName": "M", "active": true})), "%s: a colleague", name)
		assert.True(t, hears(one.streamSession, one.captureStream, graphEvent(session, session+":y", map[string]any{"userId": outside})), "%s: their own session", name)
		assert.True(t, hears(one.streamSession, one.captureStream, graphEvent("v1:identity:user", outside, map[string]any{"displayName": "O", "active": true})), "%s: themselves", name)
	}
	assert.False(t, hears(leads, told, signedIn), "what is no row, on the stream of somebody who was a Manager")
	in, heard := listens(member)
	assert.True(t, hears(in, heard, graphEvent(variable, variable+":a", map[string]any{"name": "a", "value": "b"})), "a member")
}
