package memql

// A switch announces itself (account switching;
// session_account_announce.go). The announcement's wire (routing rule, bridge,
// stream close) is tested where it lives.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/events"
)

// Only the real kind is an announcement, and a heard one drops this node's
// memo so the next HTTP request reads the row (no database needed).
func TestAnAnnouncementDropsTheNodesMemoOfTheSession(t *testing.T) {
	e := &MemQLEngine{}
	bus := events.NewBus()
	t.Cleanup(bus.Close)
	e.SetEventBus(bus)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.StartSessionAccountSubscriber(ctx)

	seed := func() {
		e.boundSessions.mu.Lock()
		e.boundSessions.entries = map[string]boundSessionEntry{
			"s1": {userID: "u", value: auth.SessionAccount{Account: "a"}, expires: time.Now().Add(time.Minute)},
			"s2": {userID: "u", value: auth.SessionAccount{Account: "a"}, expires: time.Now().Add(time.Minute)},
		}
		e.boundSessions.mu.Unlock()
	}
	has := func(sid string) bool {
		e.boundSessions.mu.Lock()
		defer e.boundSessions.mu.Unlock()
		_, ok := e.boundSessions.entries[sid]
		return ok
	}
	seed()
	bus.Publish(events.NewEvent(events.TopicSessionAccountChangedFor("s1"), events.KindMessage, map[string]any{"sessionId": "s1"}))
	time.Sleep(100 * time.Millisecond)
	require.True(t, has("s1"), "an event of the wrong kind dropped a memo")

	e.PublishSessionAccountChanged("s1", "u")
	require.Eventually(t, func() bool { return !has("s1") }, 2*time.Second, 10*time.Millisecond)
	require.True(t, has("s2"), "another session's memo was dropped")
}
