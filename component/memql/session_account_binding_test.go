package memql

// The per-node memo of account switching's binding
// (session_account_binding.go), on a clock that is the test's.

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

type bindingClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *bindingClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *bindingClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// The memo does not grow without limit.
func TestTheBoundSessionCacheIsBounded(t *testing.T) {
	c := &boundSessionCache{}
	clock := &bindingClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	c.now = clock.now
	c.entries = map[string]boundSessionEntry{}
	for i := 0; i < boundSessionHardCap+500; i++ {
		c.entries[string(rune('a'+i%26))+time.Duration(i).String()] = boundSessionEntry{expires: clock.now().Add(time.Duration(i+1) * time.Millisecond), value: auth.SessionAccount{}}
	}
	c.mu.Lock()
	c.sweepLocked(clock.now())
	n := len(c.entries)
	c.mu.Unlock()
	require.LessOrEqual(t, n, boundSessionHardCap)
	clock.advance(time.Hour)
	c.mu.Lock()
	c.sweepLocked(clock.now())
	require.Empty(t, c.entries)
	c.mu.Unlock()
}
