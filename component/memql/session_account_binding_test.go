package memql

// The per-node memo of account switching's binding
// (session_account_binding.go), on a clock that is the test's.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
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

func switchRow(t *testing.T, e *MemQLEngine, session, account string) {
	t.Helper()
	_, err := e.database().ExecContext(context.Background(),
		`UPDATE session_account SET account_id = ?, set_by = 'chosen' WHERE session_id = ?`, account, session)
	require.NoError(t, err)
}

// An answer is kept for two seconds on this node and then read again: the
// bound on how long a lost announcement can leave a switch unseen here. The
// table, not the memo, is the truth: a row changed behind it shows after the
// window.
func TestABoundSessionAccountIsCachedForTwoSeconds(t *testing.T) {
	e := sessionAccountCast(t)
	clock := &bindingClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	e.boundSessions.now = clock.now
	ctx := context.Background()

	first, err := e.BoundSessionAccount(ctx, "sess-cache", "primary-owner", "")
	require.NoError(t, err)
	require.NotEqual(t, "client", first.Account, "the default is not the account the row is switched to below")

	switchRow(t, e, "sess-cache", "client")
	again, err := e.BoundSessionAccount(ctx, "sess-cache", "primary-owner", "")
	require.NoError(t, err)
	require.Equal(t, first, again, "within the window the memo answers")

	clock.advance(1900 * time.Millisecond)
	again, err = e.BoundSessionAccount(ctx, "sess-cache", "primary-owner", "")
	require.NoError(t, err)
	require.Equal(t, first, again)

	clock.advance(200 * time.Millisecond)
	fresh, err := e.BoundSessionAccount(ctx, "sess-cache", "primary-owner", "")
	require.NoError(t, err)
	require.Equal(t, "client", fresh.Account, "after two seconds the row is read again")

	// An entry answers only for the person it was read for.
	_, err = e.BoundSessionAccount(ctx, "sess-cache", "stranger", "")
	require.ErrorIs(t, err, ErrSessionAccountMismatch)
}

// A failed read is never kept: the next request reads again.
func TestABoundSessionAccountFailureIsNotCached(t *testing.T) {
	e := sessionAccountCast(t)
	ctx := context.Background()
	_, err := e.BoundSessionAccount(ctx, "", "primary-owner", "")
	require.Error(t, err)
	require.Empty(t, e.boundSessions.entries)
}

// A switch drops its own entry so the next request reads the row.
func TestForgetSessionAccountDropsTheEntry(t *testing.T) {
	e := sessionAccountCast(t)
	ctx := context.Background()
	first, err := e.BoundSessionAccount(ctx, "sess-forget", "primary-owner", "")
	require.NoError(t, err)

	switchRow(t, e, "sess-forget", "client")
	kept, err := e.BoundSessionAccount(ctx, "sess-forget", "primary-owner", "")
	require.NoError(t, err)
	require.Equal(t, first, kept)

	e.ForgetSessionAccount("v1:identity:authSession:sess-forget")
	fresh, err := e.BoundSessionAccount(ctx, "sess-forget", "primary-owner", "")
	require.NoError(t, err)
	require.Equal(t, "client", fresh.Account)
	e.ForgetSessionAccount("never-seen") // nothing to drop is not an error
}
