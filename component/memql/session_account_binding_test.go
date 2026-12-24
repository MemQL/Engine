package memql

// The per-node memos of account switching's binding: front_door_account.go and
// session_account_binding.go, on a clock that is the test's. The door tests
// read through a stand-in so the read count is the test's too.

import (
	"context"
	"errors"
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

func newDoorEngine(read func(context.Context) (map[string]string, error)) (*MemQLEngine, *bindingClock) {
	clock := &bindingClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	e := &MemQLEngine{}
	e.liveDoors.read = read
	e.liveDoors.now = clock.now
	return e, clock
}

// A door is looked up in a set read at most once a minute, whoever asks and
// however often: a header a stranger chooses must not cost a read.
func TestALiveDoorIsReadAtMostOnceAMinute(t *testing.T) {
	reads := 0
	e, clock := newDoorEngine(func(context.Context) (map[string]string, error) {
		reads++
		return map[string]string{"memql.acme.test": "acme"}, nil
	})
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		require.True(t, e.LiveDoorAccount(ctx, "acme"))
		require.False(t, e.LiveDoorAccount(ctx, "nobody"))
	}
	require.Equal(t, 1, reads)
	require.True(t, e.LiveDoorAccount(ctx, "v1:accounts:account:acme"), "the canonical spelling is the same account")
	require.False(t, e.LiveDoorAccount(ctx, ""), "an empty account is never a door")
	require.Equal(t, "acme", e.DoorAccountForHost(ctx, "app.memql.acme.test"))
	require.Equal(t, "acme", e.DoorAccountForHost(ctx, "API.MEMQL.ACME.TEST:443"))
	require.Empty(t, e.DoorAccountForHost(ctx, "id.memql.acme.test"))
	require.Empty(t, e.DoorAccountForHost(ctx, "example.com"))
	require.Equal(t, 1, reads)

	clock.advance(59 * time.Second)
	require.True(t, e.LiveDoorAccount(ctx, "acme"))
	require.Equal(t, 1, reads)
	clock.advance(2 * time.Second)
	require.True(t, e.LiveDoorAccount(ctx, "acme"))
	require.Equal(t, 2, reads)
}

// A refresh that fails keeps the last good set and does not extend its life:
// the next caller tries again.
func TestAFailedDoorRefreshKeepsTheLastSet(t *testing.T) {
	reads, fail := 0, false
	e, clock := newDoorEngine(func(context.Context) (map[string]string, error) {
		reads++
		if fail {
			return nil, errors.New("database unreachable")
		}
		return map[string]string{"memql.acme.test": "acme"}, nil
	})
	ctx := context.Background()
	require.True(t, e.LiveDoorAccount(ctx, "acme"))

	clock.advance(2 * time.Minute)
	fail = true
	require.True(t, e.LiveDoorAccount(ctx, "acme"), "the last good set still answers")
	require.Equal(t, 2, reads)
	require.True(t, e.LiveDoorAccount(ctx, "acme"))
	require.Equal(t, 3, reads, "a failure did not extend the set's lifetime, so the next caller reads again")

	fail = false
	require.True(t, e.LiveDoorAccount(ctx, "acme"))
	require.Equal(t, 4, reads)
	require.True(t, e.LiveDoorAccount(ctx, "acme"))
	require.Equal(t, 4, reads, "a good read is believed for a minute again")
}

// A caller that turns a request away from a host that is no door's is told when nobody
// can say that: the host is not in the set, and the set could not be read. A host that
// could be no door's is told so whatever the set says.
func TestAHostIsNoDoorsOnlyByASetThatWasRead(t *testing.T) {
	unread := errors.New("database unreachable")
	failure := unread
	e, clock := newDoorEngine(func(context.Context) (map[string]string, error) {
		return map[string]string{"memql.acme.test": "acme"}, failure
	})
	told := func(host, account string, err error) {
		t.Helper()
		got, gotErr := e.DoorAccountAt(context.Background(), host)
		require.Equal(t, account, got, host)
		require.Equal(t, err, gotErr, host)
	}
	const acme, ghost = "api.memql.acme.test", "api.memql.ghost.test"
	told(acme, "", unread)
	told("app.memql.acme.test", "", unread)
	for _, host := range []string{"", "example.com", "id.memql.acme.test", "memql.acme.test"} {
		told(host, "", nil)
	}

	failure = nil
	told(acme, "acme", nil)
	told(ghost, "", nil)

	failure = unread
	clock.advance(2 * time.Minute)
	told(acme, "acme", nil) // the last good set still answers
	told(ghost, "", unread)

	e = nil
	told(acme, "", nil)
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
