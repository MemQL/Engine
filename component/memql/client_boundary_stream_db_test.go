package memql

// OPEN STREAMS. A stream lives for minutes or hours, and the memo it answers
// its live events from would keep what the client boundary read about its
// person for that long. So:
//
//   - a stream the boundary may judge (boundaryMayJudge) answers each event
//     from a child memo at most two seconds old (recentAccountScopeMemo): a
//     place given or taken on any replica reaches its open streams within
//     seconds, and a read that failed is the answer for one window only;
//   - a stream a person's own sign-in opened is their own session at fan-out
//     (auth.CarryOwnSession), so their events are judged by the role their
//     sign-in resolved, as their requests are, with no stored-role read;
//   - a stream the boundary never judges keeps its one memo for the stream's
//     life and reads nothing more;
//   - the account directory is never kept for a stream's life
//     (accountScopeMemo.directoryHolder).
//
// The tests that cross replicas seed and change rows through engine A and read
// through engine B, two engines over one Postgres sharing no memory.

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// recentAccountScopeMemo hands every event of one window the same child,
// replaces it once it is older than the window, and never makes a child the
// next caller would mistake for a stream's own memo.
func TestTheStreamMemosChildLastsOneWindow(t *testing.T) {
	e := &MemQLEngine{}
	stream := &accountScopeMemo{engine: e, stream: true}
	now := time.Now()

	first := recentAccountScopeMemo(stream, now)
	require.NotNil(t, first)
	require.NotSame(t, stream, first, "the child is a memo of its own")
	require.Same(t, e, first.engine, "the child answers through the stream's engine")
	require.False(t, first.stream, "the child holds what it reads itself, the directory included")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge/2)), "within the window")
	require.Same(t, first, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge)), "at exactly the window it is still at most that old")
	second := recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond))
	require.NotSame(t, first, second, "older than the window, the child is replaced")
	require.Same(t, second, recentAccountScopeMemo(stream, now.Add(subscriptionBoundaryMaxAge+time.Millisecond)))
	require.NotSame(t, second, recentAccountScopeMemo(stream, now), "a time before the child's is no age the child can vouch for")
	require.Nil(t, recentAccountScopeMemo(nil, now))

	// Concurrent askers of one window share one child.
	fresh := &accountScopeMemo{engine: e, stream: true}
	var wg sync.WaitGroup
	children := make([]*accountScopeMemo, 16)
	for i := range children {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			children[i] = recentAccountScopeMemo(fresh, now)
		}(i)
	}
	wg.Wait()
	for _, child := range children {
		require.Same(t, children[0], child)
	}
}
