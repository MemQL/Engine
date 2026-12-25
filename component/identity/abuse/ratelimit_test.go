package abuse

import (
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

func TestIPRateLimiterBouncesAfterPerHourCalls(t *testing.T) {
	const perHour = 10
	l := NewIPRateLimiter(perHour, nil)
	ip := "203.0.113.42"

	// First perHour calls should all be allowed (full bucket).
	for i := 0; i < perHour; i++ {
		ok, _ := l.Allow(ip)
		if !ok {
			t.Fatalf("call %d unexpectedly rate-limited", i+1)
		}
	}

	// The (perHour+1)th call should be rejected.
	ok, retry := l.Allow(ip)
	if ok {
		t.Fatalf("call %d unexpectedly allowed; expected rate-limit", perHour+1)
	}
	if retry < 1 {
		t.Errorf("retryAfter = %d, expected at least 1 second", retry)
	}
}

func TestIPRateLimiterDifferentIPsHaveSeparateBuckets(t *testing.T) {
	l := NewIPRateLimiter(2, nil)

	ok1, _ := l.Allow("203.0.113.1")
	ok2, _ := l.Allow("203.0.113.2")
	if !ok1 || !ok2 {
		t.Fatalf("first call from each IP should succeed: %v %v", ok1, ok2)
	}
	ok1b, _ := l.Allow("203.0.113.1")
	ok2b, _ := l.Allow("203.0.113.2")
	if !ok1b || !ok2b {
		t.Fatalf("second call from each IP should succeed: %v %v", ok1b, ok2b)
	}
	// Now both buckets should be empty.
	ok1c, _ := l.Allow("203.0.113.1")
	ok2c, _ := l.Allow("203.0.113.2")
	if ok1c || ok2c {
		t.Fatalf("third call from each IP should be limited: %v %v", ok1c, ok2c)
	}
}

func TestIPRateLimiterDisabledWhenPerHourZero(t *testing.T) {
	l := NewIPRateLimiter(0, nil)
	for i := 0; i < 1000; i++ {
		ok, _ := l.Allow("203.0.113.99")
		if !ok {
			t.Fatalf("disabled limiter rejected call %d", i)
		}
	}
}

// A limit for each minute fills up again within a minute, and never holds more than
// that. What it counts by is whatever the caller names, as long as it names it.
func TestRateLimiterFillsUpAgainWithinItsWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewRateLimiter(20, time.Minute, nil)
		allowed := func() (n int) {
			for range 50 {
				if ok, _ := l.Allow("ana"); ok {
					n++
				}
			}
			return n
		}
		if n := allowed(); n != 20 {
			t.Fatalf("%d of 50 calls at one moment were allowed, want 20", n)
		}
		if ok, retry := l.Allow("ana"); ok || retry != 3 {
			t.Fatalf("the next call: allowed %v, again in %d seconds; want one more in 3", ok, retry)
		}
		if ok, _ := l.Allow("bo"); !ok {
			t.Fatal("somebody else has a budget of their own")
		}
		time.Sleep(3 * time.Second)
		if n := allowed(); n != 1 {
			t.Fatalf("%d calls were allowed after 3 seconds, want 1", n)
		}
		time.Sleep(10 * time.Minute)
		if n := allowed(); n != 20 {
			t.Fatalf("%d calls were allowed after ten minutes, want 20", n)
		}
	})
}

// A call that turns out not to count is given back: it is there for the next one, and
// a budget holds no more than its limit for it.
func TestWhatIsGivenBackIsThereAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewRateLimiter(2, time.Hour, nil)
		for range 100 {
			if ok, _ := l.Allow("ana"); !ok {
				t.Fatal("a call was not allowed, and each was given back")
			}
			l.GiveBack("ana")
		}
		l.GiveBack("ana")
		l.GiveBack("somebody who never called")
		for n, want := range []bool{true, true, false} {
			if ok, _ := l.Allow("ana"); ok != want {
				t.Errorf("call %d: allowed %v, want %v", n+1, ok, want)
			}
		}
		l.GiveBack("ana")
		if ok, _ := l.Allow("ana"); !ok {
			t.Error("what was given back is not there")
		}
	})
	for _, l := range []*IPRateLimiter{nil, NewRateLimiter(0, time.Hour, nil)} {
		l.GiveBack("ana") // which limits nothing
	}
}

// A budget is not back before its time because the map of all of them was swept: a
// bucket stays for as long as its window, and for two hours at least.
func TestTheSweepKeepsABucketAsLongAsItsWindow(t *testing.T) {
	for _, tc := range []struct {
		window, later time.Duration
		kept          bool
	}{
		{24 * time.Hour, 23 * time.Hour, true},
		{24 * time.Hour, 25 * time.Hour, false},
		{time.Minute, time.Hour, true},
		{time.Minute, 3 * time.Hour, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := NewRateLimiter(1, tc.window, nil)
			l.Allow("ana")
			time.Sleep(tc.later)
			for n := range ipRateLimiterMaxBuckets {
				l.Allow(strconv.Itoa(n)) // the last of them finds the map full
			}
			if _, kept := l.buckets["ana"]; kept != tc.kept {
				t.Errorf("%v after a call within a window of %v the bucket is there: %v, want %v", tc.later, tc.window, kept, tc.kept)
			}
		})
	}
}
