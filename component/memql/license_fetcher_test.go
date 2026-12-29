package memql

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/MemQL/Engine/component/license"
)

// A node asks until it worked once, later and later, and from then on at the instance's minute.
// Of tries that fail alike one is kept.
func TestTheFetcherAsksUntilItWorkedOnceAndThenEveryHour(t *testing.T) {
	settings := license.Settings{Instance: "instance-of-this-test-0001"}
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(settings.Minute()) * time.Minute)
	type said struct {
		text string
		err  error
	}
	unreachable, database := errors.New("nobody there"), errors.New("no database")
	answers := []said{{"", unreachable}, {"", unreachable}, {"", fmt.Errorf("%w: status 404", license.ErrRefused)}, {"bad", nil}, {"bad", nil}, {"good", nil}, {"good", nil}, {"", unreachable}, {"good", nil}}
	var waited []time.Duration
	var kept []string
	leads := []bool{false, false}
	ctx, stop := context.WithCancel(context.Background())
	f := NewLicenseFetcher(&MemQLEngine{}, settings, func() bool {
		if len(leads) == 0 {
			return true
		}
		leads = leads[1:]
		return false
	}, slog.New(slog.DiscardHandler))
	f.now = func() time.Time { return now }
	f.wait = func(_ context.Context, d time.Duration) { waited, now = append(waited, d), now.Add(d) }
	f.fetch = func(context.Context) (string, error) {
		if len(answers) == 0 {
			stop()
			return "", context.Canceled
		}
		next := answers[0]
		answers = answers[1:]
		return next.text, next.err
	}
	broken := true
	f.keep = func(_ context.Context, text, outcome string, _ time.Time) (string, error) {
		if text == "bad" {
			outcome = LicenseUnreadable
		}
		if text == "good" && broken {
			broken = false
			return "", database
		}
		kept = append(kept, outcome)
		return outcome, nil
	}
	started := false
	assert.NoError(t, f.run(ctx, func() { started = true }))
	assert.True(t, started)
	s := time.Second
	assert.Equal(t, []time.Duration{3 * s, 3 * s, 3 * s, 6 * s, 12 * s, 24 * s, 48 * s, 96 * s}, waited[:8], "two waits for the lead, then six tries that did not work")
	assert.Less(t, waited[8], time.Hour, "to the minute of the instance")
	assert.Equal(t, []time.Duration{time.Hour, time.Hour}, waited[9:11], "also after one that failed")
	assert.Equal(t, []string{LicenseUnreachable, LicenseRefused, LicenseUnreadable, LicenseFetched, LicenseUnreachable, LicenseFetched}, kept)
}

func TestTheFetcherWaitsAtMostFiveMinutesBetweenTwoTries(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	f := NewLicenseFetcher(&MemQLEngine{}, license.Settings{Instance: "a"}, func() bool { return true }, nil)
	now := time.Now()
	var kept int
	var longest time.Duration
	f.now = func() time.Time { return now }
	f.wait = func(_ context.Context, d time.Duration) { longest, now = max(longest, d), now.Add(d) }
	tries := 0
	f.fetch = func(context.Context) (string, error) {
		if tries++; tries == 60 {
			stop()
		}
		return "", errors.New("nobody there")
	}
	f.keep = func(context.Context, string, string, time.Time) (string, error) {
		kept++
		return LicenseUnreachable, nil
	}
	assert.NoError(t, f.run(ctx, func() {}))
	assert.Equal(t, 5*time.Minute, longest)
	assert.Equal(t, 5, kept, "once an hour in more than four hours")
}
