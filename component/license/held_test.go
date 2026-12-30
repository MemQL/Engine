package license

import (
	"slices"
	"testing"
	"time"
)

func TestANodeGoesByTheHighestNumberThatItHasRead(t *testing.T) {
	key, keys := newKey(t, "one")
	other, _ := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	text := func(key Key, number int64, instance string, apps ...string) string {
		return Sign(key, License{Licensor: "a", Instance: instance, Number: number, Zone: "UTC", Stages: []Stage{{From: "2027-01-01", Apps: apps}}})
	}
	h := Hold(Settings{Instance: here, Keys: keys})
	for _, step := range []struct {
		what, text string
		bad        bool
		names      string
	}{
		{"nothing is stored", "", false, ""},
		{"another instance's", text(key, 9, "instance-of-this-test-0002", "shop"), true, ""},
		{"signed by somebody else", text(other, 9, here, "shop"), true, ""},
		{"the first", text(key, 3, here, "shop"), false, "shop"},
		{"a lower number", text(key, 2, here, "mail"), false, "shop"},
		{"the same number again", text(key, 3, here, "mail"), false, "shop"},
		{"a changed byte", text(key, 5, here, "mail") + " ", true, "shop"},
		{"none any more", "", false, "shop"},
		{"a higher number", text(key, 4, here, "mail"), false, "mail"},
	} {
		if err := h.Take(Reading{Now: at, Text: step.text}); (err != nil) != step.bad {
			t.Errorf("%s: %v", step.what, err)
		}
		for _, app := range []string{"shop", "mail"} {
			if h.Names(app) != (app == step.names) {
				t.Errorf("%s: %s is %t", step.what, app, h.Names(app))
			}
		}
	}
	if held, has := h.License(); !has || held.Number != 4 {
		t.Errorf("it holds %v", held)
	}
}

// Only the clock of the database counts. That of the node is five years off here, either way.
func TestTheStageGoesByTheClockOfTheDatabase(t *testing.T) {
	key, keys := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	day := func(at time.Time) string { return at.Format("2006-01-02") }
	for _, off := range []int{-5, 5} {
		now := time.Now().UTC().AddDate(off, 0, 0)
		text := Sign(key, License{Licensor: "a", Instance: here, Number: 1, Zone: "UTC", Stages: []Stage{
			{From: day(now.AddDate(0, -1, 0)), Apps: []string{"before"}}, {From: day(now.AddDate(0, 0, -1)), Apps: []string{"today"}}, {From: day(now.AddDate(0, 1, 0)), Apps: []string{"after"}}}})
		h := Hold(Settings{Instance: here, Keys: keys})
		if h.Names("today") || h.Settled() {
			t.Error("it knows something before it has read")
		}
		if err := h.Take(Reading{Now: now, Text: text}); err != nil {
			t.Fatal(err)
		}
		if h.Names("before") || !h.Names("today") || h.Names("after") {
			t.Errorf("%d years off it is another stage", off)
		}
		// The clock was wrong when it was read, and is right at the next reading.
		_ = h.Take(Reading{Now: now.AddDate(0, 2, 0), Text: text})
		if !h.Names("after") {
			t.Error("it stays with the reading before")
		}
		_ = h.Take(Reading{Now: now, Text: text})
		if !h.Names("today") {
			t.Error("a clock that ran ahead for a moment is remembered")
		}
	}
}

func TestTimeRunsOnBetweenTwoReadings(t *testing.T) {
	key, keys := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	h := Hold(Settings{Instance: here, Keys: keys})
	midnight := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	_ = h.Take(Reading{Now: midnight.Add(-50 * time.Millisecond), Text: Sign(key, License{Licensor: "a", Instance: here, Number: 1, Zone: "UTC",
		Stages: []Stage{{From: "2027-01-01"}, {From: "2027-01-02", Apps: []string{"shop"}}}})})
	time.Sleep(60 * time.Millisecond)
	if !h.Names("shop") {
		t.Error("the day begins at the next reading")
	}
}

// Without a license a no counts once one was asked for in vain for an hour without a break.
func TestANoCountsWhenTheFirstFetchHadItsChance(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	h := Hold(Settings{Instance: "instance-of-this-test-0001"})
	for _, step := range []struct {
		what             string
		without, checked time.Time
		settled          bool
	}{
		{"nobody asked yet", time.Time{}, time.Time{}, false},
		{"for a minute", now.Add(-time.Minute), now, false},
		{"for an hour", now.Add(-time.Hour), now.Add(-time.Minute), true},
		{"a year ago, and nobody asked since", now.AddDate(-1, 0, 0), now.AddDate(-1, 0, 0).Add(time.Hour), false},
		{"the last try is three hours old", now.Add(-5 * time.Hour), now.Add(-3 * time.Hour), false},
		{"since a day in the future", now.AddDate(1, 0, 0), now, false},
		{"tried on a day in the future", now.Add(-5 * time.Hour), now.AddDate(1, 0, 0), false},
	} {
		if err := h.Take(Reading{Now: now, CheckedAt: step.checked, WithoutSince: step.without}); err != nil || h.Settled() != step.settled {
			t.Errorf("%s: settled %t, %v", step.what, h.Settled(), err)
		}
	}
}

// A node that starts with a license in its last stage may have missed the next one.
func TestALastStageCountsAfterOneAnswerInThisStart(t *testing.T) {
	key, keys := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	text := func(stages ...Stage) string {
		return Sign(key, License{Licensor: "a", Instance: here, Number: 1, Zone: "UTC", Stages: stages})
	}
	first, last := Stage{From: "2027-01-01", Apps: []string{"shop"}}, Stage{From: "2027-02-01"}
	for what, c := range map[string]struct {
		text    string
		then    Reading
		settled bool
	}{
		"no try yet":        {text(first, last), Reading{Now: now.Add(time.Minute), CheckedAt: now.Add(-time.Hour)}, false},
		"one try":           {text(first, last), Reading{Now: now.Add(time.Minute), CheckedAt: now.Add(time.Second), Answered: true}, true},
		"one in vain":       {text(first, last), Reading{Now: now.Add(time.Minute), CheckedAt: now.Add(time.Second)}, false},
		"an old answer":     {text(first, last), Reading{Now: now.Add(time.Minute), CheckedAt: now.Add(-time.Hour), Answered: true}, false},
		"an hour":           {text(first, last), Reading{Now: now.Add(time.Hour), CheckedAt: now.Add(-time.Hour)}, true},
		"a stage before it": {text(first, Stage{From: "2027-04-01"}), Reading{Now: now}, true},
		"the only stage":    {text(first), Reading{Now: now}, true},
	} {
		h := Hold(Settings{Instance: here, Keys: keys})
		_ = h.Take(Reading{Now: now, Text: c.text, CheckedAt: now.Add(-time.Hour)})
		_ = h.Take(c.then)
		if h.Settled() != c.settled {
			t.Errorf("%s: settled %t", what, h.Settled())
		}
	}

	// An answer stays one when the next try is in vain.
	h := Hold(Settings{Instance: here, Keys: keys})
	for minutes, r := range []Reading{{Text: text(first, last)}, {Answered: true}, {}} {
		r.Now = now.Add(time.Duration(minutes) * time.Minute)
		r.CheckedAt = r.Now
		_ = h.Take(r)
		if h.Settled() != (minutes > 0) {
			t.Errorf("after %d tries: settled %t", minutes, h.Settled())
		}
	}
}

// What an instance has had is known by the stages that have begun, and by no later one.
func TestWhatALicenseNamedBeforeIsKnown(t *testing.T) {
	key, keys := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	h := Hold(Settings{Instance: here, Keys: keys})
	if h.NamedBefore("shop") {
		t.Error("it knows something before it has read")
	}
	text := Sign(key, License{Licensor: "a", Instance: here, Number: 1, Zone: "UTC",
		Stages: []Stage{{From: "2027-01-01", Apps: []string{"shop"}}, {From: "2027-02-01"}, {From: "2027-03-01", Apps: []string{"mail"}}}})
	for day, want := range map[string][]string{"2026-12-31": nil, "2027-01-01": {"shop"}, "2027-02-10": {"shop"}, "2027-03-01": {"shop", "mail"}} {
		now, _ := time.Parse("2006-01-02", day)
		if err := h.Take(Reading{Now: now, Text: text}); err != nil {
			t.Fatal(err)
		}
		for _, app := range []string{"shop", "mail"} {
			if got := h.NamedBefore(app); got != slices.Contains(want, app) {
				t.Errorf("on %s: %s: %t", day, app, got)
			}
		}
	}
}
