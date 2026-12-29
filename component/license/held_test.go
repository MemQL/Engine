package license

import (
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
		if err := h.Take(step.text, time.Time{}); (err != nil) != step.bad {
			t.Errorf("%s: %v", step.what, err)
		}
		for _, app := range []string{"shop", "mail"} {
			if h.Names(app, at) != (app == step.names) {
				t.Errorf("%s: %s is %t", step.what, app, h.Names(app, at))
			}
		}
	}
	if held, has := h.License(); !has || held.Number != 4 {
		t.Errorf("it holds %v", held)
	}
}

// A no counts once there is a license, or once it was asked for in vain for an hour.
func TestANoCountsWhenTheFirstFetchHadItsChance(t *testing.T) {
	key, keys := newKey(t, "one")
	const here = "instance-of-this-test-0001"
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	h := Hold(Settings{Instance: here, Keys: keys})
	for _, step := range []struct {
		what    string
		without time.Time
		settled bool
	}{
		{"nobody asked yet", time.Time{}, false},
		{"for a minute", at.Add(-time.Minute), false},
		{"for an hour", at.Add(-time.Hour), true},
		{"by a clock that was a little ahead", at.Add(time.Minute), false},
		{"by a clock that was far ahead", at.Add(48 * time.Hour), true},
		{"asked anew", at, false},
	} {
		if err := h.Take("", step.without); err != nil || h.Settled(at) != step.settled {
			t.Errorf("%s: settled %t, %v", step.what, h.Settled(at), err)
		}
	}
	if err := h.Take(Sign(key, License{Licensor: "a", Instance: here, Number: 1, Zone: "UTC", Stages: []Stage{{From: "2027-01-01"}}}), at); err != nil || !h.Settled(at) {
		t.Errorf("with a license that names nothing: %v", err)
	}
}
