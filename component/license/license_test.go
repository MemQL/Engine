package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

const here = "0123456789abcdef0123456789abcdef"

func newKey(t *testing.T, name string) (Key, Keys) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Name: name, Private: private}, Keys{name: public}
}

func aLicense() License {
	return License{
		Licensor: "A licensor", Instance: here, Number: 3, Zone: "America/New_York",
		Stages: []Stage{
			{From: "2027-01-01", Apps: []string{"campaigns", "fleet"}},
			{From: "2027-04-01", Apps: []string{"fleet", "somethingNew"}},
			{From: "2027-07-01"},
		},
	}
}

func at(t *testing.T, moment string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, moment)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestALicenseIsReadAsItWasSigned(t *testing.T) {
	key, keys := newKey(t, "one")
	text := Sign(key, aLicense())
	if !strings.HasPrefix(text, "memql-license-v1\n") {
		t.Fatalf("the text begins with %.30q", text)
	}
	got, err := Read(text, keys, here)
	if err != nil {
		t.Fatal(err)
	}
	if got.Licensor != "A licensor" || got.Instance != here || got.Number != 3 || got.Zone != "America/New_York" || got.Key != "one" || len(got.Stages) != 3 {
		t.Fatalf("read %+v", got)
	}
	// An unknown name is kept, for whoever shows the license.
	if got.Stages[1].Apps[1] != "somethingNew" {
		t.Fatalf("read %+v", got.Stages)
	}
}

// A stage begins at 00:00 in the license's own time zone, whatever the node's is, and the
// next one ends it.
func TestAStageBeginsAtMidnightInItsZone(t *testing.T) {
	key, keys := newKey(t, "one")
	l, err := Read(Sign(key, aLicense()), keys, here)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		moment           string
		campaigns, fleet bool
	}{
		{"2027-01-01T04:59:59Z", false, false}, // before the first stage: nothing
		{"2027-01-01T05:00:00Z", true, true},
		{"2027-04-01T03:59:59Z", true, true}, // summer time by then
		{"2027-04-01T04:00:00Z", false, true},
		{"2027-07-01T03:59:59Z", false, true},
		{"2027-07-01T04:00:00Z", false, false},
		{"2040-01-01T00:00:00Z", false, false},
	} {
		if got := l.Names("campaigns", at(t, c.moment)); got != c.campaigns {
			t.Errorf("campaigns at %s: %t", c.moment, got)
		}
		if got := l.Names("fleet", at(t, c.moment)); got != c.fleet {
			t.Errorf("fleet at %s: %t", c.moment, got)
		}
	}
	if (License{}).Names("fleet", time.Now()) {
		t.Error("a license that was not read names nothing")
	}
}

// Where a clock is put forward at midnight there is no 00:00 on that day. The stage begins
// with the day all the same.
func TestAStageBeginsOnADayWithoutMidnight(t *testing.T) {
	key, keys := newKey(t, "one")
	l := aLicense()
	l.Zone, l.Stages = "America/Sao_Paulo", []Stage{{From: "2018-11-04", Apps: []string{"fleet"}}}
	read, err := Read(Sign(key, l), keys, here)
	if err != nil {
		t.Fatal(err)
	}
	if read.Names("fleet", at(t, "2018-11-04T02:59:59Z")) || !read.Names("fleet", at(t, "2018-11-04T03:00:00Z")) {
		t.Error("the stage does not begin with its day")
	}
}

func TestABrokenLicenseIsRefused(t *testing.T) {
	key, keys := newKey(t, "one")
	other, _ := newKey(t, "one")
	unnamed, _ := newKey(t, "two")
	with := func(change func(*License)) string {
		l := aLicense()
		change(&l)
		return Sign(key, l)
	}
	good := Sign(key, aLicense())
	for name, text := range map[string]string{
		"nothing":                       "",
		"another word":                  strings.Replace(good, "memql-license-v1", "memql-license-v2", 1),
		"no signature":                  good[:strings.LastIndex(strings.TrimSpace(good), "\n")+1],
		"something after it":            good + "x",
		"a space before it":             " " + good,
		"another day":                   strings.Replace(good, "2027-07-01", "2029-07-01", 1),
		"another key of the same name":  Sign(other, aLicense()),
		"a key that is not on the list": Sign(unnamed, aLicense()),
		"another instance":              with(func(l *License) { l.Instance = strings.Repeat("f", 32) }),
		"no instance":                   with(func(l *License) { l.Instance = "" }),
		"no licensor":                   with(func(l *License) { l.Licensor = " " }),
		"no number":                     with(func(l *License) { l.Number = 0 }),
		"an unknown time zone":          with(func(l *License) { l.Zone = "Mars/Olympus" }),
		"no time zone":                  with(func(l *License) { l.Zone = "" }),
		"the node's own time zone":      with(func(l *License) { l.Zone = "Local" }),
		"no stage":                      with(func(l *License) { l.Stages = nil }),
		"stages out of order":           with(func(l *License) { l.Stages[0], l.Stages[1] = l.Stages[1], l.Stages[0] }),
		"two stages of one day":         with(func(l *License) { l.Stages[1].From = l.Stages[0].From }),
		"no day":                        with(func(l *License) { l.Stages[0].From = "2027-02-30" }),
		"a day in short":                with(func(l *License) { l.Stages[0].From = "2027-1-1" }),
		"an app without a name":         with(func(l *License) { l.Stages[0].Apps = []string{""} }),
		"too long":                      with(func(l *License) { l.Stages[0].Apps = []string{strings.Repeat("a", 64<<10)} }),
	} {
		if l, err := Read(text, keys, here); err == nil {
			t.Errorf("%s: read as %+v", name, l)
		} else if l.Names("campaigns", at(t, "2027-02-01T00:00:00Z")) {
			t.Errorf("%s: it opens something", name)
		}
	}
	if _, err := Read(good, nil, here); err == nil {
		t.Error("without a key it is read")
	}
}

// Whatever byte is changed, nothing is read.
func TestAChangedByteIsRefused(t *testing.T) {
	key, keys := newKey(t, "one")
	good := Sign(key, aLicense())
	for i := range len(good) {
		for _, change := range []byte{1, 0x20, 0x80} {
			changed := []byte(good)
			changed[i] ^= change
			if _, err := Read(string(changed), keys, here); err == nil {
				t.Fatalf("read with byte %d changed: %q", i, changed)
			}
		}
	}
	for i := range len(good) + 1 {
		for _, more := range []string{"\r", "\n", " ", "=", "A"} {
			if _, err := Read(good[:i]+more+good[i:], keys, here); err == nil {
				t.Fatalf("read with %q more at %d", more, i)
			}
		}
	}
}

// What is signed is checked before it is read: a text that nobody signed says nothing of
// what is wrong in it.
func TestTheSignatureIsCheckedFirst(t *testing.T) {
	_, keys := newKey(t, "one")
	stranger, _ := newKey(t, "one")
	l := aLicense()
	l.Zone = "Mars/Olympus"
	if _, err := Read(Sign(stranger, l), keys, here); err == nil || strings.Contains(err.Error(), "zone") {
		t.Fatalf("it says %v", err)
	}
}

// While keys are changed the list has two, and a license by either is read.
func TestALicenseIsReadWithAnyKeyOfTheList(t *testing.T) {
	before, keys := newKey(t, "before")
	after, more := newKey(t, "after")
	keys["after"] = more["after"]
	for _, key := range []Key{before, after} {
		if l, err := Read(Sign(key, aLicense()), keys, here); err != nil || l.Key != key.Name {
			t.Errorf("%s: %+v, %v", key.Name, l, err)
		}
	}
	// The name is part of what is signed: a key does not sign under another's name.
	if _, err := Read(Sign(Key{Name: "after", Private: before.Private}, aLicense()), keys, here); err == nil {
		t.Error("a license is read whose key has another name")
	}
}

func TestAnErrorHoldsNothingOfTheText(t *testing.T) {
	key, keys := newKey(t, "one")
	l := aLicense()
	l.Zone = "Secret/Place"
	_, err := Read(Sign(key, l), keys, here)
	if err == nil || strings.Contains(err.Error(), "Secret") || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(key.Private)) {
		t.Fatalf("it says %v", err)
	}
}

// An image holds the program alone, without the time zones of a system.
func TestTheTimeZonesAreInTheProgram(t *testing.T) {
	source, err := os.ReadFile("license.go")
	if err != nil || !strings.Contains(string(source), `_ "time/tzdata"`) {
		t.Fatalf("license.go does not bring the time zones: %v", err)
	}
}
