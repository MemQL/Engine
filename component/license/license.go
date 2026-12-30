// Package license reads and writes a license: a signed text that says which apps an instance
// has, from which day on. It knows no app. What a name in it opens is the program's to say
// (component/auth, instance_apps.go).
package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // an image holds the program alone, without the time zones of a system
)

const (
	firstWord = "memql-license-v1"
	dayForm   = "2006-01-02"

	// MaxText is the most bytes that a license has.
	MaxText = 64 << 10
)

// License is what a license says. One comes from Read; any other names nothing.
type License struct {
	Licensor string  `json:"licensor"`
	Instance string  `json:"instance"`
	Number   int64   `json:"number"` // a higher one replaces a lower one
	Zone     string  `json:"timeZone"`
	Stages   []Stage `json:"stages"`
	Key      string  `json:"key"` // the name of the key that signed it

	zone *time.Location
}

// Stage is what the instance has from 00:00 of a day on, in the license's time zone, until
// the next stage begins. One without apps leaves the core.
type Stage struct {
	From string   `json:"from"` // "2027-01-31"
	Apps []string `json:"apps"`
}

// Key signs. Keys are the public ones that an instance reads with, by name.
type (
	Key struct {
		Name    string
		Private ed25519.PrivateKey
	}
	Keys map[string]ed25519.PublicKey
)

// Sign is the text of a license: the first word, what it says on one line, and the signature
// over both. Check says first whether an instance would read it.
func Sign(key Key, l License) string {
	l.Key = key.Name
	said, _ := json.Marshal(l) // strings and numbers alone
	signed := firstWord + "\n" + string(said) + "\n"
	return signed + base64.StdEncoding.EncodeToString(ed25519.Sign(key.Private, []byte(signed))) + "\n"
}

var (
	errNotSigned = errors.New("no key of the list has signed the license as it is")
	errUnread    = errors.New("the license is signed and can not be read")
	errElsewhere = errors.New("the license is for another instance")
	errTooLong   = errors.New("the license is too long")
)

// Read is the license in a text, for this instance. The bytes are checked as they came before
// anything in them is read. An error holds nothing of the text.
func Read(text string, keys Keys, instance string) (License, error) {
	if len(text) > MaxText {
		return License{}, errTooLong
	}
	line, whole := strings.CutSuffix(text, "\n")
	cut := strings.LastIndexByte(line, '\n') + 1
	signed, encoded := text[:cut], line[cut:]
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if !whole || err != nil || base64.StdEncoding.EncodeToString(signature) != encoded { // it skips line ends
		return License{}, errNotSigned
	}
	name, found := "", false
	for of, key := range keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, []byte(signed), signature) {
			name, found = of, true
		}
	}
	if !found {
		return License{}, errNotSigned
	}

	said, ok := strings.CutPrefix(signed, firstWord+"\n")
	if !ok {
		return License{}, errUnread
	}
	var l License
	decoder := json.NewDecoder(bytes.NewReader([]byte(said)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&l) != nil || decoder.More() || l.Key != name {
		return License{}, errUnread
	}
	if err := l.Check(); err != nil {
		return License{}, err
	}
	if instance == "" || l.Instance != instance {
		return License{}, errElsewhere
	}
	l.zone, _ = zoneOf(l.Zone)
	return l, nil
}

// Check says what is wrong with a license before it is signed, and nil if nothing is.
func (l License) Check() error {
	switch _, known := zoneOf(l.Zone); {
	case strings.TrimSpace(l.Licensor) == "":
		return errors.New("the license names no licensor")
	case strings.TrimSpace(l.Instance) == "":
		return errors.New("the license names no instance")
	case l.Number < 1:
		return errors.New("the license has no number")
	case !known:
		return errors.New("the time zone of the license is not known")
	case len(l.Stages) == 0:
		return errors.New("the license has no stage")
	}
	before := ""
	for _, stage := range l.Stages {
		if day, err := time.Parse(dayForm, stage.From); err != nil || day.Format(dayForm) != stage.From {
			return errors.New("a stage of the license begins on no day")
		}
		if stage.From <= before {
			return errors.New("the stages of the license are out of order")
		}
		if slices.ContainsFunc(stage.Apps, func(app string) bool { return app == "" || app != strings.TrimSpace(app) }) {
			return errors.New("the license names an app without a name")
		}
		before = stage.From
	}
	return nil
}

// zoneOf is a time zone by its name. The empty name and "Local" are none: they are what the
// node makes of them.
func zoneOf(name string) (*time.Location, bool) {
	if name == "" || name == "Local" {
		return nil, false
	}
	zone, err := time.LoadLocation(name)
	return zone, err == nil
}

// StageAt is the stage of a moment. ok is false before the first one.
func (l License) StageAt(at time.Time) (stage Stage, ok bool) {
	begun := l.begun(at)
	if len(begun) == 0 {
		return Stage{}, false
	}
	return begun[len(begun)-1], true
}

// begun are the stages that have begun at a moment.
func (l License) begun(at time.Time) []Stage {
	if l.zone == nil {
		return nil
	}
	// By the day there, and not by a moment: some days have no 00:00.
	today := at.In(l.zone).Format(dayForm)
	after := slices.IndexFunc(l.Stages, func(next Stage) bool { return next.From > today })
	if after < 0 {
		return l.Stages
	}
	return l.Stages[:after]
}

func (l License) namedBefore(app string, at time.Time) bool {
	return slices.ContainsFunc(l.begun(at), func(stage Stage) bool { return slices.Contains(stage.Apps, app) })
}

// Names reports whether the stage of a moment names an app.
func (l License) Names(app string, at time.Time) bool {
	stage, _ := l.StageAt(at)
	return slices.Contains(stage.Apps, app)
}
