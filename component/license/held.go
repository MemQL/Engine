package license

import (
	"sync"
	"time"
)

const (
	// firstChance is how long an instance has for a first answer of the licensor. Until then
	// work that runs is not stopped for good (component/auth, AppNow).
	firstChance = time.Hour
	// stillAsking is how old the last try may be for the asking to have gone on: it is every hour.
	stillAsking = 2 * time.Hour
)

// Reading is what is stored, and what time it was in the database when it was read. Every node
// goes by that clock, and none by its own.
type Reading struct {
	Now          time.Time
	Text         string    // empty without a license
	CheckedAt    time.Time // the last try to fetch one
	Answered     bool      // whether the licensor answered it
	WithoutSince time.Time // since when it is asked for in vain
}

// Held is the license that a node has in memory. What is stored may be older after a restored
// backup, or damaged: a node keeps the highest number that it has read, until it starts again.
type Held struct {
	settings Settings

	mu      sync.RWMutex
	license License
	has     bool
	last    Reading
	readAt  time.Time // when, by the node's running time
	began   time.Time // the first reading of this start
	heard   bool      // whether the licensor answered since then
}

// Hold is an instance without a license so far.
func Hold(settings Settings) *Held { return &Held{settings: settings} }

// Settings are those of the licensor.
func (h *Held) Settings() Settings { return h.settings }

// Take takes a reading. Only a license with a higher number replaces the one in memory. The
// error says why a text is none.
func (h *Held) Take(r Reading) error {
	var l License
	var err error
	if r.Text != "" {
		l, err = Read(r.Text, h.settings.Keys, h.settings.Instance)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last, h.readAt = r, time.Now()
	if h.began.IsZero() {
		h.began = r.Now
	}
	h.heard = h.heard || r.Answered && r.CheckedAt.After(h.began)
	if r.Text != "" && err == nil && l.Number > h.license.Number {
		h.license, h.has = l, true
	}
	return err
}

// License is the one in memory, if there is one.
func (h *Held) License() (l License, has bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.license, h.has
}

// now is the time in the database: that of the last reading, and what has passed since.
func (h *Held) now() time.Time { return h.last.Now.Add(time.Since(h.readAt)) }

// Names reports whether the license names an app now.
func (h *Held) Names(app string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.has && h.license.Names(app, h.now())
}

// NamedBefore reports whether a stage that has begun names an app, this one or an earlier one.
func (h *Held) NamedBefore(app string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.has && h.license.namedBefore(app, h.now())
}

// Settled reports whether a no is a no. Without a license it is one after firstChance of asking
// in vain. With one it is, but where its last stage has begun a newer license may have been
// missed while the instance was down: then only once the licensor answered in this start, or firstChance.
func (h *Held) Settled() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.began.IsZero() {
		return false
	}
	now := h.now()
	if !h.has {
		since := AskingSince(h.last.WithoutSince, h.last.CheckedAt, now)
		return !since.IsZero() && now.Sub(since) >= firstChance
	}
	return !h.license.inLastStage(now) || h.heard || now.Sub(h.began) >= firstChance
}

// AskingSince is since when a license is asked for in vain, by what is stored. It is zero, and
// the asking begins anew, if it did not go on until now, or if a time is in the future.
func AskingSince(since, checked, now time.Time) time.Time {
	if since.After(now) || checked.After(now) || now.Sub(checked) > stillAsking {
		return time.Time{}
	}
	return since
}

// inLastStage reports whether the last of several stages has begun.
func (l License) inLastStage(at time.Time) bool {
	stage, ok := l.StageAt(at)
	return ok && len(l.Stages) > 1 && stage.From == l.Stages[len(l.Stages)-1].From
}
