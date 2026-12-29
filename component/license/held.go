package license

import (
	"sync"
	"time"
)

// firstChance is how long an instance is without any license before that counts as having none.
// Until then work that runs is not stopped for good (component/auth, AppAt).
const firstChance = time.Hour

// Held is the license that a node has in memory. What is stored may be older after a restored
// backup, or damaged: a node keeps the highest number that it has read, until it starts again.
type Held struct {
	settings Settings

	mu      sync.RWMutex
	license License
	has     bool
	without time.Time // since when it is asked for in vain, zero if nobody asked yet
}

// Hold is an instance without a license so far.
func Hold(settings Settings) *Held { return &Held{settings: settings} }

// Settings are those of the licensor.
func (h *Held) Settings() Settings { return h.settings }

// Take reads what is stored: a text, or none, and since when one is asked for in vain. Only a
// license with a higher number replaces the one in memory. The error says why a text is none.
func (h *Held) Take(text string, without time.Time) error {
	var l License
	var err error
	if text != "" {
		l, err = Read(text, h.settings.Keys, h.settings.Instance)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.without = without
	if text != "" && err == nil && l.Number > h.license.Number {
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

// Names reports whether it names an app at a moment.
func (h *Held) Names(app string, at time.Time) bool {
	l, _ := h.License()
	return l.Names(app, at)
}

// Settled reports whether a no is a no: there is a license, or it was asked for in vain for
// firstChance. A time that is far off either way was read off a wrong clock, and waits for nobody.
func (h *Held) Settled(at time.Time) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.has || !h.without.IsZero() && at.Sub(h.without).Abs() >= firstChance
}
