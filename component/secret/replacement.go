package secret

import (
	"encoding/base64"
	"errors"
	"strings"
)

// SealedPattern finds, in SQL and in Go, whatever is long enough to be a sealed
// value: the shortest there is, one sealed character, has this many characters
// of base64 in a row, and its padding after them.
const SealedPattern = `[A-Za-z0-9+/]{55}`

// shortestSealed is SealedPattern's number of characters.
const shortestSealed = 55

// ErrNoSecondKey is a process that holds one key: there is none to replace.
// ErrSameKey is one whose two settings hold the same key.
var (
	ErrNoSecondKey = errors.New(EnvSecondMasterKey + " is not set: there is no key to replace")
	ErrSameKey     = errors.New(EnvMasterKey + " and " + EnvSecondMasterKey + " hold the same key")
)

// Replacement seals again, under the process's first key, what its second key
// opens.
//
// The keys are behind pointers, so that printing a Replacement shows none.
type Replacement struct {
	from, to *[32]byte
	nonces   *[32]byte
}

// NewReplacement is the replacement of the process's second key by its first.
func NewReplacement() (*Replacement, error) {
	from, err := secondKey()
	if err != nil {
		return nil, err
	}
	if from == nil {
		return nil, ErrNoSecondKey
	}
	to, err := masterKey()
	if err != nil {
		return nil, err
	}
	if *from == *to {
		return nil, ErrSameKey
	}
	return &Replacement{from: from, to: to, nonces: (*[32]byte)(keyed(to, []byte("memql sealed again")))}, nil
}

// From is the mark of the key being replaced, the process's second.
func (r *Replacement) From() string { return markOf(r.from) }

// To is the mark of the key that takes its place, the process's first.
func (r *Replacement) To() string { return markOf(r.to) }

// Text is in with every value the old key opens sealed again under the new one,
// and how many there were. Everything else in it stays as it is, byte for byte.
//
// The text can be anything: one value, a JSON text, or JSON kept as text inside
// JSON. It is never parsed. A value and the one that takes its place have the
// same length and the same alphabet, so what was valid around it still is.
//
// The same value always becomes the same one, on every node and in every pass,
// so two that were equal stay equal. That is because the nonce is made from the
// old value: equal for equal values, and another for every other, as a nonce
// has to be.
func (r *Replacement) Text(in string) (out string, n int) {
	var b strings.Builder
	done := 0
	r.each(in, func(v heldValue) {
		b.WriteString(in[done:v.start])
		b.WriteString(seal(v.words, (*[nonceLen]byte)(keyed(r.nonces, v.raw)), r.to))
		done = v.end
		n++
	})
	if n == 0 {
		return in, 0
	}
	b.WriteString(in[done:])
	return b.String(), n
}

// Holds is how many values in in the old key opens.
func (r *Replacement) Holds(in string) (n int) {
	r.each(in, func(heldValue) { n++ })
	return n
}

// heldValue is a value in a text that the old key opens: where it stands, its
// bytes, and what it holds.
type heldValue struct {
	start, end int
	raw, words []byte
}

// lettersOfAnEscape is how many characters of the base64 alphabet a JSON escape
// ends in at most: the u003c of \u003c. The n of \n is one.
const lettersOfAnEscape = 5

// each calls found for every value in text that the old key opens, in order.
//
// A value is a run of base64 of its own, but the run can begin before it does:
// JSON may put an escape directly on its left, whose letters belong to the
// alphabet too. So each place the value could begin at is tried, if what is left
// of the run is as long as base64 can be. Trying costs little and cannot find
// anything wrong: the key opens nothing but what was sealed with it.
func (r *Replacement) each(text string, found func(heldValue)) {
	for at := 0; at < len(text); at++ {
		run := at
		for at < len(text) && inBase64[text[at]] {
			at++
		}
		for start := run; start <= run+lettersOfAnEscape && at-start >= shortestSealed; start++ {
			padding := "==="[:(start-at)&3]
			if !strings.HasPrefix(text[at:], padding) {
				continue
			}
			end := at + len(padding)
			raw, err := base64.StdEncoding.DecodeString(text[start:end])
			if err != nil {
				continue
			}
			if words, ok := open(raw, r.from); ok {
				found(heldValue{start: start, end: end, raw: raw, words: words})
				break
			}
		}
	}
}

// inBase64 is the standard alphabet of base64, without its padding.
var inBase64 = func() (in [256]bool) {
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		in[c] = true
	}
	return in
}()
