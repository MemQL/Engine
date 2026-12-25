package secret

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// EnvSecondMasterKey names the environment variable that carries the second
// master key, in the form of the first (EnvMasterKey). It is optional, and it
// only opens: nothing is ever sealed with it.
const EnvSecondMasterKey = "MEMQL_MASTER_KEY_SECOND"

// ErrSecondKeyUnusable is a second key whose setting is set and holds no key.
var ErrSecondKeyUnusable = errors.New(EnvSecondMasterKey + holdsNoKey)

// Marks names the keys this process holds: the one that seals and opens, and
// the one that only opens. An empty string: it does not hold that one.
//
// A mark is twelve characters made from the key. It tells two keys apart and
// gives nothing away, so it can be stored, shown and logged where a key never
// is.
type Marks struct{ Seals, Opens string }

// HeldKeys is the marks of the keys this process holds. A setting that is not
// set is a key it does not hold. One that is set and unusable is an error that
// names the setting, and the other key's mark is still there: an unusable
// second key is ErrSecondKeyUnusable, under errors.Is.
func HeldKeys() (Marks, error) {
	first, firstErr := keyIn(EnvMasterKey)
	second, secondErr := secondKey()
	return Marks{Seals: markOf(first), Opens: markOf(second)}, errors.Join(firstErr, secondErr)
}

// secondKey is the key that only opens, nil when the process holds none.
func secondKey() (*[32]byte, error) {
	key, err := keyIn(EnvSecondMasterKey)
	if err != nil {
		return nil, ErrSecondKeyUnusable
	}
	return key, nil
}

// markOf is a key's mark, "" for no key.
func markOf(key *[32]byte) string {
	if key == nil {
		return ""
	}
	return hex.EncodeToString(keyed(key, []byte("memql master key mark")))[:12]
}

// keyed is HMAC-SHA256: what only the holder of key can make of text.
func keyed(key *[32]byte, text []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(text)
	return mac.Sum(nil)
}
