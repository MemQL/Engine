// Package secret provides authenticated symmetric encryption helpers
// for memql. The surface is per-value Encrypt / Decrypt: seals one
// secret string at a time for storage in MemQL concept rows.
//
// Encrypt/Decrypt use NaCl secretbox (XSalsa20-Poly1305) -- the Go port of
// libsodium's secretbox primitive -- and a 32-byte master key from the
// MEMQL_MASTER_KEY env var (64 hex characters): the simplest
// authenticated symmetric encryption that works everywhere the platform
// runs, with no KMS dependency.
//
// While that key is being replaced a process holds a second one, from
// MEMQL_MASTER_KEY_SECOND. The first key seals and opens; the second only
// opens. A Replacement seals again, under the first key, what the second one
// opens, and a key is named by its mark (HeldKeys), never by its value.
//
// Per-value ciphertext format (concept rows):
//
//	base64( nonce(24B) || secretbox_seal(plaintext) )
//
// Helpers are pure -- they don't mutate shared state and are safe to
// call concurrently.
package secret

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/nacl/secretbox"
)

// EnvMasterKey names the environment variable that carries the 32-byte
// hex-encoded master encryption key. Exported so the config loader can
// reference it by symbol rather than a bare string literal.
//
// This key DECRYPTS. It is not an authentication credential and must not
// be used as one again -- see EnvOperatorKey.
const EnvMasterKey = "MEMQL_MASTER_KEY"

// The OPERATOR credential -- the bearer token that authenticates
// `Authorization: Operator <key>` as a synthetic cluster owner -- is a
// DIFFERENT secret, and its name lives in component/auth as
// auth.EnvOperatorKey (memql#3519). Deliberately not here: this package is
// about encryption, an auth credential is not, and keeping the two names in
// one file is a short step from keeping the two VALUES in one variable.

const nonceLen = 24

// masterKey loads + validates the 32-byte encryption key from env.
// Returns an error when the env var is missing or not 64 hex chars --
// secret writes should fail loudly in that case rather than silently
// writing cleartext or a predictable ciphertext.
func masterKey() (*[32]byte, error) {
	key, err := keyIn(EnvMasterKey)
	if err == nil && key == nil {
		err = fmt.Errorf("%s is not set; encrypted secrets cannot be used without it", EnvMasterKey)
	}
	return key, err
}

// keyIn is the key a setting holds, nil when the setting is not set.
func keyIn(setting string) (*[32]byte, error) {
	raw := strings.TrimSpace(os.Getenv(setting))
	if raw == "" {
		return nil, nil
	}
	bytes, err := hex.DecodeString(raw)
	if err != nil || len(bytes) != 32 {
		return nil, errors.New(setting + holdsNoKey)
	}
	return (*[32]byte)(bytes), nil
}

// holdsNoKey, after a setting's name, is what is wrong with one that is set and
// unusable: one fixed sentence, so that nothing of what it holds is in it. What
// hex.DecodeString says would quote a character of it.
const holdsNoKey = " is set and holds no key: a key is 64 hexadecimal characters"

// seal is the stored form of words sealed with key: nonce || ciphertext,
// base64-encoded.
func seal(words []byte, nonce *[nonceLen]byte, key *[32]byte) string {
	return base64.StdEncoding.EncodeToString(secretbox.Seal(nonce[:], words, nonce, key))
}

// open is what raw, a stored value's bytes, holds, if key is what sealed it.
// raw is at least a nonce long.
func open(raw []byte, key *[32]byte) ([]byte, bool) {
	return secretbox.Open(nil, raw[nonceLen:], (*[nonceLen]byte)(raw), key)
}

// Encrypt encrypts a cleartext value and returns
// (base64Ciphertext, fingerprint, error). The fingerprint is the last
// four characters of the cleartext, used by clients to differentiate
// rotated values without revealing the full secret.
//
// Callers must not log or display plaintext; only the returned
// ciphertext (safe) and fingerprint (last-4-chars, informational) are
// intended for persistence/display.
func Encrypt(plaintext string) (ciphertextB64 string, fingerprint string, err error) {
	trimmed := strings.TrimSpace(plaintext)
	if trimmed == "" {
		return "", "", fmt.Errorf("secret.Encrypt: plaintext is empty")
	}
	key, err := masterKey()
	if err != nil {
		return "", "", err
	}
	var nonce [nonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", "", fmt.Errorf("secret.Encrypt: read nonce: %w", err)
	}
	return seal([]byte(trimmed), &nonce, key), Fingerprint(trimmed), nil
}

// Decrypt reverses Encrypt, with whichever of the process's two keys sealed
// the value. Returns an error if the ciphertext is malformed or neither key
// opens it: the one it was sealed with is missing or was replaced, or the
// stored value was tampered with.
func Decrypt(ciphertextB64 string) (string, error) {
	trimmed := strings.TrimSpace(ciphertextB64)
	if trimmed == "" {
		return "", fmt.Errorf("secret.Decrypt: ciphertext is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return "", fmt.Errorf("secret.Decrypt: base64 decode: %w", err)
	}
	if len(raw) < nonceLen {
		return "", fmt.Errorf("secret.Decrypt: ciphertext too short (%d bytes)", len(raw))
	}
	key, err := masterKey()
	if err == nil {
		if opened, ok := open(raw, key); ok {
			return string(opened), nil
		}
	}
	// A second key that is unusable opens nothing, and that is no fault of this
	// value: HeldKeys is what names it.
	if second, _ := secondKey(); second != nil {
		if opened, ok := open(raw, second); ok {
			return string(opened), nil
		}
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("secret.Decrypt: authenticated decryption failed (key rotated or ciphertext tampered)")
}

// Fingerprint returns the last four characters of the input, prefixed
// with an ellipsis, so callers can render "...fG3q" for a secret
// without leaking the rest. Short inputs (<= 4 chars) are returned
// verbatim -- they shouldn't occur in practice for real secrets.
func Fingerprint(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return s
	}
	return "..." + s[len(s)-4:]
}
