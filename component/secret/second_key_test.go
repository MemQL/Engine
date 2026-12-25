package secret

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// No message in these tests prints a key, or an error that could hold one: a
// failing test says what went wrong and nothing else.

// countingKey is no secret: the key of the known answers, 32 bytes that count up.
const countingKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// hold gives the process its two keys. "" is a key it does not hold.
func hold(t *testing.T, first, second string) {
	t.Helper()
	t.Setenv(EnvMasterKey, first)
	t.Setenv(EnvSecondMasterKey, second)
}

// sealedUnder is words, sealed by a process that holds key alone.
func sealedUnder(t *testing.T, key, words string) string {
	t.Helper()
	hold(t, key, "")
	value, _, err := Encrypt(words)
	if err != nil {
		t.Fatal("a process with one key could not seal")
	}
	return value
}

// opensWith says whether a process that holds key alone opens value to words.
func opensWith(t *testing.T, key, value, words string) bool {
	t.Helper()
	hold(t, key, "")
	opened, err := Decrypt(value)
	return err == nil && opened == words
}

// showsPartOf says whether text holds six characters of value in a row.
func showsPartOf(text, value string) bool {
	for i := 0; i+6 <= len(value); i++ {
		if strings.Contains(text, value[i:i+6]) {
			return true
		}
	}
	return false
}

func TestASealedValueOpensWithEitherKey(t *testing.T) {
	a, b, c := testKey(t), testKey(t), testKey(t)
	const words = "the words of a secret"
	value := sealedUnder(t, a, words)

	for _, held := range []struct{ what, first, second string }{
		{"its key alone", a, ""},
		{"its key first and another second", a, b},
		{"another key first and its key second", b, a},
		{"no first key and its key second", "", a},
	} {
		hold(t, held.first, held.second)
		if opened, err := Decrypt(value); err != nil || opened != words {
			t.Errorf("with %s the value did not open", held.what)
		}
	}

	for _, held := range []struct{ what, first, second string }{
		{"another key alone", b, ""},
		{"two other keys", b, c},
	} {
		hold(t, held.first, held.second)
		_, err := Decrypt(value)
		if err == nil {
			t.Errorf("with %s the value opened", held.what)
		} else if err.Error() != "secret.Decrypt: authenticated decryption failed (key rotated or ciphertext tampered)" {
			t.Errorf("with %s the refusal is another one than before there was a second key", held.what)
		}
	}
}

func TestNothingIsSealedWithTheSecondKey(t *testing.T) {
	a, b := testKey(t), testKey(t)
	const words = "sealed while two keys are held"
	hold(t, b, a)
	value, _, err := Encrypt(words)
	if err != nil {
		t.Fatal("a process with two keys could not seal")
	}
	if !opensWith(t, b, value, words) {
		t.Error("the first key alone does not open what was sealed")
	}
	if opensWith(t, a, value, words) {
		t.Error("the second key alone opens what was sealed: it was sealed with it")
	}

	hold(t, "", a)
	if _, _, err := Encrypt(words); err == nil {
		t.Error("a process without a first key sealed with its second one")
	}
}

func TestAnUnusableSecondKeyIsNamedAndNeverShown(t *testing.T) {
	first := testKey(t)
	const words = "sealed with the first key"
	value := sealedUnder(t, first, words)
	hold(t, first, "")
	alone, err := HeldKeys()
	if err != nil || alone.Seals == "" || alone.Opens != "" {
		t.Fatal("a process with one usable key does not say so")
	}

	bytes, err := hex.DecodeString(testKey(t))
	if err != nil {
		t.Fatal("a made-up key is not hexadecimal")
	}
	for what, second := range map[string]string{
		"a character short":     testKey(t)[1:],
		"a byte short":          testKey(t)[2:],
		"a byte too long":       testKey(t) + "00",
		"one letter past f":     "g" + testKey(t)[1:],
		"base64, not hex":       base64.StdEncoding.EncodeToString(bytes),
		"the setting's name in": EnvSecondMasterKey + "=" + testKey(t),
	} {
		t.Run(what, func(t *testing.T) {
			hold(t, first, second)
			held, err := HeldKeys()
			if err == nil {
				t.Fatal("a setting that holds no key was taken for one")
			}
			if !errors.Is(err, ErrSecondKeyUnusable) {
				t.Error("the error is not the one a start-up can tell the second key by")
			}
			if !strings.Contains(err.Error(), EnvSecondMasterKey) {
				t.Error("the error does not name the setting")
			}
			if showsPartOf(err.Error(), strings.TrimPrefix(second, EnvSecondMasterKey+"=")) {
				t.Error("the error shows part of what the setting holds")
			}
			if held != alone {
				t.Error("the marks are not those of a process with the first key alone")
			}
			if opened, err := Decrypt(value); err != nil || opened != words {
				t.Error("a value under the first key no longer opens")
			}
		})
	}
}

// The first key's setting has its own error, as before there was a second one,
// and what it holds or lacks takes nothing from the second key.
func TestAnUnusableFirstKeyIsNotTheSecondKeysFault(t *testing.T) {
	second := testKey(t)
	const words = "sealed with the second key"
	value := sealedUnder(t, second, words)

	for what, first := range map[string]string{
		"a byte short":      testKey(t)[2:],
		"one letter past f": "g" + testKey(t)[1:],
	} {
		hold(t, first, second)
		held, err := HeldKeys()
		if err == nil || errors.Is(err, ErrSecondKeyUnusable) {
			t.Errorf("%s: an unusable first key is not told apart from an unusable second one", what)
		}
		// The whole sentence, so that not one character of the setting is in it.
		const sentence = "MEMQL_MASTER_KEY is set and holds no key: a key is 64 hexadecimal characters"
		if err != nil && err.Error() != sentence {
			t.Errorf("%s: the error is not the sentence that names the setting and nothing of what it holds", what)
		}
		if _, _, err := Encrypt(words); err == nil || err.Error() != sentence {
			t.Errorf("%s: sealing does not refuse with that sentence", what)
		}
		if _, err := NewReplacement(); err == nil || err.Error() != sentence {
			t.Errorf("%s: a replacement does not refuse with that sentence", what)
		}
		if held.Seals != "" || held.Opens == "" {
			t.Errorf("%s: the process does not say that it holds the second key alone", what)
		}
		if opened, err := Decrypt(value); err != nil || opened != words {
			t.Errorf("%s: the second key no longer opens its value", what)
		}
	}

	hold(t, "", "")
	if held, err := HeldKeys(); err != nil || held != (Marks{}) {
		t.Error("a process without any key does not say just that")
	}
}

func TestAMarkTellsKeysApart(t *testing.T) {
	marks := func(first, second string) Marks {
		t.Helper()
		hold(t, first, second)
		held, err := HeldKeys()
		if err != nil {
			t.Fatal("two usable keys were refused")
		}
		return held
	}
	a, b := testKey(t), testKey(t)
	held := marks(a, b)
	if held.Seals == held.Opens {
		t.Error("two keys have the same mark")
	}
	if marks(b, a) != (Marks{Seals: held.Opens, Opens: held.Seals}) {
		t.Error("a key's mark is another one in the other setting")
	}
	if marks(" "+strings.ToUpper(a)+"\n", b) != held {
		t.Error("the same key, written another way, has another mark")
	}

	for key, mark := range map[string]string{a: held.Seals, b: held.Opens} {
		if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(mark) {
			t.Errorf("a mark is not 12 hexadecimal characters: %q", mark)
		}
		bytes, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal("a made-up key is not hexadecimal")
		}
		ofBytes, ofText := sha256.Sum256(bytes), sha256.Sum256([]byte(key))
		for what, plain := range map[string]string{
			"the key's own":                   key,
			"those of the key's plain digest": hex.EncodeToString(ofBytes[:]),
			"those of its text's digest":      hex.EncodeToString(ofText[:]),
		} {
			if mark == plain[:12] {
				t.Errorf("a mark's characters are %s", what)
			}
		}
	}

	// Whatever else makes a mark, such as a deployment's command, makes this one:
	// printf 'memql master key mark' | openssl dgst -sha256 -mac HMAC -macopt hexkey:<key>
	if got := marks(countingKey, "").Seals; got != "7d021445dd39" {
		t.Errorf("the mark of the counting key is %q", got)
	}
}
