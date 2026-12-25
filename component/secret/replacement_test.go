package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// replacing is the replacement of a process that holds newKey first and oldKey
// second.
func replacing(t *testing.T, oldKey, newKey string) *Replacement {
	t.Helper()
	hold(t, newKey, oldKey)
	r, err := NewReplacement()
	if err != nil {
		t.Fatal("a process with two keys has no replacement")
	}
	return r
}

// asJSON is v as json.Marshal writes it.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	text, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestSealedAgainOpensWithTheNewKeyAlone(t *testing.T) {
	oldKey, newKey := testKey(t), testKey(t)
	for _, length := range []int{1, 2, 3, 4, 63, 5000} {
		t.Run(fmt.Sprintf("%d characters", length), func(t *testing.T) {
			words := strings.Repeat("sealed words. ", length/14+1)[:length-1] + "."
			value := sealedUnder(t, oldKey, words)
			r := replacing(t, oldKey, newKey)

			if n := r.Holds(value); n != 1 {
				t.Errorf("the old key is said to open %d values where it opens one", n)
			}
			again, n := r.Text(value)
			if n != 1 {
				t.Fatalf("%d values were sealed again where there is one", n)
			}
			if len(again) != len(value) {
				t.Errorf("the value has %d characters now and had %d", len(again), len(value))
			}
			if n := r.Holds(again); n != 0 {
				t.Errorf("the old key is said to open %d values where it opens none", n)
			}
			if same, n := r.Text(again); n != 0 || same != again {
				t.Error("a value under the new key was sealed again")
			}
			if !opensWith(t, newKey, again, words) {
				t.Error("the new key alone does not open it")
			}
			if opensWith(t, oldKey, again, words) {
				t.Error("the old key alone still opens it")
			}
		})
	}
}

// Two equal sealed values are one that was copied, and a program can compare
// them to know it. They stay equal, whichever node seals each of them again,
// and two that were sealed apart stay apart.
func TestEqualSealedValuesStayEqual(t *testing.T) {
	oldKey, newKey := testKey(t), testKey(t)
	const words = "the same words"
	value, apart := sealedUnder(t, oldKey, words), sealedUnder(t, oldKey, words)

	again, _ := replacing(t, oldKey, newKey).Text(value)
	if same, _ := replacing(t, oldKey, newKey).Text(value); same != again {
		t.Error("the same value became two different ones")
	}
	if other, _ := replacing(t, oldKey, newKey).Text(apart); other == again {
		t.Error("two values sealed apart became the same one")
	}

	// Nor does it matter which release a node runs: the way a value is sealed
	// again is fixed, and this is its known answer.
	const (
		countingDown = "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"
		before       = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXrCuQRFZQh6gv0xZ6I378Az5/MFlJMNZP5i4eEwz6"
		after        = "OF4VCZkeRl/nsrZM8gIdSpDmdHrSXAzaxWqu7JVnUQg0Z5uBE2L8vzGvQKB4NEMKvkcju25I"
	)
	if got, _ := replacing(t, countingKey, countingDown).Text(before); got != after {
		t.Errorf("the known value became %q", got)
	}
	if !opensWith(t, countingDown, after, words) {
		t.Error("the known answer does not open with its key")
	}
}

func TestATextKeepsEverythingButItsSealedValues(t *testing.T) {
	oldKey, newKey := testKey(t), testKey(t)
	words := []string{"in a field", "first of a list", "second of a list", "inside JSON kept as text", "as an object's key"}
	values := make([]string, len(words))
	for i := range words {
		values[i] = sealedUnder(t, oldKey, words[i])
	}
	noise := make([]byte, 4096)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(noise)
	in := asJSON(t, map[string]any{
		"field":     values[0],
		"list":      []string{values[1], values[2]},
		"text":      asJSON(t, map[string]string{"token": values[3], "note": "a \"quoted\" word"}),
		"keyed":     map[string]string{values[4]: "a name of its own"},
		"digest":    hex.EncodeToString(digest[:]),
		"picture":   base64.StdEncoding.EncodeToString(noise),
		"third":     sealedUnder(t, testKey(t), "under a third key"),
		"already":   sealedUnder(t, newKey, "under the new key"),
		"a <plain>": "line one\nline two\t& more",
	})

	r := replacing(t, oldKey, newKey)
	if n := r.Holds(in); n != 5 {
		t.Errorf("the old key is said to open %d values where it opens 5", n)
	}
	out, n := r.Text(in)
	if n != 5 {
		t.Errorf("%d values were sealed again where there are 5", n)
	}
	if n := r.Holds(out); n != 0 {
		t.Errorf("the old key still opens %d values", n)
	}

	// The old values, put back, make the text it was, byte for byte.
	back := out
	for _, value := range values {
		if strings.Contains(out, value) {
			t.Error("an old value is still in the text")
		}
		again, _ := r.Text(value)
		back = strings.Replace(back, again, value, 1)
	}
	if back != in {
		t.Error("something else than the sealed values has changed")
	}

	// And every value is read where it was, with the new key alone.
	var read struct {
		Field, Text string
		List        []string
		Keyed       map[string]string
	}
	if err := json.Unmarshal([]byte(out), &read); err != nil {
		t.Fatalf("what comes back is no JSON: %v", err)
	}
	var kept struct{ Token string }
	if err := json.Unmarshal([]byte(read.Text), &kept); err != nil {
		t.Fatalf("the JSON kept as text is none any more: %v", err)
	}
	found := append(append([]string{read.Field}, read.List...), kept.Token)
	for key := range read.Keyed {
		found = append(found, key)
	}
	if len(found) != len(words) {
		t.Fatalf("%d values are read where there are %d", len(found), len(words))
	}
	for i, value := range found {
		if !opensWith(t, newKey, value, words[i]) {
			t.Errorf("the value %s does not open with the new key alone", words[i])
		}
	}
}

// Inside a JSON text a value does not always have a quotation mark on its left.
// A line break is written \n there and a < can be \u003c, and those letters
// belong to base64 as much as the value's own do. Every level of JSON kept as
// text adds its own backslashes.
func TestASealedValueIsFoundDirectlyAfterAnEscape(t *testing.T) {
	oldKey, newKey := testKey(t), testKey(t)
	// One value for each length of padding: two, one and none.
	words := []string{"six...", "seven..", "eight..."}
	var values, again []string
	for _, w := range words {
		values = append(values, sealedUnder(t, oldKey, w))
	}
	r := replacing(t, oldKey, newKey)
	for i, value := range values {
		if want := 2 - i; strings.Count(value, "=") != want {
			t.Fatalf("the value of %q has not %d characters of padding", words[i], want)
		}
		sealed, _ := r.Text(value)
		again = append(again, sealed)
	}

	before := []string{
		"", "\n", "\t", "\r", "\b", "\f", "\x01", "<", ">", "&", "\u2028", `"`, `\`, `C:\`,
		"line one\nline two\n", "key: ", "key=", "é", "/", "<b>",
	}
	for _, left := range before {
		for i := range values {
			text := left + values[i] + "\n" + values[i] + "<" + values[i]
			want := left + again[i] + "\n" + again[i] + "<" + again[i]
			for depth := range 4 {
				if out, n := r.Text(text); n != 3 || out != want {
					t.Errorf("after %q, %d levels of JSON deep, %d of 3 values were sealed again", left, depth, n)
				}
				if n := r.Holds(text); n != 3 {
					t.Errorf("after %q, %d levels of JSON deep, the old key is said to open %d of 3 values", left, depth, n)
				}
				text, want = asJSON(t, text), asJSON(t, want)
			}
		}
	}

	// Escapes that json.Marshal never writes, and other programs do.
	for _, left := range []string{`\u00e9`, `\ud83d\ude00`, `\/`, `\\u00e9`, `\\\/`} {
		for i := range values {
			if out, n := r.Text(`"` + left + values[i] + `"`); n != 1 || out != `"`+left+again[i]+`"` {
				t.Errorf("a value after %s was not sealed again", left)
			}
		}
	}
}

func TestTheTwoKeysMustDiffer(t *testing.T) {
	key := testKey(t)
	for _, same := range []string{key, strings.ToUpper(key), key + "\n"} {
		hold(t, key, same)
		if _, err := NewReplacement(); !errors.Is(err, ErrSameKey) {
			t.Error("a key was taken for the replacement of itself")
		}
	}
	for _, first := range []string{key, ""} {
		hold(t, first, "")
		if _, err := NewReplacement(); !errors.Is(err, ErrNoSecondKey) {
			t.Error("a process without a second key does not say so")
		}
	}
	hold(t, key, testKey(t)[2:])
	if _, err := NewReplacement(); !errors.Is(err, ErrSecondKeyUnusable) {
		t.Error("an unusable second key is not named")
	}
	hold(t, "", key)
	if _, err := NewReplacement(); err == nil || !strings.HasPrefix(err.Error(), EnvMasterKey+" ") {
		t.Error("a missing first key is not named")
	}
}

// A replacement names its keys by their marks, and shows them in no other way.
func TestAReplacementShowsTheMarksOfItsTwoKeysOnly(t *testing.T) {
	oldKey, newKey := testKey(t), testKey(t)
	r := replacing(t, oldKey, newKey)
	held, err := HeldKeys()
	if err != nil {
		t.Fatal("two usable keys were refused")
	}
	if r.From() != held.Opens || r.To() != held.Seals {
		t.Error("the replacement does not go from the second key to the first")
	}
	for _, key := range []string{oldKey, newKey} {
		bytes, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal("a made-up key is not hexadecimal")
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			// The key's first bytes as this verb writes them, without the
			// brackets around them.
			start := strings.Trim(fmt.Sprintf(verb, bytes[:8]), "[]{}byte")
			if strings.Contains(fmt.Sprintf(verb, r)+fmt.Sprintf(verb, *r), start) {
				t.Errorf("printed with %s, a replacement shows a key", verb)
			}
		}
	}
}

// Whoever looks for sealed values with the pattern finds the shortest there is,
// and nothing that is a character too short to be one.
func TestThePatternFindsTheShortestSealedValue(t *testing.T) {
	pattern := regexp.MustCompile(SealedPattern)
	shortest := sealedUnder(t, testKey(t), "x")
	if !pattern.MatchString(shortest) {
		t.Error("the pattern does not find one sealed character")
	}
	if pattern.MatchString(strings.TrimRight(shortest, "=")[1:]) {
		t.Error("the pattern finds what is too short to be a sealed value")
	}
}
