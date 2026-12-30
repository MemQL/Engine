package identity

import (
	"slices"
	"testing"
)

// A page writes a name among its own words, with an id beside it where that is
// what tells two accounts apart. A character that turns the direction of text
// would turn those as well, or have one name read as another. Whatever else
// belongs to how a name is written stays. A name that shows nothing would be a
// blank where a person looks for a name, so it is none.
func TestShownNameReadsInTheOrderItIsWritten(t *testing.T) {
	const (
		hebrew  = "\u05d0\u05d1 2"                              // its letters read from right to left
		persian = "\u0645\u06cc\u200c\u0631\u0648\u0645"        // a character that shows nothing belongs to the word
		worker  = "\U0001f469\u200d\U0001f4bb and \u2764\ufe0f" // and to a picture
	)
	for name, want := range map[string]string{
		"":                            "",
		"Acme":                        "Acme",
		" Acme \n\u00a0\u2003 West\t": "Acme West",
		"Acme\nWest":                  "Acme West",
		"Acme\u202e":                  "Acme",
		"Acme\u2069\u202e":            "Acme",
		"\u202eemcA":                  "emcA",
		"\u200f1 Acme\u200e":          "1 Acme",
		"Acme\u2029West\x1d\x00":      "Acme West",
		"\u202e \u2069":               "",
		"\u3164":                      "",
		" \u200b\u2800":               "",
		hebrew:                        hebrew,
		persian:                       persian,
		worker:                        worker,
	} {
		if got := ShownName(name); got != want {
			t.Errorf("ShownName(%+q) = %+q, want %+q", name, got, want)
		}
	}
}

// A name between quotation marks cannot end them itself, by none of the characters that look
// like one and by no two that look like one together.
func TestNameInQuotesDoesNotEndThem(t *testing.T) {
	for name, want := range map[string]string{
		"Acme":                                 "Acme",
		"\u202eAcme ":                          "Acme",
		"Ana's Mac":                            "Ana's Mac",
		`Acme" as its owner`:                   "Acme' as its owner",
		"Acme\u201d and \u00abBen\u00bb":       "Acme' and 'Ben'",
		"Acme'' \u2033 \u02ba \u05f4 \uff02":   "Acme' ' ' ' '",
		"'\"'\u2019\u201cAcme":                 "'Acme",
		"Acme'\u200b' as its owner":            "Acme' as its owner",
		"Acme\u275e and \u275dBen\u02dd":       "Acme' and 'Ben'",
		"Ac\u200b\u3164me\ufe0f\u2800":         "Ac me",
		"Ze\u0301\u0302\u0303\u0304\u0305d":    "Ze\u0301\u0302\u0303d",
		"\u1019\u103c\u1014\u103a\u1019\u102c": "\u1019\u103c\u1014\u103a\u1019\u102c",
		"\u200b\u3164":                         "",
	} {
		if got := NameInQuotes(name); got != want {
			t.Errorf("NameInQuotes(%+q) = %+q, want %+q", name, got, want)
		}
	}
}

// Two accounts whose names look the same are not told apart by them, so both are
// marked. Nobody else is: an id beside a name that stands alone only makes people
// wonder.
func TestShownAccountsMarksNamesThatLookTheSame(t *testing.T) {
	for what, tc := range map[string]struct {
		one, other string
		alike      bool
	}{
		"one name":                    {"Acme", "Acme", true},
		"another letter":              {"Acme", "Acne", false},
		"a capital":                   {"Acme", "ACME", false},
		"white space around it":       {"Acme", "\u00a0Acme\n", true},
		"more white space in it":      {"Acme West", "Acme \u2003West", true},
		"no white space in it":        {"Acme West", "AcmeWest", false},
		"a space that shows nothing":  {"Acme", "Ac\u200bme", true},
		"a hyphen that shows nothing": {"Acme", "Ac\u00adme", true},
		"a letter that shows nothing": {"Acme", "Acme\u3164", true},
		"another form of a letter":    {"Acme", "Acme\ufe0f", true},
		"a control character":         {"Acme", "Ac\x07me", true},
		"a blank that is a symbol":    {"Acme West", "Acme\u2800West", true},
		"a turned name":               {"emcA", "\u202eemcA", true},
		"what it looked like, turned": {"Acme", "\u202eemcA", false},
		"no name":                     {"", "", false},
		"names that show nothing":     {"\u3164", " \u200b\u2800", false},
	} {
		accounts := []AccountChoice{{ID: "a1", Name: tc.one}, {ID: "a2", Name: "Bolt"}, {ID: "a3", Name: tc.other}}
		before := slices.Clone(accounts)
		want := []AccountChoice{
			{ID: "a1", Name: ShownName(tc.one), Alike: tc.alike}, {ID: "a2", Name: "Bolt"},
			{ID: "a3", Name: ShownName(tc.other), Alike: tc.alike},
		}
		if got := ShownAccounts(accounts); !slices.Equal(got, want) {
			t.Errorf("%s: %#v, want %#v", what, got, want)
		}
		if !slices.Equal(accounts, before) {
			t.Errorf("%s: the accounts themselves are now %#v", what, accounts)
		}
	}
}
