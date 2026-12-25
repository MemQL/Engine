package identity

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// How the sign-in node's pages show a name. A person goes by the names on them
// when they let an assistant act for them, and when they end that. Most of those
// names were chosen by somebody else.

// ShownName is a name as a page writes it: on one line, and without the
// characters that turn the direction of text. One of those could turn the page's
// own words after the name, or have one name read as another. A name that shows
// nothing is no name, "".
func ShownName(name string) string {
	shown := without(name, func(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) || unicode.IsControl(r) })
	if lookOf(shown) == "" {
		return ""
	}
	return shown
}

// NameInQuotes is a shown name for a sentence that puts it between quotation marks. It holds
// nothing that looks like one, so the name ends where the sentence says it does: each is an
// apostrophe there, and so are several in a row, because two look like one mark.
func NameInQuotes(name string) string {
	return apostrophes.ReplaceAllString(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Quotation_Mark, r) || strings.ContainsRune(likeQuotationMarks, r) {
			return '\''
		}
		return r
	}, ShownName(name)), "'")
}

// likeQuotationMarks are the primes and the letters that look like one, which Unicode does
// not count among them.
const likeQuotationMarks = "\u2032\u2033\u2034\u2035\u2036\u2037\u2057\u02b9\u02ba\u02bb\u02bc\u02bd\u02ee\u05f3\u05f4\u3003"

var apostrophes = regexp.MustCompile(`'(?:\p{Cf}*')+`)

// ShownAccounts is a person's accounts as a page shows them: each by its shown
// name, and marked when another one's looks the same.
func ShownAccounts(accounts []AccountChoice) []AccountChoice {
	shown, bearers := slices.Clone(accounts), map[string]int{}
	for i := range shown {
		shown[i].Name = ShownName(shown[i].Name)
		bearers[lookOf(shown[i].Name)]++
	}
	for i := range shown {
		shown[i].Alike = shown[i].Name != "" && bearers[lookOf(shown[i].Name)] > 1
	}
	return shown
}

// lookOf is what there is to see of a shown name. Two names of one look are the
// same to a person. Different letters that look alike are not found here.
func lookOf(shown string) string {
	// Braille has a blank of its own, which counts as a symbol and not as space.
	return without(strings.ReplaceAll(shown, "\u2800", " "), func(r rune) bool {
		return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	})
}

// without is a name without the characters that drop picks, and with one space
// where it had any white space.
func without(name string, drop func(rune) bool) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if drop(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, name)), " ")
}
