package memql

import (
	"regexp"
	"strings"
	"unicode"
)

// How a name is written where a person goes by it, as on the pages of the sign-in node and in
// what they approve. Most of those names were chosen by somebody else.

// ShownName is a name as a page writes it: on one line, and without the
// characters that turn the direction of text. One of those could turn the page's
// own words after the name, or have one name read as another. A name that shows
// nothing is no name, "".
func ShownName(name string) string {
	shown := nameWithout(name, func(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) || unicode.IsControl(r) })
	if LookOf(shown) == "" {
		return ""
	}
	return shown
}

// NameInQuotes is a shown name for a sentence that puts it between quotation marks. It holds
// nothing that looks like one, so the name ends where the sentence says it does: each is an
// apostrophe there, and so are several in a row, because two look like one mark. Nor does it
// hold what does not show, or more marks above and below a letter than names have, three: a heap
// of them runs over the next line.
func NameInQuotes(name string) string {
	name = nameWithout(strings.Map(func(r rune) rune {
		if strings.ContainsRune(blanks, r) {
			return ' '
		}
		return r
	}, name), func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	})
	marks := 0
	return apostrophes.ReplaceAllString(strings.Map(func(r rune) rune {
		// Signs that take room of their own, as in Burmese and Hindi, are no such marks.
		if marks++; !unicode.In(r, unicode.Mn, unicode.Me) {
			marks = 0
		}
		switch {
		case marks > 3:
			return -1
		case unicode.Is(unicode.Quotation_Mark, r), strings.ContainsRune(likeQuotationMarks, r):
			return '\''
		}
		return r
	}, name), "'")
}

// likeQuotationMarks are the primes, accents, letters and ornaments that look like one, which
// Unicode does not count among them.
const likeQuotationMarks = "\u2032\u2033\u2034\u2035\u2036\u2037\u2057\u02b9\u02ba\u02bb\u02bc\u02bd\u02dd\u02ee\u02f5\u02f6\u05f3\u05f4\u3003" +
	"\u275b\u275c\u275d\u275e\u275f\u2760\U0001f676\U0001f677\U0001f678"

// blanks are letters and signs that show as a gap.
const blanks = "\u115f\u1160\u2800\u3164\uffa0"

var apostrophes = regexp.MustCompile(`''+`)

// LookOf is what there is to see of a shown name. Two names of one look are the
// same to a person. Different letters that look alike are not found here.
func LookOf(shown string) string {
	// Braille has a blank of its own, which counts as a symbol and not as space.
	return nameWithout(strings.ReplaceAll(shown, "\u2800", " "), func(r rune) bool {
		return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	})
}

// nameWithout is a name without the characters that drop picks, and with one space
// where it had any white space.
func nameWithout(name string, drop func(rune) bool) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if drop(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, name)), " ")
}
