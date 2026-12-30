package identity

import (
	"slices"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// How the sign-in node's pages show a name. A person goes by the names on them
// when they let an assistant act for them, and when they end that. Most of those
// names were chosen by somebody else.

// ShownName is a name as a page writes it (memql.ShownName).
func ShownName(name string) string { return memqlengine.ShownName(name) }

// NameInQuotes is a shown name for a sentence that puts it between quotation marks.
func NameInQuotes(name string) string { return memqlengine.NameInQuotes(name) }

// ShownAccounts is a person's accounts as a page shows them: each by its shown
// name, and marked when another one's looks the same.
func ShownAccounts(accounts []AccountChoice) []AccountChoice {
	shown, bearers := slices.Clone(accounts), map[string]int{}
	for i := range shown {
		shown[i].Name = ShownName(shown[i].Name)
		bearers[memqlengine.LookOf(shown[i].Name)]++
	}
	for i := range shown {
		shown[i].Alike = shown[i].Name != "" && bearers[memqlengine.LookOf(shown[i].Name)] > 1
	}
	return shown
}
