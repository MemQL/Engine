package identity

import (
	"strings"
	"unicode/utf8"
)

// MostApprovalLineCharacters is how long a line can be that a person reads before they approve
// something, and MostApprovalLines how many lines there are under the sentence.
const (
	MostApprovalLineCharacters = 120
	MostApprovalLines          = 60
)

// RoleForApproval is a role as a person reads it before they approve who gets it: its name, and
// each permission that it holds in the words of its app.
type RoleForApproval struct {
	Name  string
	Gives []string
}

// ApprovalLines is the lines that say these roles to whoever approves an invitation. Each begins
// with the name of its role. An invitation goes by an approval only that has all of them as they
// are (adminops, person_invitation.go), so they name everything that a role gives.
func ApprovalLines(roles []RoleForApproval) []string {
	lines := []string{}
	for _, role := range roles {
		name := "“" + NameInQuotes(role.Name) + "”"
		if len(role.Gives) == 0 {
			lines = append(lines, "Role "+name+" gives nothing here.")
			continue
		}
		line, begun := "Role "+name+":", false
		for _, word := range strings.Fields(ShownName(strings.Join(role.Gives, "; ") + ".")) {
			if begun && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > MostApprovalLineCharacters {
				lines = append(lines, line)
				line = "Role " + name + ", too:"
			}
			line, begun = line+" "+word, true
		}
		lines = append(lines, line)
	}
	return lines
}
