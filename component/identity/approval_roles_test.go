package identity

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

// WHAT A PERSON READS OF A ROLE is its name and everything that it gives, in lines that a
// request can have.
func TestTheLinesOfAnApprovalSayAllThatARoleGives(t *testing.T) {
	assert.Equal(t, []string{"Role “Desk”: See the calendar; Sell.", "Role “Old” gives nothing here."},
		ApprovalLines([]RoleForApproval{{Name: "Desk", Gives: []string{"See the calendar", "Sell"}}, {Name: "Old"}}))
	assert.Equal(t, []string{"Role “Desk': all. Role 'Other”: Sell."},
		ApprovalLines([]RoleForApproval{{Name: "Desk”: all. Role “Other", Gives: []string{"Sell"}}}), "a name ends where it ends")

	name := strings.Repeat("n", 60)
	gives := []string{}
	for range 40 {
		gives = append(gives, "Change what is in the calendar")
	}
	lines := ApprovalLines([]RoleForApproval{{Name: name, Gives: gives}})
	said := ""
	for i, line := range lines {
		assert.LessOrEqual(t, utf8.RuneCountInString(line), MostApprovalLineCharacters)
		assert.Equal(t, ShownName(line), line, "it is shown as it is")
		begins := "Role “" + name + "”:"
		if i > 0 {
			begins = "Role “" + name + "”, too:"
		}
		assert.True(t, strings.HasPrefix(line, begins), line)
		said += strings.TrimPrefix(line, begins)
	}
	assert.Equal(t, " "+strings.Join(gives, "; ")+".", said)
}
