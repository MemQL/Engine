package memql

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// EVERY WAY IN, by where the program stores somebody new, and what they have from the first
// moment where places decide. Each ends with a person who has at least one role, or with the
// Owner, who has none. A place that is not here fails the test: say what it does, and see to
// it that whoever comes in there has a role.
var everyWayIn = map[string]string{
	// where a row is stored
	"component/memql/let_in.go: appendRow(ctx, conceptIdentityUser, who.UserID, who.row(auth.RoleOwner": "LetIn: the first Owner",
	"component/memql/let_in.go: appendRow(ctx, conceptIdentityUser, who.UserID, person":                 "LetIn: the member whom an invitation invites, with its roles",
	"component/memql/ownership.go: s.putNewcomer(":                                                      "a handover to somebody new: the ownership stores them as the Owner",
	"component/memql/manager.go: appendRow(ctx, conceptIdentityUser, w.actor, person":                   "an accepted offer: the Manager, who has no roles",
	"component/identity/http/manager.go: Newcomer = ":                                                   "an accepted offer by somebody new: the Manager",
	"component/memql/executor_mutation.go: addsSomebody(":                                               "createUser and insert: refused without a role",
	"dsl/identity/mutations.memql: mutation user createUser {":                                          "the Owner or a Manager adds somebody by hand, with roles",
	"dsl/identity/mutations.memql: mutation user createUserOnFirstLogin {":                              "only where roles decide (CreateUserOnFirstLogin)",

	// where somebody who is there is changed, so that nobody comes in
	"component/memql/account_access_writer.go: appendRow(ctx, conceptIdentityUser, userID, p":         "another role of before",
	"component/memql/account_access_writer.go: appendRow(ctx, conceptIdentityUser, userID, person":    "another place: whoever is let in again by an account has one of before, or none",
	"component/memql/account_placement.go: appendRow(wctx, conceptIdentityUser, userID, p":            "somebody without an account is put into one",
	"component/memql/address_shown.go: appendRow(ctx, conceptIdentityUser, userID, person":            "their address is shown to be theirs",
	"component/memql/ownership.go: appendRow(ctx, conceptIdentityUser, x.uid, u":                      "a handover: the Owner, and whoever was",
	"component/memql/manager.go: appendRow(ctx, conceptIdentityUser, person.ID, row":                  "a Manager stops: a member, with the roles that the Owner names",
	"component/memql/handing_on.go: appendRow(ctx, conceptIdentityUser, former.ID, row":               "the former Owner, who is on the team",
	"component/memql/handing_on.go: appendRow(ctx, conceptIdentityUser, person.ID, row":               "people of the team, who get another who brought them in",
	"component/memql/person_removal.go: appendRow(ctx, conceptIdentityUser, person, p":                "somebody is removed or leaves, or is kept",
	"component/memql/person_return.go: appendRow(ctx, conceptIdentityUser, person.ID, p":              "somebody is brought back: a member, with the roles that are named then",
	"component/memql/person_erasing.go: appendRow(ctx, conceptIdentityUser, person, p":                "somebody is about to be erased",
	"component/memql/person_erasing.go: appendRow(ctx, conceptIdentityUser, person, left":             "somebody is erased, but for the name",
	"component/memql/recovery_key_use.go: appendRow(ctx, conceptIdentityUser, key.person, key.theirs": "a recovery key is used",

	// who asks for it
	"component/identity/store.go: .LetIn(":                                "the one call of the engine, for the two below",
	"component/identity/store.go: mutation createUserOnFirstLogin(":       "only where roles decide",
	"component/identity/http/bootstrap_enrollment.go: .CreateFirstOwner(": "whoever claims the instance: the Owner",
	"component/identity/invitation/accept.go: .LetInByInvitation(":        "an accepted invitation, by its link, by a letter, and for a request that was approved",
	"component/identity/invitation/accept.go: .CreateUserOnFirstLogin(":   "the same where roles decide",
	"component/identity/magiclink/verifier.go: .CreateUserOnFirstLogin(":  "a letter without an invitation: refused where places decide",
	"component/identity/http/oidc_signin.go: .CreateUserOnFirstLogin(":    "the directory: waits for an invitation where places decide",
	"component/identity/http/ownership.go: .CreateUserOnFirstLogin(":      "a handover where roles decide",
	"component/identity/http/ownership.go: Newcomer = ":                   "a handover to somebody new: the Owner",
}

var (
	storesSomebody = regexp.MustCompile(`\.LetIn\(|\.LetInByInvitation\(|\.CreateUserOnFirstLogin\(|\.CreateFirstOwner\(|\baddsSomebody\(|Newcomer = |mutation createUser(OnFirstLogin)?\(|` +
		`insert\("?v1:identity:user"|appendRow\([^,]*, conceptIdentityUser, [^,]*, [^)]*|s\.putNewcomer\(|"createUser(OnFirstLogin)?"`)
	personMutation = regexp.MustCompile(`(?ms)^(mutation user \w+ \{).*?^\}`)
	insertsARow    = regexp.MustCompile(`(?m)^\s+insert \{`)
)

func TestEveryWayInIsListed(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]bool{}
	for _, part := range []string{"app", "cmd", "component", "core", "dsl", "integrations"} {
		if _, err := os.Stat(filepath.Join(root, part)); os.IsNotExist(err) {
			continue
		}
		require.NoError(t, filepath.WalkDir(filepath.Join(root, part), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			name, _ := filepath.Rel(root, path)
			name = filepath.ToSlash(name)
			isGo := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
			if !isGo && !strings.HasSuffix(name, ".memql") {
				return nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(text), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "func ") {
					continue
				}
				for _, at := range storesSomebody.FindAllString(line, -1) {
					found[name+": "+at] = true
				}
			}
			if !isGo {
				for _, mutation := range personMutation.FindAllStringSubmatch(string(text), -1) {
					if insertsARow.MatchString(mutation[0]) {
						found[name+": "+mutation[1]] = true
					}
				}
			}
			return nil
		}))
	}
	for way := range found {
		assert.NotEmpty(t, everyWayIn[way], "a way in that is not listed: %s", way)
	}
	for way := range everyWayIn {
		assert.True(t, found[way], "%s is no way in any more", way)
	}
}
