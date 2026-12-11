package rbac

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	componentAuth "github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// A DEVELOPER SETS A CLIENT UP WITHOUT THE OWNER. The case: a developer gives
// a client organization's group the apps its client needs -- an app and its
// share part, and two more apps -- and then reads what that client can open,
// to support them. Without `update` on `principal` in the developer role,
// every grant here is refused grant_caller_not_permitted and only the owner
// can do it.
//
// THE DEVELOPER IS THE ONE WHO CREATED THE ACCOUNT. A grant to a client's
// group, and reading what its people can open, are its managers' (and, for
// the read, the cluster owner's), and creating the account is what makes the
// developer one: its Developer when the primary owner stands in as its owner,
// and its owner where the cluster names no primary owner to stand in. Either
// is a manager, so the case holds on a database whose primary account names
// anybody or nobody. A developer the account never added is refused
// (client_grants_db_test.go).
//
// THE ROLES ARE THE SEEDS' OWN, read from dsl/rbac/seeds.memql, so this case
// fails when a seed row it relies on is removed -- not a ladder in miniature
// that would keep passing. Two things are added. One is the organization's
// moderator, a role scoped to the organization. The other is the client's
// apps, which the engine's seeds do not carry: an app's capabilities arrive as
// its own seeds, and here every predefined role holds the client's apps, as an
// app's seeds would give them.

const onboardModeratorRole = "client-moderator"

var seedCapabilityRow = regexp.MustCompile(`seed capability \S+ \{\s*roleSlug:\s*"([^"]+)"\s+verb:\s*"([^"]+)"\s+resourceType:\s*"([^"]+)"`)

// seedCapabilityDeclaration counts the rows the seeds declare, so the pattern
// above is held to every one of them.
var seedCapabilityDeclaration = regexp.MustCompile(`(?m)^seed capability `)

// seededCatalogWithModerator is the predefined ladder with every capability row
// the seeds give it and the client's apps, plus one organization role scoped to
// `account`.
func seededCatalogWithModerator(t *testing.T, account string) *testCatalog {
	t.Helper()
	src, err := os.ReadFile("../../dsl/rbac/seeds.memql")
	if err != nil {
		t.Fatalf("reading the seeds: %v", err)
	}
	c := &testCatalog{
		ranks: map[string]int{"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100,
			"viewer": 50, "reader": 50, onboardModeratorRole: 20},
		canonical: map[string]string{"owner": "owner", "developer": "developer", "admin": "admin", "user": "user",
			"writer": "user", "viewer": "viewer", "reader": "viewer", onboardModeratorRole: onboardModeratorRole},
		names: map[string]string{"owner": "Owner", "developer": "Developer", "admin": "Admin", "user": "Member",
			"viewer": "Viewer", onboardModeratorRole: "Client moderator"},
		scopes:   map[string]string{onboardModeratorRole: account},
		inactive: map[string]bool{},
		grants:   map[string]map[componentAuth.VerbResource]bool{},
	}
	rows := seedCapabilityRow.FindAllStringSubmatch(string(src), -1)
	if declared := len(seedCapabilityDeclaration.FindAllString(string(src), -1)); len(rows) != declared {
		t.Fatalf("read %d capability rows of the %d the seeds declare; the pattern no longer matches them", len(rows), declared)
	}
	for _, m := range rows {
		if c.grants[m[1]] == nil {
			c.grants[m[1]] = map[componentAuth.VerbResource]bool{}
		}
		c.grants[m[1]][componentAuth.VerbResource{Verb: m[2], Resource: m[3]}] = true
	}
	for _, role := range []string{"owner", "developer", "admin", "user", "viewer"} {
		if c.grants[role] == nil {
			c.grants[role] = map[componentAuth.VerbResource]bool{}
		}
		for _, app := range clientApps {
			c.grants[role][componentAuth.VerbResource{Verb: app.verb, Resource: app.resource}] = true
		}
	}
	c.grants[onboardModeratorRole] = map[componentAuth.VerbResource]bool{
		{Verb: "read", Resource: "data"}: true, {Verb: "update", Resource: "data"}: true,
	}
	return c
}

// The apps a client's group needs, and the organization each is answered in.
// Delegated app access is bounded by that organization's ceiling, the share
// part included.
var clientApps = []struct{ verb, resource, inAccount string }{
	{"read", "app:third", "account"},
	{"execute", "app:third/share", "account"},
	{"read", "app:first", "account"},
	{"read", "app:second", "account"},
}

func TestADeveloperGivesAClientGroupItsAppsAndReadsWhatTheClientCanOpen(t *testing.T) {
	w := newAccessWorld(t)
	account := w.id("harbor")
	componentAuth.SetCapabilityCatalog(seededCatalogWithModerator(t, account))
	developer := accessCaller(w.id("developer"), componentAuth.RoleDeveloper)
	w.person("developer", "developer")
	if _, err := w.eng.Execute(developer, fmt.Sprintf(`mutation createClientAccount(accountId: %s, name: "Harbor")`, langparser.QuoteString(account))); err != nil {
		t.Fatalf("the developer creating the client account: %v", err)
	}
	// ensureAccountGroup writes the account's group right after the account in
	// a running cluster; this engine runs no automations, so the case does.
	group := "acct-" + account
	w.group(group, "account", account)
	if _, err := w.eng.Execute(developer, fmt.Sprintf(`builtin accountAccessUpdate(accountId: %s, revision: %s, operation: "apps", apps: ["app:first", "app:second", "app:third"])`,
		langparser.QuoteString(account), langparser.QuoteString(fmt.Sprint(w.accountAccess(developer, account)["revision"])))); err != nil {
		t.Fatalf("the developer setting the client's apps: %v", err)
	}
	client := w.person("client", onboardModeratorRole)
	w.join(group, account, client)

	for _, app := range clientApps {
		res, err := w.eng.Execute(developer, fmt.Sprintf(
			`builtin grantSet(subjectKind: "group", subjectId: %s, verb: %s, resourceType: %s, effect: "allow")`,
			langparser.QuoteString(group), langparser.QuoteString(app.verb), langparser.QuoteString(app.resource)))
		if err != nil {
			t.Fatalf("grantSet %s %s: %v", app.verb, app.resource, err)
		}
		rows := memql.MaterializeRows(res)
		if len(rows) != 1 {
			t.Fatalf("grantSet %s %s answered %d rows", app.verb, app.resource, len(rows))
		}
		if ok, _ := rows[0]["ok"].(bool); !ok {
			t.Fatalf("a developer was refused %s %s on a client's group: %v", app.verb, app.resource, rows[0])
		}
	}

	// SUPPORT: the developer reads, through the engine's own resolver, what the
	// client can open in their organization -- each app from the group.
	got, err := readAccess(t, w.eng, developer, "user", client)
	if err != nil {
		t.Fatalf("a developer reading a client's access: %v", err)
	}
	for _, app := range clientApps {
		in := ""
		if app.inAccount != "" {
			in = account
		}
		expectAccess(t, got, in, app.verb, app.resource, true, "group", group)
	}
}

// THE OWNER STAYS OUT OF REACH. A group with the owner in it ranks as the owner,
// and nobody below an owner writes a grant for it -- grantSet's third rule,
// unchanged. Production consequence, stated: if the owner is ever a MEMBER of a
// client's group, only the owner can change that group's apps.
func TestADeveloperCannotGrantToAGroupTheOwnerIsIn(t *testing.T) {
	w := newAccessWorld(t)
	account := w.id("harbor")
	componentAuth.SetCapabilityCatalog(seededCatalogWithModerator(t, account))
	group := w.organization(account)
	w.join(group, account, w.person("owner", "owner"))
	developer := accessCaller(w.id("developer"), componentAuth.RoleDeveloper)
	w.person("developer", "developer")

	res, err := w.eng.Execute(developer, fmt.Sprintf(
		`builtin grantSet(subjectKind: "group", subjectId: %s, verb: "read", resourceType: "app:third", effect: "allow")`,
		langparser.QuoteString(group)))
	if err != nil {
		t.Fatalf("grantSet: %v", err)
	}
	rows := memql.MaterializeRows(res)
	if len(rows) != 1 {
		t.Fatalf("grantSet answered %d rows", len(rows))
	}
	if ok, _ := rows[0]["ok"].(bool); ok {
		t.Fatal("a developer wrote a grant for a group the owner is in")
	}
	if code, _ := rows[0]["code"].(string); code != codeGrantSubjectOutranksCaller {
		t.Fatalf("refused with %q, want %q", code, codeGrantSubjectOutranksCaller)
	}
}
