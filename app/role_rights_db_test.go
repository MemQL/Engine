package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// WHAT A ROLE HOLDS, WHO STANDS ABOVE WHOM, WHAT IS GRANTED BESIDE A ROLE AND
// WHICH ACCOUNT TAKES IN WHOM are rows the server writes.
//
// Every gate answers from them, and a node reads the roles again whenever one
// changes, so whoever writes such a row decides what people may do. The tests
// ask on a real node, over both routes, and the node says itself what a person
// may do before and after.

// replyOf is what an operation of the roles, the grants or the rights answered.
func replyOf(t *testing.T, got ruleAnswer) map[string]any {
	t.Helper()
	require.Empty(t, got.refused, "%s", got.route)
	type replies []map[string]struct {
		Payload map[string]any `json:"payload"`
	}
	var sent struct {
		Data   replies `json:"data"`
		Result struct {
			Data replies `json:"data"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(got.text), &sent), got.text)
	for _, row := range append(sent.Data, sent.Result.Data...) {
		for _, reply := range row {
			return reply.Payload
		}
	}
	require.Fail(t, "no reply", got.text)
	return nil
}

// decided is whether such an operation did what it was asked, and its reply,
// whose code says why it did not.
func decided(t *testing.T, got ruleAnswer) (ok bool, reply map[string]any) {
	t.Helper()
	reply = replyOf(t, got)
	ok, _ = reply["ok"].(bool)
	return ok, reply
}

// may asks the node what this person may do: one verb on one resource, as the
// person's own rights list it. Somebody whose role answers nothing gets no
// list, and may not.
func (p *rulePerson) may(t *testing.T, verb, resource string) bool {
	t.Helper()
	got := p.overHTTP(t, `builtin effectiveCapabilitiesForActor()`)
	if got.refused != "" {
		return false
	}
	entries, _ := replyOf(t, got)["entries"].([]any)
	for _, entry := range entries {
		if entry, _ := entry.(map[string]any); entry["verb"] == verb && entry["resource"] == resource {
			return entry["effect"] == "allow"
		}
	}
	return false
}

// versionsOf counts the stored versions of a kind's rows.
func (n *ruleNode) versionsOf(t *testing.T, kind string) int64 {
	t.Helper()
	count, err := n.db.NewSelect().Table("MemoryNodes").Where("concept = ?", kind).Count(context.Background())
	require.NoError(t, err)
	return count
}

func bareInsert(t *testing.T, kind, id string, payload map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	return fmt.Sprintf(`insert(%s, id=%s, payload=%s)`, langparser.QuoteString(kind), langparser.QuoteString(id), raw)
}

func TestNobodyWritesWhatDecidesRights(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	const (
		capability = "v1:rbac:capability"
		role       = "v1:rbac:role"
		grant      = "v1:rbac:grant"
		account    = "v1:accounts:account"
	)
	// Somebody on a role the cluster authored, below an admin.
	created, _ := decided(t, n.owner.overTheStream(t, `builtin roleCreate(slug: "lead", name: "Lead", rank: 150, `+
		`grants: [{verb: "read", resource: "data"}, {verb: "create", resource: "data"}, {verb: "read", resource: "principal"}])`))
	require.True(t, created)
	require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
	lead := n.someone(t, "lead")
	require.True(t, lead.may(t, "read", "principal"))

	// A client account with its group, which waits for the proof of its domain.
	for _, statement := range []string{
		`mutation createClientAccount(accountId: "client", name: "Client", domain: "client.example")`,
		`mutation updateClientAccount(accountId: "client", joinOnDomain: true)`,
	} {
		require.Empty(t, n.admin.overHTTP(t, statement).refused, statement)
	}
	waitForStartupRow(t, context.Background(), n.db, "v1:identity:group", groups.AccountGroupID("client"))

	allow := func(slug, verb, resource string) map[string]any {
		return map[string]any{"roleSlug": slug, "verb": verb, "resourceType": resource, "effect": "allow", "active": true}
	}
	rung := func(slug string, rank int, active bool) map[string]any {
		return map[string]any{"slug": slug, "name": slug, "rank": rank, "active": active}
	}
	// The same role by its own name, "writer" being another one of it.
	member := n.someone(t, "user")
	writers := []*rulePerson{n.owner, n.developer, n.admin, n.writer, member}
	adminActsOnDeveloper := func() bool {
		return n.admin.overHTTP(t, fmt.Sprintf(`builtin setUserDisplayName(userId: %s, displayName: "Renamed")`,
			langparser.QuoteString(n.developer.user))).refused == ""
	}
	for _, tc := range []struct {
		what     string
		kind, id string // the bare id, of a new row or of a stored one
		payload  map[string]any
		by       []*rulePerson
		right    func() bool // what the row is about, asked before and after
		had      bool
	}{
		// A right given to a role.
		{"a member's role gets a right", capability, "made", allow("user", "update", "principal"), writers,
			func() bool { return n.writer.may(t, "update", "principal") }, false},
		{"the member's other name gets a right", capability, "made", allow("writer", "update", "principal"), writers,
			func() bool { return n.writer.may(t, "update", "principal") }, false},
		{"an admin's role gets a right", capability, "made", allow("admin", "create", "construct"), writers,
			func() bool { return n.admin.may(t, "create", "construct") }, false},
		{"a developer's role gets a right", capability, "made", allow("developer", "execute", "app:accounts/placement"), writers,
			func() bool { return n.developer.may(t, "execute", "app:accounts/placement") }, false},
		// And taken from one.
		{"a right is denied to the owner's role", capability, "made",
			map[string]any{"roleSlug": "owner", "verb": "update", "resourceType": "principal", "effect": "deny", "active": true}, writers,
			func() bool { return n.owner.may(t, "update", "principal") }, true},
		{"a seeded right of the owner's role is turned off", capability, "cap-owner-update-principal",
			map[string]any{"active": false}, writers,
			func() bool { return n.owner.may(t, "update", "principal") }, true},
		// Who stands where.
		{"another role takes the members' name", role, "a-first", rung("writer", -1, true), writers,
			func() bool { return n.writer.may(t, "read", "data") }, true},
		{"another row of the owner's role is retired", role, "a-first", rung("owner", -1, false), writers,
			func() bool { return n.owner.may(t, "update", "principal") }, true},
		{"another row of the developer's role stands below an admin", role, "a-first", rung("developer", 1, true), writers,
			adminActsOnDeveloper, false},
		{"an authored role is retired", role, "lead", map[string]any{"active": false, "rank": -1}, writers,
			func() bool { return lead.may(t, "read", "principal") }, true},
		// What is granted beside a role. The owner reaches the same through
		// grantSet, which asks more and leaves an audit entry.
		{"a grant to a member", grant, "made",
			map[string]any{"subjectKind": "user", "subjectId": memqlengine.BareShortId(n.writer.user), "verb": "update",
				"resourceType": "principal", "effect": "allow", "active": true}, writers,
			func() bool { return n.writer.may(t, "update", "principal") }, false},
		// An account that takes in whoever arrives on a domain.
		{"a client account whose domain is proven", account, "made",
			map[string]any{"name": "Client", "status": "active", "domain": "other.example", "domainStatus": "verified", "joinOnDomain": true},
			[]*rulePerson{n.developer, n.admin, n.writer, member},
			func() bool { return n.placesOnArrival(t, "other.example") }, false},
		{"a client account's domain is proven", account, "client", map[string]any{"domainStatus": "verified"},
			[]*rulePerson{n.developer, n.admin, n.writer, member},
			func() bool { return n.placesOnArrival(t, "client.example") }, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			require.Equal(t, tc.had, tc.right(), "before")
			for _, p := range tc.by {
				for _, ask := range []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP} {
					stored, since := n.versionsOf(t, tc.kind), time.Now().UTC()
					got := ask(t, bareInsert(t, tc.kind, tc.id, tc.payload))
					assert.Contains(t, got.refused, tc.kind+": @serverWritten", "%s, as the %s: what refuses it", got.route, p.role)
					assert.Equal(t, stored, n.versionsOf(t, tc.kind), "%s, as the %s: the stored rows", got.route, p.role)
					require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
					assert.Equal(t, tc.had, tc.right(), "%s, as the %s: the right afterwards", got.route, p.role)
					n.takeBack(t, tc.kind, tc.id, since)
				}
			}
		})
	}
}

// placesOnArrival asks what a sign-in asks of somebody new with a verified
// address on this domain: whether an account takes them in.
func (n *ruleNode) placesOnArrival(t *testing.T, domain string) bool {
	t.Helper()
	placer := &groupPlacer{groups: groups.New(placerEngine{n.app.engine}, func(msg string, args ...any) { t.Log(append([]any{msg}, args...)...) })}
	placed, err := placer.arrivalPlaced(context.Background(), "somebody@"+domain, "writer")
	require.NoError(t, err)
	return placed
}

// takeBack removes what was written of a row since then, so that one write that
// went through does not decide the next answer.
func (n *ruleNode) takeBack(t *testing.T, kind, id string, since time.Time) {
	t.Helper()
	_, err := n.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept = ? AND id = ? AND "createdAt" >= ?`, kind, kind+":"+id, since)
	require.NoError(t, err)
	n.app.engine.InvalidateCacheForConcept(kind)
	require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
}

// The operations that give and take rights go on working for whoever may, over
// both routes, and the node takes a changed role in by itself.
func TestRolesGrantsAndAccountsAreChangedThroughTheirOperations(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	soon := func(t *testing.T, want bool, right func() bool, what string) {
		t.Helper()
		require.Eventually(t, func() bool { return right() == want }, patient, 20*time.Millisecond, what)
	}
	for i, route := range []struct {
		name string
		ask  func(*rulePerson, *testing.T, string) ruleAnswer
	}{
		{"over the stream", (*rulePerson).overTheStream},
		{"over HTTP", (*rulePerson).overHTTP},
	} {
		t.Run(route.name, func(t *testing.T) {
			slug := fmt.Sprintf("lead-%d", i)

			// A role is authored, worn, narrowed and retired.
			ok, reply := decided(t, route.ask(n.developer, t, fmt.Sprintf(`builtin roleCreate(slug: %q, name: "Lead", rank: %d, `+
				`grants: [{verb: "read", resource: "data"}, {verb: "create", resource: "data"}, {verb: "read", resource: "principal"}])`, slug, 150+i)))
			require.True(t, ok, reply)
			ok, reply = decided(t, route.ask(n.admin, t, fmt.Sprintf(`builtin roleCreate(slug: "above-%d", name: "Above", rank: 250, grants: [{verb: "read", resource: "data"}])`, i)))
			assert.False(t, ok, "an admin authored a role above their own: %v", reply)
			require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
			worn := n.someone(t, slug)
			sees := func() bool { return worn.may(t, "read", "principal") }
			soon(t, true, sees, "the authored role answers")

			ok, reply = decided(t, route.ask(n.developer, t, fmt.Sprintf(`builtin roleUpdate(slug: %q, grants: [{verb: "read", resource: "data"}])`, slug)))
			require.True(t, ok, reply)
			soon(t, false, sees, "the narrowed role answers")

			ok, reply = decided(t, route.ask(n.developer, t, fmt.Sprintf(`builtin roleDeactivate(slug: %q)`, slug)))
			assert.False(t, ok, "a role somebody holds was retired: %v", reply)
			n.change(t, worn.user, map[string]any{"role": "reader"})
			ok, reply = decided(t, route.ask(n.developer, t, fmt.Sprintf(`builtin roleDeactivate(slug: %q)`, slug)))
			assert.True(t, ok, reply)

			// A grant is set and revoked.
			sees = func() bool { return n.writer.may(t, "read", "app:cluster/automations") }
			require.False(t, sees())
			ok, reply = decided(t, route.ask(n.admin, t, fmt.Sprintf(`builtin grantSet(subjectKind: "user", subjectId: %q, `+
				`verb: "read", resourceType: "app:cluster/automations", effect: "allow")`, n.writer.user)))
			require.True(t, ok, reply)
			assert.True(t, sees(), "the grant answers")
			ok, reply = decided(t, route.ask(n.admin, t, fmt.Sprintf(`builtin grantRevoke(grantId: %q)`, reply["grantId"])))
			require.True(t, ok, reply)
			assert.False(t, sees(), "the revoked grant answers")

			// An account is made, described, given its domains and filed away by an
			// operator, and comes back by the cluster owner's hand.
			client := fmt.Sprintf("client-%d", i)
			stored := func() map[string]any { return n.stored(t, "v1:accounts:account")["v1:accounts:account:"+client] }
			for _, statement := range []string{
				fmt.Sprintf(`mutation createClientAccount(accountId: %q, name: "Client", domain: "%s.example")`, client, client),
				fmt.Sprintf(`mutation updateClientAccount(accountId: %q, notes: "Pays by the month", joinOnDomain: true)`, client),
				fmt.Sprintf(`mutation configureAccountDomains(accountId: %q, domains: ["%s.example"], defaultDomain: "%s.example")`, client, client, client),
			} {
				got := route.ask(n.admin, t, statement)
				require.Empty(t, got.refused, statement)
			}
			assert.Equal(t, "Pays by the month", stored()["notes"])
			assert.Equal(t, client+".example", stored()["defaultDomain"])
			assert.Equal(t, "unverified", stored()["domainStatus"], "a domain is proven by the check, not by saying so")
			// It takes in whoever arrives on its domain once that is proven, and until
			// it is filed away.
			places := func() bool { return n.placesOnArrival(t, client+".example") }
			assert.False(t, places())
			proven := bareInsert(t, "v1:accounts:account", client, map[string]any{"domainStatus": "verified"})
			assert.NotEmpty(t, route.ask(n.admin, t, proven).refused, "an admin proved a domain by saying so")
			require.Empty(t, route.ask(n.owner, t, proven).refused)
			soon(t, true, places, "the account takes in who arrives")
			got := route.ask(n.writer, t, fmt.Sprintf(`mutation updateClientAccount(accountId: %q, notes: "Mine")`, client))
			assert.NotEmpty(t, got.refused, "a member described a client account")
			got = route.ask(n.admin, t, fmt.Sprintf(`mutation archiveClientAccount(accountId: %q)`, client))
			require.Empty(t, got.refused)
			assert.Equal(t, "archived", stored()["status"])
			assert.False(t, places())
			back := bareInsert(t, "v1:accounts:account", client, map[string]any{"status": "active"})
			assert.NotEmpty(t, route.ask(n.admin, t, back).refused, "an admin wrote the account's row")
			require.Empty(t, route.ask(n.owner, t, back).refused)
			assert.Equal(t, "active", stored()["status"])
		})
	}
}

// TestWhoMayChangeAPersonWhoIsThere: three operations do, and each is declared for one
// right, `update` on `principal`. Whoever holds it is answered, by a role of the
// instance's own that has no other right on people or by a grant beside their role. Nobody
// else is, whatever other right on people they hold.
func TestWhoMayChangeAPersonWhoIsThere(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	for i, verb := range []string{"update", "create"} {
		made, reply := decided(t, n.owner.overHTTP(t, rendered("builtin", "roleCreate", map[string]any{"slug": "may-" + verb, "name": "May " + verb, "rank": 150 + i,
			"grants": []any{map[string]any{"verb": "read", "resource": "data"}, map[string]any{"verb": "create", "resource": "data"}, map[string]any{"verb": verb, "resource": "principal"}}})))
		require.True(t, made, "%v", reply)
	}
	require.NoError(t, n.app.engine.ReloadCapabilityCatalog(context.Background()))
	beside := func(role, effect string) *rulePerson {
		p := n.someone(t, role)
		p.as = role + ", " + effect
		set, reply := decided(t, n.owner.overHTTP(t, rendered("builtin", "grantSet", map[string]any{
			"subjectKind": "user", "subjectId": p.user, "verb": "update", "resourceType": "principal", "effect": effect})))
		require.True(t, set, "%v", reply)
		return p
	}

	them := n.someone(t, "reader")
	for _, who := range []struct {
		*rulePerson
		may bool
	}{
		{n.someone(t, "may-update"), true}, {n.someone(t, "may-create"), false},
		{beside("writer", "allow"), true}, {beside("admin", "deny"), false},
		{n.admin, true}, {n.writer, false},
	} {
		for _, ask := range []func(*testing.T, string) ruleAnswer{who.overTheStream, who.overHTTP} {
			n.change(t, them.user, map[string]any{"displayName": "Theirs", "deletionScheduledAt": time.Now().UTC().Format(time.RFC3339)})
			for _, call := range []string{
				rendered("builtin", "setUserDisplayName", map[string]any{"userId": them.user, "displayName": "Renamed"}),
				rendered("builtin", "revokeUserSession", map[string]any{"sessionId": n.signIn(t, n.cluster, them.user).sid}),
				rendered("builtin", "cancelUserDeletion", map[string]any{"userId": them.user}),
			} {
				got := ask(t, call)
				if who.may {
					assert.Empty(t, got.refused, "%s, as the %s: %s", got.route, who.who(), call)
					continue
				}
				assert.Contains(t, got.refused, "requires the update on principal capability", "%s, as the %s: %s", got.route, who.who(), call)
			}
			row := n.stored(t, personKind)[them.user]
			assert.Equal(t, who.may, row["displayName"] == "Renamed" && row["deletionScheduledAt"] == "", "as the %s: %v", who.who(), row)
		}
	}
}
