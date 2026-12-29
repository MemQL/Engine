package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// THE RANK RULES, END TO END AGAINST A REAL ENGINE AND DATABASE.
//
// A green single-actor unit test is the false signal this area produces. The
// unit tests beside this one prove rankAdmitsRow answers correctly for a scope
// handed to it. Only these prove that the scope is RESOLVED from the real
// principal table, that the SQL half and the row gate agree about the same
// row, and that a page of peer-owned rows does not read as exhaustion.
//
// Postgres-gated like its neighbours; MEMQL_REQUIRE_DB=1 turns a skip into a
// failure rather than a green.
//
// THE SUBJECT IS v1:accounts:account, which declares the rank tier for real
// (`rankVisible`, `unowned="admin"`). A fixture concept would have been
// easier and would have measured the gate rather than the feature: the
// accounts constructs also carry `@requiresRank`, and the interaction between
// a construct floor and a row tier is exactly where a plausible-looking
// implementation goes wrong.

// rankActorCtx builds a caller the request path would build: an AccessContext
// carrying the role, plus the TokenInfo the mutation executor attributes
// writes to.
func rankActorCtx(userId string, role auth.Role) context.Context {
	ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   role,
	})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: userId})
}

// seedPrincipal installs persisted authorization evidence directly. These
// rank-matrix fixtures describe several independent hypothetical owners
// in a shared database; identity writes are tested by the isolated hierarchy
// suite. Each fixture version is removed when its test finishes.
func seedPrincipal(t *testing.T, eng *MemQLEngine, userId string, role auth.Role) {
	t.Helper()
	seedAuthorityFixture(t, eng, conceptIdentityUser, userId, map[string]any{
		"displayName": userId, "primaryEmail": userId + "@example.test", "role": string(role), "active": true,
	})
}

func seedAuthorityFixture(t *testing.T, eng *MemQLEngine, concept, uid string, payload map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	row := memorynodes.MemoryNode{ID: concept + ":" + BareShortId(uid), Concept: concept, Type: memorynodes.NodeTypeObject, CreatedAt: at, CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: encoded}
	if _, err := eng.database().NewInsert().Model(&row).Exec(context.Background()); err != nil {
		t.Fatal(err)
	}
	eng.InvalidateCacheForConcept(concept)
	t.Cleanup(func() {
		_, err := eng.database().NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id = ? AND concept = ? AND \"createdAt\" = ?", row.ID, concept, at).Exec(context.Background())
		if err != nil {
			t.Error(err)
		}
		eng.InvalidateCacheForConcept(concept)
	})
}

// seedAccountOwnedBy installs the account metadata for read/write policy tests.
// Account creation and ownership transitions have separate mutation tests.
func seedAccountOwnedBy(t *testing.T, eng *MemQLEngine, owner string, role auth.Role, id, name string) {
	t.Helper()
	if _, found, err := authorityRow(context.Background(), eng.database(), conceptIdentityUser, owner); err != nil {
		t.Fatal(err)
	} else if !found {
		seedPrincipal(t, eng, owner, role)
	}
	seedAuthorityFixture(t, eng, conceptAccount, id, map[string]any{"ownerUserId": owner, "name": name, "status": "active", "domainStatus": "unverified", "allowedApps": []string{"app:first", "app:second", "app:users", "app:accounts"}})
}

// accountsVisibleTo runs the real query and returns the ids that came back.
func accountsVisibleTo(t *testing.T, eng *MemQLEngine, userId string, role auth.Role) map[string]bool {
	t.Helper()
	res, err := eng.Execute(rankActorCtx(userId, role), `query clientAccountsAll(includeArchived: true)`)
	if err != nil {
		// A refusal is an ANSWER here -- the @requiresRank floor refusing a
		// caller below admin -- and the caller distinguishes it from an empty
		// result, which is the distinction the whole feature rests on.
		return nil
	}
	out := map[string]bool{}
	for _, n := range res.Bundle.GetNodes() {
		out[BareShortId(n.GetId())] = true
	}
	return out
}

// TestRankVisibleReadsPerRankPairAgainstARealDatabase is the per-pair matrix
// of the rank rule.
//
// The rule is `rank(roleOf(row.owner)) <= rank(actor)` -- PEERS INCLUDED at
// every rung -- and the pairs below are chosen so a `<` implementation and a
// `<=` one give different answers, which a same-rank-only or a
// strictly-below-only test would not distinguish.
func TestRankVisibleReadsPerRankPairAgainstARealDatabase(t *testing.T) {
	authtest.RolesDecide(t)
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("rankpair")

	// One principal per rung that clears the construct floor at all.
	// writer/reader are below it and are covered by the refusal case below.
	admin := "admin-" + suffix
	admin2 := "admin2-" + suffix
	dev := "dev-" + suffix
	owner := "owner-" + suffix

	seedPrincipal(t, eng, admin, auth.RoleAdmin)
	seedPrincipal(t, eng, admin2, auth.RoleAdmin)
	seedPrincipal(t, eng, dev, auth.RoleDeveloper)
	seedPrincipal(t, eng, owner, auth.RoleOwner)

	acctAdmin := "v1:accounts:account:a-" + suffix
	acctAdmin2 := "v1:accounts:account:a2-" + suffix
	acctDev := "v1:accounts:account:d-" + suffix
	acctOwner := "v1:accounts:account:o-" + suffix

	seedAccountOwnedBy(t, eng, admin, auth.RoleAdmin, acctAdmin, "Admin's client")
	seedAccountOwnedBy(t, eng, admin2, auth.RoleAdmin, acctAdmin2, "Another admin's client")
	seedAccountOwnedBy(t, eng, dev, auth.RoleDeveloper, acctDev, "Developer's client")
	seedAccountOwnedBy(t, eng, owner, auth.RoleOwner, acctOwner, "Owner's client")

	cases := []struct {
		name      string
		actor     string
		role      auth.Role
		sees      []string
		blind     []string
		rationale string
	}{
		{
			name:      "an admin sees their own, their PEER's, and nobody above",
			actor:     admin,
			role:      auth.RoleAdmin,
			sees:      []string{acctAdmin, acctAdmin2},
			blind:     []string{acctDev, acctOwner},
			rationale: "the rank rule includes peers (<=), and excludes every higher rung",
		},
		{
			name:      "a developer sees every account, the owner's included",
			actor:     dev,
			role:      auth.RoleDeveloper,
			sees:      []string{acctAdmin, acctAdmin2, acctDev, acctOwner},
			rationale: "developers and owners view and manage every account; the rank tier binds admins only (accountsStaff)",
		},
		{
			name:      "an owner sees every rung",
			actor:     owner,
			role:      auth.RoleOwner,
			sees:      []string{acctAdmin, acctAdmin2, acctDev, acctOwner},
			rationale: "owner is the top rung, so <= admits everyone",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := accountsVisibleTo(t, eng, c.actor, c.role)
			if got == nil {
				t.Fatalf("the read was REFUSED for %s; this actor clears the construct floor", c.role)
			}
			for _, id := range c.sees {
				if !got[BareShortId(id)] {
					t.Fatalf("%s cannot see %s. %s", c.role, id, c.rationale)
				}
			}
			for _, id := range c.blind {
				if got[BareShortId(id)] {
					t.Fatalf("%s CAN see %s, which is owned above their rank. %s", c.role, id, c.rationale)
				}
			}
		})
	}
}

// A developer reads AND edits an account the owner created; an admin still
// cannot see it. Developers and owners view and manage every account.
//
// The by-id read is the one a caller makes as the signed-in person to show or
// check one account. A developer who got zero rows there would be told
// "organization is not active or accessible" about an account they manage.
func TestADeveloperReadsAndEditsAnOwnersAccount(t *testing.T) {
	authtest.RolesDecide(t)
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("staff")

	owner := "sowner-" + suffix
	dev := "sdev-" + suffix
	admin := "sadmin-" + suffix
	seedPrincipal(t, eng, owner, auth.RoleOwner)
	seedPrincipal(t, eng, dev, auth.RoleDeveloper)
	seedPrincipal(t, eng, admin, auth.RoleAdmin)

	acct := "v1:accounts:account:s-" + suffix
	seedAccountOwnedBy(t, eng, owner, auth.RoleOwner, acct, "Owner's client")
	byId := fmt.Sprintf(`query clientAccountById(accountId: %s)`, langparser.QuoteString(BareShortId(acct)))

	res, err := eng.Execute(rankActorCtx(dev, auth.RoleDeveloper), byId)
	if err != nil {
		t.Fatalf("a developer's by-id read of the owner's account was refused: %v", err)
	}
	if n := len(res.Bundle.GetNodes()); n != 1 {
		t.Fatalf("a developer read %d rows of the owner's account by id, want 1", n)
	}

	rename := fmt.Sprintf(`mutation updateClientAccount(accountId: %s, name: "Renamed by a developer")`,
		langparser.QuoteString(BareShortId(acct)))
	if _, err := eng.Execute(rankActorCtx(dev, auth.RoleDeveloper), rename); err != nil {
		t.Fatalf("a developer could not edit the owner's account: %v", err)
	}
	res, err = eng.Execute(rankActorCtx(owner, auth.RoleOwner), byId)
	if err != nil || len(res.Bundle.GetNodes()) != 1 {
		t.Fatalf("the owner's read-back failed: %v", err)
	}
	if name := res.Bundle.GetNodes()[0].GetPayload().AsMap()["name"]; name != "Renamed by a developer" {
		t.Fatalf("after the developer's edit the account is named %v", name)
	}

	res, err = eng.Execute(rankActorCtx(admin, auth.RoleAdmin), byId)
	if err == nil && len(res.Bundle.GetNodes()) != 0 {
		t.Fatal("an admin can read an account owned above their rank; the rank tier must still bind admins")
	}
}

// A statement of a client's own names no kind in its plan, and nothing in the
// plan says that ranks decide about its rows. It is read again all the same when
// somebody's rank has changed.
func TestAStatementIsReadAgainWhenAnOwnerRises(t *testing.T) {
	authtest.RolesDecide(t)
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("rankrise")
	admin, colleague := "admin-"+suffix, "colleague-"+suffix
	account := "v1:accounts:account:a-" + suffix
	seedPrincipal(t, eng, admin, auth.RoleAdmin)
	seedAccountOwnedBy(t, eng, colleague, auth.RoleAdmin, account, "Client "+suffix)

	for _, statement := range []string{
		fmt.Sprintf("concept==v1:accounts:account && id==%q", account),
		fmt.Sprintf("id==%q", account),
		fmt.Sprintf("payload.name==%q", "Client "+suffix),
	} {
		reads := func() int {
			t.Helper()
			res, err := eng.Execute(rankActorCtx(admin, auth.RoleAdmin), statement)
			if err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
			return len(res.Bundle.GetRootIds())
		}
		if got := reads(); got != 1 {
			t.Fatalf("an admin reads %d rows by %s, want the client of a colleague of the same rank", got, statement)
		}
		seedPrincipal(t, eng, colleague, auth.RoleDeveloper)
		if got := reads(); got != 0 {
			t.Errorf("the client's owner is a developer now, and an admin still reads %d rows by %s", got, statement)
		}
		seedPrincipal(t, eng, colleague, auth.RoleAdmin)
	}
}

// The construct floor and the row tier are different gates, and a caller below
// the floor gets a REFUSAL rather than an empty page.
//
// The distinction is the whole reason the floor exists: an empty result is
// indistinguishable from "there is nothing here", which is the answer somebody
// who may not reach the surface should never be handed.
func TestACallerBelowTheConstructFloorIsRefusedNotEmptied(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("rankfloor")
	writer := "writer-" + suffix
	seedPrincipal(t, eng, writer, auth.RoleWriter)

	_, err := eng.Execute(rankActorCtx(writer, auth.RoleWriter), `query groupsForUser(userId: "other-user", includeRemoved: true)`)
	if err == nil {
		t.Fatal("a writer's lookup of another principal's groups was ALLOWED. @requiresRank(\"admin\") is " +
			"rank >= 200 and writer is 100; an empty page would be indistinguishable from an " +
			"empty cluster, which is why this refuses instead")
	}
	if !strings.Contains(err.Error(), "admin") {
		t.Fatalf("the refusal was %q, which does not name the role required", err)
	}
}

// THE PAGINATION INTERACTION.
//
// A post-filter-only implementation fills the scan window with rows the gate
// then drops; a short page is read as EXHAUSTION by the cursor logic, the
// cursor is withdrawn, and everything past it becomes unreachable. This seeds
// a wall of rows the reader must NOT see, followed by one they must, and
// requires paging to reach the visible one.
//
// THE WALL IS DEEPER THAN A PAGE, which is what lets this test fail. Read
// unpaginated, the page is MaxResults (500 rows): behind a 25-row wall a
// post-filter-only gate drops 25 of 500 rows, still fills most of the page,
// and the test would pass against exactly the implementation it exists to
// refuse.
//
// AND IT PAGES until the row arrives or the cursor ends. With the term pushed
// down, earlier runs' accounts that this admin MAY see can still sort ahead of
// this run's row on a reused database, so one page would measure how crowded
// the database is rather than the trap.
func TestAPageFullOfHigherRankedRowsDoesNotReadAsExhaustion(t *testing.T) {
	authtest.RolesDecide(t)
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("rankpage")

	admin := "padmin-" + suffix
	owner := "powner-" + suffix
	seedPrincipal(t, eng, admin, auth.RoleAdmin)
	seedPrincipal(t, eng, owner, auth.RoleOwner)

	// An explicit page keeps the wall deeper than a page whatever the engine's
	// configured MaxResults is, and keeps the seeding cheap.
	const pageSize = 10
	const wall = 25

	// A wall of owner-owned rows the admin may not see. Named so they sort
	// BEFORE the visible one under the query's `sort "name", "asc"`, which is
	// what puts them in the first scan windows.
	hidden := map[string]bool{}
	for i := 0; i < wall; i++ {
		id := fmt.Sprintf("v1:accounts:account:aa%02d-%s", i, suffix)
		seedAccountOwnedBy(t, eng, owner, auth.RoleOwner, id, fmt.Sprintf("AAA hidden %02d", i))
		hidden[BareShortId(id)] = true
	}
	// Directly behind the wall, so the first page past it must carry it.
	visible := "v1:accounts:account:ab-" + suffix
	seedAccountOwnedBy(t, eng, admin, auth.RoleAdmin, visible, "AAB visible")

	call := fmt.Sprintf(`paginate(query clientAccountsAll(includeArchived: true), %d)`, pageSize)
	ctx := rankActorCtx(admin, auth.RoleAdmin)
	cursor, pages, rows, reached := "", 0, 0, false
	for !reached {
		// A bound, not an expectation: the row sorts directly behind the wall.
		if pages == 500 {
			t.Fatalf("paged %d times without reaching the admin's own account: the cursor is not "+
				"advancing, or %d accounts this admin may read sort ahead of it", pages, pages*pageSize)
		}
		res, err := eng.Execute(ContextWithCursor(ctx, cursor), call)
		if err != nil {
			t.Fatalf("page %d of the admin's read: %v", pages+1, err)
		}
		pages++
		for _, n := range res.Bundle.GetNodes() {
			rows++
			id := BareShortId(n.GetId())
			if hidden[id] {
				t.Fatalf("the admin read %s, an account owned above their rank", id)
			}
			if id == BareShortId(visible) {
				reached = true
			}
		}
		if cursor = res.GetMeta().Cursor; cursor == "" {
			break
		}
	}
	if !reached {
		t.Fatalf("the admin's OWN account did not come back behind %d rows they may not see: "+
			"the read ended after %d page(s) of %d holding %d row(s).\n"+
			"That is the pagination trap executor_filter.go documents: the rank term was "+
			"post-filtered rather than pushed down, the scan window filled with the hidden rows, "+
			"the short page read as exhaustion, and everything past it -- including this row -- "+
			"became unreachable.", wall, pages, pageSize, rows)
	}
}

// Per non-principal actor class: the rank rules do not govern them.
//
// The failure this prevents is a retention sweep that retires nothing, which
// looks exactly like a sweep with nothing to retire.
func TestNonPrincipalActorsAreNotGovernedByRank(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("ranksys")

	owner := "sysowner-" + suffix
	seedPrincipal(t, eng, owner, auth.RoleOwner)
	acct := "v1:accounts:account:sys-" + suffix
	seedAccountOwnedBy(t, eng, owner, auth.RoleOwner, acct, "Owned by an owner")

	for _, c := range []struct {
		name string
		ctx  context.Context
	}{
		{"a maintenance actor", auth.ContextWithAccess(context.Background(), auth.MaintenanceActor(auth.AutomationOriginEngine, "seedSelfAccount"))},
		{"the seed materializer", systemActorContext(context.Background())},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := auth.ContextWithToken(c.ctx, &auth.TokenInfo{Subject: "system"})
			// The write guard is what this rule is about: an unranked actor
			// keeps the cluster-owner escape it carries RoleOwner for.
			decl := rowAuthzDeclFor(conceptAccountsAccount)
			if decl == nil {
				t.Fatal("v1:accounts:account declares no tier; this test measures nothing")
			}
			if _, escaped := rowAuthzWriteEscapeFor(ctx, decl); !escaped {
				t.Fatalf("%s lost the write escape on the accounts tier. Every boot seed and "+
					"retention sweep over a rank concept would stop, silently.", c.name)
			}
			// And it can still READ the row -- the sweep has to find work
			// before it can do any.
			res, err := eng.Execute(auth.ContextWithInternalOrigin(ctx),
				fmt.Sprintf(`concept==%q && row.id==%q`, conceptAccountsAccount, acct))
			if err != nil {
				t.Fatalf("%s could not read the row it must sweep: %v", c.name, err)
			}
			if len(res.Bundle.GetNodes()) == 0 {
				t.Fatalf("%s read ZERO rows for an id that exists -- the shape of a sweep that "+
					"retires nothing and reports success", c.name)
			}
		})
	}
}

// TestCreateRoleAcceptsAliases is the gate that catches `aliases` landing
// null on every seeded role row.
//
// A TEXT GATE CANNOT. A check that parses `dsl/rbac/seeds.memql` as TEXT and
// compares numbers, a lint that loads the tree, and a smoke test that boots
// the engine all stay green while `createRole` neither declares nor accepts
// the field -- and the seed materializer, which writes base roles THROUGH this
// mutation, drops it on every write, so every stored row carries null.
//
// What makes it invisible is worth stating, because it is the reason a DSL
// field needs a test at the MUTATION and not only at the seed: the ENGINE has
// a compiled fallback (`auth.RoleRank`) that knows the five base roles, so
// nothing server-side misbehaves. A reader of the ladder that keeps no such
// fallback resolves an alias to no rung, and refuses every gated surface to
// every principal holding an alias-only role.
//
// Written against createRole rather than against the seeded rows so it is
// deterministic: the shared test database holds whatever a previous boot
// seeded, and a test that reads those rows measures that history rather than
// this contract.
func TestCreateRoleAcceptsAliases(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("alias")
	slug := "lead-" + suffix
	alias := "leader-" + suffix

	// THE SEED MATERIALIZER'S OWN ACTOR, which is the writer this test is
	// about -- base roles are written through createRole by exactly this
	// caller, and a dropped `aliases` there is what this catches.
	//
	// It also sidesteps a dependency on the order of seeding. The rank-bound
	// guard resolves the CREATOR's rank by reading the role CATALOG, so an
	// ordinary owner-role caller ranks 400 against a seeded database and 0
	// against a fresh one -- and 0 forbids authoring anything. A system actor
	// is exempt (isSystemActor), so this measures the mutation's accept list
	// rather than whether the catalog happened to be seeded first.
	ctx := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	q := fmt.Sprintf(`mutation createRole(roleId: %s, slug: %s, name: %s, rank: 250, aliases: [%s])`,
		langparser.QuoteString("v1:rbac:role:"+slug),
		langparser.QuoteString(slug),
		langparser.QuoteString("Lead"),
		langparser.QuoteString(alias))
	if _, err := eng.Execute(ctx, q); err != nil {
		t.Fatalf("createRole with aliases: %v", err)
	}

	ladder := eng.rankLadder(context.Background())
	if got := ladder.rankOf(slug); got != 250 {
		t.Fatalf("the custom role's own slug ranks %d, want 250 -- the row did not land", got)
	}
	if _, stored := ladder.ranks[alias]; !stored {
		t.Fatalf("createRole DROPPED `aliases`: %q resolves to no rung in the ladder read from rows.\n"+
			"A field the mutation does not ACCEPT is a field the seed materializer writes as null,\n"+
			"in silence. The engine survives that through auth.RoleRank; a reader of the ladder\n"+
			"with no such fallback would refuse every gated surface to every principal holding an\n"+
			"alias-only role.", alias)
	}
	if got := ladder.rankOf(alias); got != 250 {
		t.Fatalf("the alias ranks %d, want 250 -- it resolved to the wrong rung", got)
	}
}
