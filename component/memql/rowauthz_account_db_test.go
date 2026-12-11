package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The account grant against a real database.
//
// The unit tests beside this file inject a resolved scope and measure the GATE.
// These measure the RESOLUTION: real membership rows, real group rows, the real
// SQL the filter compiles to, and the real plan cache. Every claim that "a
// member of Acme's group reads Acme's rows and not another account's" is a
// claim about this path.

// accountListDomain declares the LIST form of the account grant, which no
// concept of the tree declares: a row names the accounts it is shared with in
// `accountIds`, and the grant admits a member of any one of them. The concept
// declares no @belongsTo, so the engine files the row in no account and stores
// the list as written: what is measured is the read, over a list that names
// several accounts, one other account, or none.
const accountListDomain = "acctlist"

const accountListConcept = "v1:" + accountListDomain + ":sharedRow"

const accountListConcepts = `use identity.concepts.{ user }

/// A row its creator owns, shared with the accounts its list names.
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountIds")
concept sharedRow {
  ownerUserId string!
  title       string!
  accountIds  []string
  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
}
`

// seedGroup writes a group row through the real @serverOnly mutation.
func seedGroup(t *testing.T, eng *MemQLEngine, id, name, kind, accountId string) {
	t.Helper()
	// Organization fixtures include the account's explicit app ceiling.
	// A group pointing at no account is not an authorization grant.
	if accountId != "" {
		_, found, err := authorityRow(context.Background(), eng.database(), conceptAccount, accountId)
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			owner := "fixture-owner-" + BareShortId(accountId)
			seedPrincipal(t, eng, owner, auth.Role("viewer"))
			seedAuthorityFixture(t, eng, conceptAccount, accountId, map[string]any{"name": name, "status": "active", "ownerUserId": owner, "domainStatus": "unverified", "allowedApps": []string{"app:first", "app:second", "app:users", "app:accounts"}})
		}
	}
	q := fmt.Sprintf(
		`mutation writeGroup(groupId: %s, name: %s, kind: %s, accountId: %s, status: "active")`,
		langparser.QuoteString(id), langparser.QuoteString(name),
		langparser.QuoteString(kind), langparser.QuoteString(accountId))
	if _, err := eng.Execute(groupSeedCtx(), q); err != nil {
		t.Fatalf("seed group %s: %v", id, err)
	}
}

// seedMembership writes a membership row at the derived id.
func seedMembership(t *testing.T, eng *MemQLEngine, groupId, userId, status string) {
	t.Helper()
	parent, err := eng.Execute(groupSeedCtx(), fmt.Sprintf(`query groupById(groupId: %s)`, langparser.QuoteString(groupId)))
	if err != nil {
		t.Fatal(err)
	}
	account := ""
	if rows := MaterializeRows(parent); len(rows) != 0 {
		account, _ = rows[0]["accountId"].(string)
	}
	q := fmt.Sprintf(
		`mutation writeGroupMembership(membershipId: %s, groupId: %s, userId: %s, origin: "added", status: %s, accountId: %s)`,
		langparser.QuoteString(groupId+"-"+userId), langparser.QuoteString(groupId),
		langparser.QuoteString(userId), langparser.QuoteString(status), langparser.QuoteString(account))
	if _, err := eng.Execute(groupSeedCtx(), q); err != nil {
		t.Fatalf("seed membership %s/%s: %v", groupId, userId, err)
	}
}

// groupSeedCtx is the scaffolding actor. Internal origin because both writers
// are @serverOnly, and a cluster owner because the rows are unowned.
func groupSeedCtx() context.Context {
	ctx := auth.ContextWithInternalOrigin(
		auth.ContextWithAccess(context.Background(), &auth.AccessContext{
			UserId:    "account-db-seeder",
			Role:      auth.RoleOwner,
			Unranked:  true,
			Synthetic: true,
		}))
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: "account-db-seeder"})
}

func TestAccountGrantAdmitsAListFieldByOverlap(t *testing.T) {
	// The engine is booted after the mount, so it has the fixture domain.
	mountFixtureDomain(t, accountListDomain, fstest.MapFS{
		"concepts.memql": {Data: []byte(accountListConcepts)},
	})
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctlist")

	acme := "acme-" + suffix
	member := "member-" + suffix
	builder := "builder-" + suffix
	seedPrincipal(t, eng, member, auth.RoleWriter)
	seedPrincipal(t, eng, builder, auth.RoleWriter)
	seedGroup(t, eng, "g-"+acme, "Acme", "account", acme)
	seedMembership(t, eng, "g-"+acme, member, "active")

	// The fixture declares account="accountIds" -- the LIST form, and the
	// one the single jsonb containment test has to answer for as well.
	seedRow := func(id string, accounts []string) {
		t.Helper()
		payload := map[string]any{
			"ownerUserId": builder,
			"title":       id,
		}
		if accounts != nil {
			payload["accountIds"] = accounts
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal row: %v", err)
		}
		if _, err := eng.Execute(groupSeedCtx(), fmt.Sprintf(`insert(%s, id=%s, payload=%s)`,
			langparser.QuoteString(accountListConcept), langparser.QuoteString(id), string(encoded))); err != nil {
			t.Fatalf("seed row %s: %v", id, err)
		}
	}
	seedRow("row-hit-"+suffix, []string{"other-" + suffix, acme})
	seedRow("row-miss-"+suffix, []string{"other-" + suffix})
	seedRow("row-empty-"+suffix, []string{})

	res, err := eng.Execute(rankActorCtx(member, auth.RoleWriter), `concept==`+langparser.QuoteString(accountListConcept))
	if err != nil {
		t.Fatalf("read rows: %v", err)
	}
	visible := map[string]bool{}
	for _, n := range res.Bundle.GetNodes() {
		visible[BareShortId(n.GetId())] = true
	}
	if !visible["row-hit-"+suffix] {
		t.Fatal("a list field containing the member's account did not admit the row -- the overlap form is broken")
	}
	if visible["row-miss-"+suffix] {
		t.Fatal("a list field WITHOUT the member's account admitted the row")
	}
	if visible["row-empty-"+suffix] {
		t.Fatal("an EMPTY list admitted the row -- an untied row is not everyone's")
	}
}

// THE GROUP READS THEMSELVES, through the real engine.
//
// Each of the five unpaged group reads answers two callers: a system actor
// (internal origin plus a cluster owner, the actor server code that manages
// groups runs as) and the organization's own member -- and refuses a caller
// outside the organization. Nothing else evaluates these filters against a
// real database, so without this a filter change that broke either half would
// go unnoticed.
func TestGroupQueriesAnswerForSystemActorAndOrganizationMembers(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("groupreads")

	account := "acct-" + suffix
	member := "member-" + suffix
	seedPrincipal(t, eng, member, auth.RoleWriter)
	seedGroup(t, eng, "g-"+suffix, "Readable", "custom", account)
	seedMembership(t, eng, "g-"+suffix, member, "active")

	// The system actor: internal origin plus a cluster owner.
	sys := groupSeedCtx()

	rowsOf := func(t *testing.T, ctx context.Context, q string) int {
		t.Helper()
		res, err := eng.Execute(ctx, q)
		if err != nil {
			// A refusal is an answer -- the @requiresRank floor turning a
			// caller away -- and it is distinct from an empty result, which
			// is the distinction these queries rest on.
			return -1
		}
		return len(res.Bundle.GetNodes())
	}

	for _, tc := range []struct{ name, query string }{
		{"groupsAll", `query groupsAll(includeArchived: true)`},
		{"groupById", fmt.Sprintf(`query groupById(groupId: %s)`, langparser.QuoteString("g-"+suffix))},
		{"groupsForAccount", fmt.Sprintf(`query groupsForAccount(accountId: %s)`, langparser.QuoteString(account))},
		{"membersOfGroup", fmt.Sprintf(`query membersOfGroup(groupId: %s, includeRemoved: true)`, langparser.QuoteString("g-"+suffix))},
		{"groupsForUser", fmt.Sprintf(`query groupsForUser(userId: %s, includeRemoved: true)`, langparser.QuoteString(member))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rowsOf(t, sys, tc.query); got <= 0 {
				t.Fatalf("%s answered %d rows for the system actor. Server code that manages groups "+
					"reads through this query under exactly that actor, so a filter it cannot satisfy "+
					"makes every group operation fail.", tc.name, got)
			}
			got := rowsOf(t, rankActorCtx(member, auth.RoleWriter), tc.query)
			if tc.name == "groupsForUser" {
				if got != -1 {
					t.Fatalf("arbitrary principal membership lookup must keep its admin floor, got %d", got)
				}
			} else if got <= 0 {
				t.Fatalf("%s must admit the organization's member, got %d", tc.name, got)
			}
			if got := rowsOf(t, rankActorCtx("outside-"+suffix, auth.RoleWriter), tc.query); got > 0 {
				t.Fatalf("%s disclosed %d group rows outside the caller's organization", tc.name, got)
			}
		})
	}
}

// The three @serverOnly account reads, for the same reason: each runs under a
// system actor at boot or on a schedule, and a conjunct that actor cannot
// satisfy turns the walk, the backfill or domain join into a silent no-op that
// reports success.
func TestTheServerOnlyAccountReadsAnswerForTheirSystemActors(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("sysreads")
	sys := groupSeedCtx()

	// An account with a domain that is not yet verified, which is what the
	// walk looks for, and joining on -- refused before verification, so it
	// is stamped through the walk's own writer rather than at create.
	account := "acct-" + suffix
	seedAccountOwnedBy(t, eng, "owner-"+suffix, auth.RoleOwner, account, "Acme "+suffix)
	if _, err := eng.Execute(sys, fmt.Sprintf(
		`mutation updateClientAccount(accountId: %s, domain: %s)`,
		langparser.QuoteString(account), langparser.QuoteString("acme-"+suffix+".test"))); err != nil {
		t.Fatalf("set the account's domain: %v", err)
	}

	if res, err := eng.Execute(sys, `query accountsForGroupSweep()`); err != nil {
		t.Fatalf("accountsForGroupSweep is unreadable by the seed materializer's actor: %v", err)
	} else if len(res.Bundle.GetNodes()) == 0 {
		t.Fatal("accountsForGroupSweep answered nothing -- the boot backfill would give no account " +
			"a group, and would report success doing it")
	}
	if res, err := eng.Execute(sys, `query accountsForDomainWalk()`); err != nil {
		t.Fatalf("accountsForDomainWalk is unreadable by the reconciler's actor: %v", err)
	} else if len(res.Bundle.GetNodes()) == 0 {
		t.Fatal("accountsForDomainWalk answered nothing -- every client's domain would stay " +
			"unverified forever, although its record is published correctly")
	}
	// accountForDomainJoin answers nothing here on purpose: the account is
	// not verified and not joining. What is asserted is that it RUNS -- an
	// error would mean domain join is refused rather than declining.
	if _, err := eng.Execute(sys, fmt.Sprintf(`query accountForDomainJoin(domain: %s)`,
		langparser.QuoteString("acme-"+suffix+".test"))); err != nil {
		t.Fatalf("accountForDomainJoin is unreadable by the system actor: %v", err)
	}
}
