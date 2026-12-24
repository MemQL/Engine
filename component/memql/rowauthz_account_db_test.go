package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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

// AN ACCOUNT'S GROUPS ARE FOUND IN EITHER SPELLING OF ITS ID, whichever of them the
// call has: its own group names it bare, and one that somebody makes in it names it in
// full.
func TestTheGroupsOfAnAccountAreFoundInEitherSpelling(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	suffix, full := uniqueSuffix("spelling"), conceptAccount+":"
	mine, other := "mine-"+suffix, "other-"+suffix
	for name, account := range map[string]string{"Bare": mine, "In full": full + mine, "Another's": other, "Another's in full": full + other, "Nobody's": ""} {
		seedGroup(t, eng, strings.ToLower(strings.NewReplacer(" ", "-", "'", "").Replace(name))+"-"+suffix, name, "custom", account)
	}
	for _, account := range []string{mine, full + mine} {
		res, err := eng.Execute(groupSeedCtx(), fmt.Sprintf(`query groupsForAccount(accountId: %s)`, langparser.QuoteString(account)))
		if err != nil {
			t.Fatalf("%s: %v", account, err)
		}
		var names []string
		for _, row := range MaterializeRows(res) {
			names = append(names, stringFromAny(row["name"]))
		}
		if !slices.Equal(names, []string{"Bare", "In full"}) {
			t.Errorf("%s: %q", account, names)
		}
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

// boardsVisibleTo reads every board (catalogBoard) the caller may see, through
// the ordinary read path, and returns their bare ids.
func boardsVisibleTo(t *testing.T, eng *MemQLEngine, userId string, role auth.Role) map[string]bool {
	t.Helper()
	res, err := eng.Execute(rankActorCtx(userId, role),
		fmt.Sprintf(`concept==%s`, langparser.QuoteString(catalogBoard)))
	if err != nil {
		t.Fatalf("read boards as %s: %v", userId, err)
	}
	out := map[string]bool{}
	for _, n := range res.Bundle.GetNodes() {
		out[BareShortId(n.GetId())] = true
	}
	return out
}

// seedBoardFor writes a board row (catalogBoard, an organization kind) owned
// by `owner` and tied to `accountId`, as a raw insert. The catalog kinds must
// be mounted (mountCatalogKinds).
func seedBoardFor(t *testing.T, eng *MemQLEngine, id, owner, accountId string) {
	t.Helper()
	payload := map[string]any{
		"ownerUserId": owner,
		"title":       id,
		"status":      "live",
	}
	if accountId != "" {
		payload["accountId"] = accountId
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal board: %v", err)
	}
	q := fmt.Sprintf(`insert(%s, id=%s, payload=%s)`,
		langparser.QuoteString(catalogBoard), langparser.QuoteString(id), string(encoded))
	if _, err := eng.Execute(groupSeedCtx(), q); err != nil {
		t.Fatalf("seed board %s: %v", id, err)
	}
}

// THE ACCOUNT GRANT ON A BOARD (catalogBoard), an organization kind that
// declares the grant in its single form: @rowAuthz(owner="ownerUserId",
// clusterOwner, account="accountId"). Each test mounts the catalog kinds and
// boots its engine after the mount, so the engine has them.

func TestAccountGrantAdmitsAMemberAcrossTheWholeReadPath(t *testing.T) {
	mountCatalogKinds(t)
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctgrant")

	acme := "acme-" + suffix
	beta := "beta-" + suffix
	member := "member-" + suffix
	stranger := "stranger-" + suffix
	builder := "builder-" + suffix

	seedPrincipal(t, eng, member, auth.RoleWriter)
	seedPrincipal(t, eng, stranger, auth.RoleWriter)
	seedPrincipal(t, eng, builder, auth.RoleWriter)

	seedGroup(t, eng, "g-"+acme, "Acme", "account", acme)
	seedGroup(t, eng, "g-"+beta, "Beta", "account", beta)
	seedMembership(t, eng, "g-"+acme, member, "active")

	// Both boards are owned by somebody ELSE, which is the whole point: under
	// a plain owner tier neither would be visible to anybody but the builder.
	seedBoardFor(t, eng, "board-acme-"+suffix, builder, acme)
	seedBoardFor(t, eng, "board-beta-"+suffix, builder, beta)
	seedBoardFor(t, eng, "board-untied-"+suffix, builder, "")

	visible := boardsVisibleTo(t, eng, member, auth.RoleWriter)
	if !visible["board-acme-"+suffix] {
		t.Fatal("a member of Acme's group cannot read Acme's board -- the grant did not apply")
	}
	if visible["board-beta-"+suffix] {
		t.Fatal("a member of Acme's group can read BETA's board -- the grant is not scoped")
	}
	if visible["board-untied-"+suffix] {
		t.Fatal("a member can read an UNTIED board -- a row belonging to no client is its owner's")
	}

	// The negative control that makes the positive one mean something: a
	// person in NO group sees none of them.
	none := boardsVisibleTo(t, eng, stranger, auth.RoleWriter)
	if none["board-acme-"+suffix] || none["board-beta-"+suffix] {
		t.Fatal("somebody in no group can read a tied board, so the read above proves nothing")
	}
}

func TestAccountGrantIgnoresRemovedMembershipsAndArchivedGroups(t *testing.T) {
	mountCatalogKinds(t)
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctstale")

	account := "acct-" + suffix
	removed := "removed-" + suffix
	archived := "archived-" + suffix
	builder := "builder-" + suffix

	for _, u := range []string{removed, archived, builder} {
		seedPrincipal(t, eng, u, auth.RoleWriter)
	}
	seedBoardFor(t, eng, "board-"+suffix, builder, account)

	// A membership that was made and then REMOVED. The old version is still
	// in the table -- rows are append-only -- so this is the case the
	// newest-version-per-id collapse exists for.
	seedGroup(t, eng, "g-live-"+suffix, "Live", "account", account)
	seedMembership(t, eng, "g-live-"+suffix, removed, "active")
	seedMembership(t, eng, "g-live-"+suffix, removed, "removed")

	// A live membership in a group that was archived afterwards.
	seedGroup(t, eng, "g-gone-"+suffix, "Gone", "custom", account)
	seedMembership(t, eng, "g-gone-"+suffix, archived, "active")
	if _, err := eng.Execute(groupSeedCtx(), fmt.Sprintf(
		`mutation writeGroup(groupId: %s, name: "Gone", kind: "custom", accountId: %s, status: "archived")`,
		langparser.QuoteString("g-gone-"+suffix), langparser.QuoteString(account))); err != nil {
		t.Fatalf("archive group: %v", err)
	}

	if boardsVisibleTo(t, eng, removed, auth.RoleWriter)["board-"+suffix] {
		t.Fatal("a REMOVED member still reads the account's board -- the version collapse is not happening")
	}
	if boardsVisibleTo(t, eng, archived, auth.RoleWriter)["board-"+suffix] {
		t.Fatal("a member of an ARCHIVED group still reads the account's board")
	}

	// The positive control: an active membership in an active group DOES
	// read it, so the two refusals above are about staleness rather than
	// about the grant never working.
	live := "live-" + suffix
	seedPrincipal(t, eng, live, auth.RoleWriter)
	seedMembership(t, eng, "g-live-"+suffix, live, "active")
	if !boardsVisibleTo(t, eng, live, auth.RoleWriter)["board-"+suffix] {
		t.Fatal("an active member cannot read the board, so both refusals above prove nothing")
	}
}

// A primary person reads the tied rows of the client accounts that admitted
// them, and of no other: their place in an account is a row the account
// wrote, never their rank.
func TestAPrimaryPersonReadsTheTiedRowsOfTheAccountsTheyAreIn(t *testing.T) {
	mountCatalogKinds(t)
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctstaff")

	dev := "dev-" + suffix
	builder := "builder-" + suffix
	seedPrincipal(t, eng, dev, auth.RoleDeveloper)
	seedPrincipal(t, eng, builder, auth.RoleWriter)
	a, b, c := "staff-a-"+suffix, "staff-b-"+suffix, "staff-c-"+suffix
	for _, account := range []string{a, b, c} {
		seedAccountOwnedBy(t, eng, builder, auth.RoleWriter, account, account)
	}
	admitToAccount(t, eng, a, dev, auth.AccountViewer)
	admitToAccount(t, eng, b, dev, auth.AccountViewer)

	seedBoardFor(t, eng, "board-a-"+suffix, builder, a)
	seedBoardFor(t, eng, "board-b-"+suffix, builder, b)
	seedBoardFor(t, eng, "board-c-"+suffix, builder, c)
	seedBoardFor(t, eng, "board-untied-"+suffix, builder, "")

	visible := boardsVisibleTo(t, eng, dev, auth.RoleDeveloper)
	if !visible["board-a-"+suffix] || !visible["board-b-"+suffix] {
		t.Fatalf("a primary person cannot read the tied boards of the accounts that admitted them: %v", visible)
	}
	if visible["board-c-"+suffix] {
		t.Fatal("a primary person read a tied board of an account that did not admit them")
	}
	// "Every TIED row", not "every row". A board belonging to no client is
	// its owner's work, and the account arm does not reach it -- which at
	// developer rank no other branch does either, because rankVisible is not
	// declared on this concept.
	if visible["board-untied-"+suffix] {
		t.Fatal("a primary person read an UNTIED peer board -- the account arm widened past what it says")
	}
}

func TestAccountGrantAdmitsAWriteToATiedRow(t *testing.T) {
	// A member may WRITE a tied row whatever the owner's rank: the rank rules
	// make peer rows read-only, and the account grant widens writes
	// (rowauthz_account.go, "Why the grant widens WRITES too").
	mountCatalogKinds(t)
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctwrite")

	acme := "acme-" + suffix
	member := "member-" + suffix
	stranger := "stranger-" + suffix
	builder := "builder-" + suffix
	for _, u := range []string{member, stranger, builder} {
		seedPrincipal(t, eng, u, auth.RoleWriter)
	}
	seedGroup(t, eng, "g-"+acme, "Acme", "account", acme)
	seedMembership(t, eng, "g-"+acme, member, "active")
	seedAccountOwnedBy(t, eng, "operator-"+suffix, auth.RoleOwner, acme, "Acme")
	seedBoardFor(t, eng, "board-"+suffix, builder, acme)

	// A raw INSERT at the same id, which is how an append-only row is
	// updated: the write guard runs on the prior row either way, and that
	// guard is what is under test.
	writeAs := func(userId string) error {
		payload, _ := json.Marshal(map[string]any{
			"ownerUserId": builder,
			"title":       "edited by " + userId,
			"status":      "live",
			"accountId":   acme,
		})
		_, err := eng.Execute(rankActorCtx(userId, auth.RoleWriter),
			fmt.Sprintf(`insert(%s, id=%s, payload=%s)`,
				langparser.QuoteString(catalogBoard),
				langparser.QuoteString("board-"+suffix), string(payload)))
		return err
	}
	if err := writeAs(member); err != nil {
		t.Fatalf("a member writing a tied row was refused: %v", err)
	}
	if err := writeAs(stranger); err == nil {
		t.Fatal("somebody in no group wrote the tied row, so the admission above proves nothing")
	}
}

func TestAccountGrantAppliesToAReadIssuedAfterTheMembershipLands(t *testing.T) {
	// The grant is resolved PER REQUEST, so a membership written between two
	// reads changes the second one.
	//
	// EACH READ CARRIES ITS OWN QUERY STRING, and that is not a trick to make
	// the test pass -- it is the test being honest about what it measures.
	// Read results are cached for 60 seconds under a signature that folds in
	// the ACTOR but not their memberships (engine.go's planCacheSignature:
	// the account fingerprint joins the key only when the plan actually
	// carries an account term, which an UNBOUND generic browse never does).
	// So on the browse path a freshly-placed member waits out the TTL. That
	// is the rank scope's own shape rather than anything the account grant
	// adds, and it is stated here rather than papered over, because a test
	// that quietly avoided it would leave the next reader believing the
	// browse is immediate.
	mountCatalogKinds(t)
	eng, _, _ := readMergeTestEngine(t)
	suffix := uniqueSuffix("acctfresh")

	acme := "acme-" + suffix
	member := "member-" + suffix
	builder := "builder-" + suffix
	seedPrincipal(t, eng, member, auth.RoleWriter)
	seedPrincipal(t, eng, builder, auth.RoleWriter)
	seedGroup(t, eng, "g-"+acme, "Acme", "account", acme)
	seedAccountOwnedBy(t, eng, "operator-"+suffix, auth.RoleOwner, acme, "Acme")
	seedBoardFor(t, eng, "board-"+suffix, builder, acme)

	read := func(tag string) bool {
		t.Helper()
		// The extra always-true term makes the query string -- and therefore
		// the cache signature -- distinct per read.
		q := fmt.Sprintf(`concept==%s && id!=%s`,
			langparser.QuoteString(catalogBoard), langparser.QuoteString("never-"+tag))
		res, err := eng.Execute(rankActorCtx(member, auth.RoleWriter), q)
		if err != nil {
			t.Fatalf("read %s: %v", tag, err)
		}
		for _, n := range res.Bundle.GetNodes() {
			if BareShortId(n.GetId()) == "board-"+suffix {
				return true
			}
		}
		return false
	}

	if read("before") {
		t.Fatal("the board is visible before any membership exists")
	}
	seedMembership(t, eng, "g-"+acme, member, "active")
	if !read("after") {
		t.Fatal("the board is still invisible after the membership landed -- the grant is not resolved per request")
	}
}
