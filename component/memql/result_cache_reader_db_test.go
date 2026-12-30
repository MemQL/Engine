package memql

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
)

// WHAT IS KEPT OF AN ANSWER IS THE READER'S OWN. An answer holds the rows of its kind
// and the rows they lead to, each shown to its reader by the rule of its own kind. So
// what is kept answers the next reader where all of those rules say the same.

const leadingDomain = "leading"

const (
	everybodys = `@rowAuthz(public, reason="It is no secret.")`
	ofAnApp    = `@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")`
)

// leadingKinds is what a kind can say of its own rows. The rows of each of these lead
// to rows under every rule, and to the accounts.
var leadingKinds = [][2]string{
	{"open", everybodys},
	{"signedIn", `@rowAuthz(public, requiresIdentity, reason="It is no secret.")`},
	{"unsaid", ``},
	{"owned", `@rowAuthz(owner="ownerUserId")`},
	{"inAccount", `@rowAuthz(owner="ownerUserId", account="accountId")`},
	{"clusterOwned", `@rowAuthz(clusterOwner)`},
}

// ledTo is the kinds that those lead to: the ones of mountEveryRule, and the accounts.
func ledTo() []string {
	var names []string
	for i := range everyRule {
		names = append(names, fmt.Sprintf("rule%d", i))
	}
	return append(names, "aboutSomebody", "mirrored", "account")
}

// mountLeading adds them to the kinds of mountEveryRule, with these: distant leads to an
// open row and is two steps from what that one leads to, filed is a row as an app keeps
// it, and the two sign-ins lead to a person, a session and an identity. heldByOwned is the
// rows of a kind for everybody that a row of somebody's own leads to.
func mountLeading(t *testing.T) {
	t.Helper()
	mountEveryRule(t)
	targets := ledTo()
	concepts, queries := &strings.Builder{}, &strings.Builder{}
	fmt.Fprintf(concepts, "use %s.concepts.{ %s }\nuse accounts.concepts.{ account }\nuse identity.concepts.{ user, authSession, identity }\n",
		everyRuleDomain, strings.Join(targets[:len(targets)-1], ", "))
	var names []string
	kind := func(name, says, reads string, leadsTo ...string) {
		names = append(names, name)
		fmt.Fprintf(concepts, "\n/// A row that leads to others.\n%s\nconcept %s {\n  ownerUserId string\n  accountId   string\n", says, name)
		for i, target := range leadsTo {
			fmt.Fprintf(concepts, "  holds%[1]d []string\n  @relationship(type=\"owns\", field=\"holds%[1]d\", target=%[2]s, direction=\"outgoing\")\n", i, target)
		}
		fmt.Fprint(concepts, "}\n")
		fmt.Fprintf(queries, "\n/// Every row of the kind.\n%s\nquery %s %sAll {\n  filter row => row.id != \"\"\n}\n", reads, name, name)
	}
	for _, leading := range leadingKinds {
		kind(leading[0], leading[1], "", targets...)
	}
	kind("distant", everybodys, "", "open")
	kind("filed", ofAnApp, "", "account")
	kind("signIn", ofAnApp, "@cache(60)", "user", "authSession", "identity")
	kind("openSignIn", everybodys, "@cache(60)", "user", "authSession", "identity")
	fmt.Fprintf(queries, "\n/// The rows that a row of somebody's own leads to.\nquery rule1 heldByOwned {\n  filter row => owns(holder => holder.concept == %q)\n}\n", leadingKind("owned"))
	mountBundle(t, leadingDomain, map[string]string{
		"concepts.memql": concepts.String(),
		"queries.memql":  fmt.Sprintf("use %s.concepts.{ %s }\nuse %s.concepts.{ rule1 }\n", leadingDomain, strings.Join(names, ", "), everyRuleDomain) + queries.String(),
	})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)
}

func leadingKind(name string) string { return "v1:" + leadingDomain + ":" + name }

// seedLeading writes a row of each kind for each of four places a row can have, and has
// each row that leads lead to all of them.
func seedLeading(t *testing.T, e *MemQLEngine) {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	write := func(kind, id string, payload map[string]any) {
		seedRawRow(t, context.Background(), e.database(), kind, kind+":"+id, at, "primary-owner", payload)
	}
	places := map[string]string{"member": "client", "wri": "self", "primary-owner": "third", "nobodys": ""}
	placed := func(owner, account string) map[string]any {
		payload := map[string]any{"ownerUserId": "", "accountId": account, "accountIds": []string{account}}
		if account != "" {
			payload["ownerUserId"] = userRef(owner)
		}
		return payload
	}
	holds := map[string]any{}
	for i, name := range ledTo() {
		kind, ids := "v1:"+everyRuleDomain+":"+name, []string{}
		for owner, account := range places {
			if name == "account" {
				ids = append(ids, conceptAccount+":"+account)
				continue
			}
			write(kind, owner, placed(owner, account))
			ids = append(ids, kind+":"+owner)
		}
		holds[fmt.Sprintf("holds%d", i)] = ids
	}
	for _, leading := range leadingKinds {
		for owner, account := range places {
			payload := placed(owner, account)
			delete(payload, "accountIds")
			maps.Copy(payload, holds)
			write(leadingKind(leading[0]), owner, payload)
		}
	}
	write(leadingKind("distant"), "one", map[string]any{"holds0": []string{leadingKind("open") + ":member"}})
}

// answered is an answer row by row, with who made each, or what was said instead of one.
func answered(e *MemQLEngine, ctx context.Context, statement string) (rows map[string]string, refused bool) {
	res, err := e.Execute(ctx, statement)
	if err != nil {
		return map[string]string{"refused": err.Error()}, true
	}
	e.cache.cache.Wait() // an answer is taken in beside the call
	rows = map[string]string{}
	for _, node := range res.Bundle.GetNodes() {
		rows[node.GetId()] = "made by " + node.GetCreatedBy()
	}
	return rows, false
}

// toldOtherwise names the rows that a kept answer and the reader's own do not tell alike.
func toldOtherwise(kept, own map[string]string) []string {
	ids := maps.Clone(kept)
	maps.Copy(ids, own)
	return slices.DeleteFunc(slices.Sorted(maps.Keys(ids)), func(id string) bool { return kept[id] == own[id] })
}

// everybodyIsAnsweredForThemselves has every reader ask, and then ask again. The second
// answer is one that was kept, and tells what a read of the rows as they are tells that
// reader.
func everybodyIsAnsweredForThemselves(t *testing.T, e *MemQLEngine, readers []aReader, statement string, as func(context.Context) context.Context) {
	t.Helper()
	for _, reader := range readers {
		answered(e, as(reader.ctx), statement)
	}
	hits, answers := e.cache.Stats().Hits, uint64(0)
	for _, reader := range readers {
		kept, refused := answered(e, as(reader.ctx), statement)
		if !refused {
			answers++
		}
		own, _ := answered(e, ContextWithFreshRead(as(reader.ctx)), statement)
		others := toldOtherwise(kept, own)
		assert.Empty(t, others[:min(len(others), 3)], "%s: %d rows are told otherwise than in the %d of their own answer", reader.name, len(others), len(own))
	}
	assert.Equal(t, int(answers), int(e.cache.Stats().Hits-hits), "every answer is one that was kept")
}

func asAsked(ctx context.Context) context.Context { return ctx }

func TestAKeptAnswerIsTheReadersOwn(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	t.Setenv(envCacheSize, "100000") // room for every answer
	e := boundaryCast(t)
	e.config.MaxResults, e.config.MaxWindow = 500, 500
	e.config.CacheTTLSeconds = 3600 // however busy the machine is
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	readers := everyReader(t, e)
	for _, asked := range []aReader{{"dev", ownSession(t, e, "dev", auth.RoleDeveloper)}, {"wri", ownSession(t, e, "wri", auth.RoleWriter)}} {
		readers = append(readers, aReader{asked.name + ", asked for by the server", auth.ContextWithInternalOrigin(asked.ctx)})
	}
	readers = append(readers, aReader{"wri, borrowed by their whole id", borrowedRequest(e, userRef("wri"))})
	seedLeading(t, e)

	var kinds []string
	for _, leading := range leadingKinds {
		kinds = append(kinds, "concept=="+leadingKind(leading[0]))
		t.Run(leading[0], func(t *testing.T) {
			everybodyIsAnsweredForThemselves(t, e, readers, "query "+leading[0]+"All()", asAsked)
		})
	}
	t.Run("a statement of no kind", func(t *testing.T) {
		everybodyIsAnsweredForThemselves(t, e, readers, strings.Join(kinds, " || "), asAsked)
	})
	t.Run("a relationship in the condition", func(t *testing.T) {
		everybodyIsAnsweredForThemselves(t, e, readers, "query heldByOwned()", asAsked)
	})
	t.Run("no step", func(t *testing.T) {
		everybodyIsAnsweredForThemselves(t, e, readers, "query openAll()", ContextWithRootsOnlyRead)
	})
	t.Run("two steps", func(t *testing.T) {
		everybodyIsAnsweredForThemselves(t, e, readers, "withDepth(query distantAll(), 2)", asAsked)
	})
}

// A row that leads to who somebody is, to their session and to their sign-in.
func TestAKeptAnswerThatLeadsToAPersonIsTheReadersOwn(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	placeStaff(t, e, "other", "stranger", auth.AccountMember)
	about := map[string]any{"holds0": []string{userRef("member")}}
	for i, kind := range []string{"v1:identity:authSession", "v1:identity:identity"} {
		seedAuthorityFixture(t, e, kind, "of-member", map[string]any{"userId": userRef("member")})
		about[fmt.Sprintf("holds%d", i+1)] = []string{kind + ":of-member"}
	}
	readers := []aReader{
		{"its owner", ownSession(t, e, "member", clientOwnerRole)}, {"a colleague", ownSession(t, e, "developer-a", clientOwnerRole)},
		{"a member of another account", ownSession(t, e, "stranger", clientOwnerRole)}, {"an admin", ownSession(t, e, "adm", auth.RoleAdmin)},
	}
	for _, kind := range []string{"signIn", "openSignIn"} {
		t.Run(kind, func(t *testing.T) {
			seedRowIn(t, e, leadingKind(kind), "of-member", "ownerUserId", userRef("member"), "client", about)
			own, _ := answered(e, ContextWithFreshRead(readers[0].ctx), "query "+kind+"All()")
			require.Len(t, own, 4, "its owner reads the row and all that it leads to")
			everybodyIsAnsweredForThemselves(t, e, readers, "query "+kind+"All()", asAsked)
		})
	}
}

// A right is given or taken while an answer is kept. The next answer goes by it, for a
// row that the reader's own leads to as for their own.
func TestAKeptAnswerFollowsWhatItsReaderMayRead(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	byApp, byAccount, byRank := ruleKind(`@rowAuthz(owner="ownerUserId")`), ruleKind(`@rowAuthz(owner="ownerUserId", account="accountId")`), ruleKind(`@rowAuthz(owner="ownerUserId", rankVisible)`)
	RegisterOrganizationOwned(byApp, "app:first")
	t.Cleanup(func() { UnregisterOrganizationOwned(byApp) })
	e := boundaryCast(t)
	installAppsCatalog(t)
	grants, members := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	e.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(grants); auth.SetMembershipSource(members) })
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	seedPrincipal(t, e, "adm2", auth.RoleAdmin)
	placeStaff(t, e, "client", "developer-b", auth.AccountDeveloper)

	roles := map[string]auth.Role{"adm": auth.RoleAdmin, "adm2": auth.RoleAdmin}
	session := func(user string) context.Context { return ownSession(t, e, user, cmp.Or(roles[user], clientOwnerRole)) }
	give := func(user string, role auth.Role) { roles[user] = role; seedPrincipal(t, e, user, role) }
	var denied string

	for _, right := range []struct {
		name, reader       string
		kind, owner, place string // the row that the reader's own leads to
		change, back       func()
		shown              []bool
	}{
		{"a place in an account", "stranger", byAccount, "client-owner", "other",
			func() { placeStaff(t, e, "other", "stranger", auth.AccountMember) },
			func() { seedMembership(t, e, "acct-other", "stranger", "removed") }, []bool{false, true, false}},
		{"a place in the account itself", "developer-a", conceptAccount, "", "client",
			func() { seedMembership(t, e, "acct-client", "developer-a", "removed") },
			func() { placeStaff(t, e, "client", "developer-a", auth.AccountViewer) }, []bool{true, false, true}},
		{"a group that is left", "developer-a", byAccount, "client-owner", "client",
			func() { seedMembership(t, e, "acct-client", "developer-a", "removed") },
			func() { placeStaff(t, e, "client", "developer-a", auth.AccountViewer) }, []bool{true, false, true}},
		{"a right to an app", "member", byApp, "member", "client",
			func() {
				denied = writeGrant(t, e, auth.SubjectKindUser, "member", auth.VerbRead, "app:first", auth.GrantDeny)
			},
			func() { deactivateGrant(t, e, denied) }, []bool{true, false, true}},
		{"a colleague's role", "adm", byRank, "wri", "",
			func() { give("wri", auth.RoleOwner) }, func() { give("wri", auth.RoleWriter) }, []bool{true, false, true}},
		{"the role of the reader's session", "adm2", byRank, "wri", "",
			func() { give("adm2", clientOwnerRole) }, func() { give("adm2", auth.RoleAdmin) }, []bool{true, false, true}},
		{"the reader's role in an account", "member", byAccount, "developer-b", "client",
			func() { placeStaff(t, e, "client", "member", auth.AccountDeveloper) }, // and shown no other developer's rows
			func() { placeStaff(t, e, "client", "member", auth.AccountViewer) }, []bool{true, false, true}},
	} {
		t.Run(right.name, func(t *testing.T) {
			at := slices.IndexFunc(ledTo(), func(name string) bool { return strings.HasSuffix(right.kind, ":"+name) })
			row := right.kind + ":" + right.place
			if right.kind != conceptAccount {
				row = right.kind + ":for-" + right.reader
				seedRowIn(t, e, right.kind, "for-"+right.reader, "ownerUserId", userRef(right.owner), right.place, nil)
			}
			seedRowIn(t, e, leadingKind("owned"), "of-"+right.reader, "ownerUserId", userRef(right.reader), "", map[string]any{fmt.Sprintf("holds%d", at): []string{row}})
			for i, step := range []func(){func() {}, right.change, right.back} {
				step()
				own, _ := answered(e, ContextWithFreshRead(session(right.reader)), "query ownedAll()")
				_, shown := own[row]
				require.Equal(t, right.shown[i], shown, "step %d: what the reader may read: %v", i, own)
				kept, _ := answered(e, session(right.reader), "query ownedAll()")
				assert.Empty(t, toldOtherwise(kept, own), "step %d", i)
			}
		})
	}
}

// What a kind leads to can change while its rows are read. An answer with a row of a kind
// that it did not lead to when the read began answers nobody else.
func TestAnAnswerWithARowItsKeyDoesNotSayIsNotKept(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	owned := leadingKind("owned") + ":of-member"
	seedRowIn(t, e, leadingKind("owned"), "of-member", "ownerUserId", userRef("member"), "", nil)
	seedRowIn(t, e, leadingKind("distant"), "one", "", "", "", map[string]any{"holds0": []string{owned}})
	before := e.relationships.ByConcept
	after := maps.Clone(before)
	after[leadingKind("distant")] = slices.Clone(before[leadingKind("distant")])
	after[leadingKind("distant")][0].TargetConcept = leadingKind("owned")
	e.database().AddQueryHook(meanwhile{})
	read := context.WithValue(ownSession(t, e, "member", clientOwnerRole), meanwhileKey{}, func(statement string) {
		if strings.Contains(statement, leadingKind("distant")) {
			e.setConceptRelationships(after)
		}
	})

	rows, _ := answered(e, read, "query distantAll()")
	require.Contains(t, rows, owned, "its owner reads the row")
	e.setConceptRelationships(before)
	rows, _ = answered(e, ownSession(t, e, "stranger", clientOwnerRole), "query distantAll()")
	require.NotContains(t, rows, owned, "nobody else does")
}

// A write to a kind drops the answers with a row of it. A row that does not say its kind
// drops none, so an answer that holds one is not kept.
func TestAnAnswerWhoseRowsDoNotSayTheirKindIsNotKept(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	member := userRef("member")
	for name, row := range map[string]struct {
		kind, condition, shows string
		before, after          map[string]any
	}{
		"a row that goes to somebody else": {leadingKind("owned"), fmt.Sprintf("ownerUserId==%q", member), "payload.ownerUserId",
			map[string]any{"ownerUserId": member}, map[string]any{"ownerUserId": userRef("stranger")}},
		"a session that is ended": {"v1:identity:authSession", fmt.Sprintf(`userId==%q && status=="active"`, member), "payload.status",
			map[string]any{"userId": member, "status": "active"}, map[string]any{"userId": member, "status": "revoked"}},
	} {
		t.Run(name, func(t *testing.T) {
			ask := func() map[string]string {
				rows, refused := answered(e, ownSession(t, e, "member", clientOwnerRole), fmt.Sprintf("Select(concept==%s || %s, %q)", leadingKind("open"), row.condition, row.shows))
				require.False(t, refused, rows)
				return rows
			}
			seedAuthorityFixture(t, e, row.kind, "one", row.before)
			require.Contains(t, ask(), row.kind+":one")
			seedAuthorityFixture(t, e, row.kind, "one", row.after)
			require.NotContains(t, ask(), row.kind+":one")
		})
	}
}

// A crew is shown to whoever leads it, and a letter is about a crew. The queries of a letter
// say who reads it: whoever leads its crew, by a relationship that says the kind it starts
// from and by one that does not.
var crews = fstest.MapFS{
	"concepts.memql": {Data: []byte(`
/// A crew, for whoever leads it.
@rowAuthz(owner="leadUserId")
@serverWritten
@belongsTo(cluster)
concept crew {
  leadUserId  string

  @relationship(type="parent", field="about", target=letter, direction="incoming")
}

/// A letter about a crew. Its queries say who reads it.
@rowAuthz(gatedQueries)
@serverWritten
@belongsTo(cluster)
concept letter {
  title  string
  about  string

  @relationship(type="parent", field="about", target=crew, direction="outgoing")
}
`)},
	"specs.memql": {Data: []byte(`use crews.concepts.{ letter }

/// The letter is about a crew that its reader is shown.
spec letter aboutMyCrew = row => childOf(crew => crew.concept == "v1:crews:crew")
`)},
	"queries.memql": {Data: []byte(`use crews.concepts.{ letter }

/// The letters about a crew that the reader leads.
@requiresRank("admin")
query letter lettersAboutMyCrew {
  filter  row => row.title != "" && aboutMyCrew(row)
}

/// The letters about whatever the reader leads.
@actor
@requiresRank("admin")
query letter lettersAboutWhatILead {
  filter  row => row.title != "" && childOf(any => any.leadUserId == actor.userId)
}
`)},
}

// Which rows a condition admits can go by rows that the answer does not hold. A write to
// one of these drops it. Where the condition does not say their kind, nothing is kept.
func TestAKeptAnswerFollowsTheRowsThatItsConditionGoesBy(t *testing.T) {
	mountFixtureDomain(t, "crews", crews)
	e := boundaryCast(t)
	const crew, letter = "v1:crews:crew:one", "v1:crews:letter:one"
	ledBy := func(user string) {
		seedAuthorityFixture(t, e, "v1:crews:crew", "one", map[string]any{"leadUserId": userRef(user)})
	}
	seedAuthorityFixture(t, e, "v1:crews:letter", "one", map[string]any{"title": "Hello", "about": crew})
	for query, kept := range map[string]int{"lettersAboutMyCrew": 1, "lettersAboutWhatILead": 0} {
		t.Run(query, func(t *testing.T) {
			ask := func() map[string]string {
				rows, refused := answered(e, ownSession(t, e, "adm", auth.RoleAdmin), "query "+query+"()")
				require.False(t, refused, rows)
				return rows
			}
			ledBy("adm")
			require.Contains(t, ask(), letter)
			hits := e.cache.Stats().Hits
			require.Contains(t, ask(), letter)
			assert.Equal(t, kept, int(e.cache.Stats().Hits-hits), "answers that were kept")
			ledBy("stranger")
			assert.NotContains(t, ask(), letter)
		})
	}
}

// What a function answers goes by what it is asked, which is not in the key of a read
// that it has a part in.
func TestAnAnswerThatAFunctionHasAPartInIsNotKept(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	ctx := ownSession(t, e, "primary-owner", auth.RoleOwner)
	for _, kind := range []string{"open", "owned"} {
		rows, refused := answered(e, ctx, fmt.Sprintf(`concepts(pattern: %q) || concept==%s`, leadingKind(kind), leadingKind("distant")))
		require.False(t, refused, rows)
		require.Contains(t, fmt.Sprint(rows), leadingKind(kind))
	}
}

// The rows of all people are read once for a kept answer: for who is in an account that
// the reader is in, for who a developer's peers are, or for whom an admin ranks above. No
// rank decides about the rows of the others, and they read them for none.
func TestAKeptAnswerAsksForARankOnlyWhereOneDecides(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	seedRowIn(t, e, leadingKind("filed"), "one", "ownerUserId", userRef("member"), "client", map[string]any{"holds0": []string{conceptAccount + ":client"}})
	logStatements(e.database())
	for _, reader := range []struct {
		name      string
		ask       func() context.Context
		allPeople int
	}{
		{"a member", func() context.Context { return ownSession(t, e, "member", clientOwnerRole) }, 1},
		{"a developer", func() context.Context { return ownSession(t, e, "dev", auth.RoleDeveloper) }, 1},
		{"the owner", func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }, 1},
		{"an admin", func() context.Context { return ownSession(t, e, "adm", auth.RoleAdmin) }, 1},
		{"the server itself", func() context.Context {
			return auth.ContextWithInternalOrigin(auth.ContextWithSystemActor(context.Background(), "test"))
		}, 0},
	} {
		answered(e, reader.ask(), "query filedAll()")
		hits, log := e.cache.Stats().Hits, &statementLog{}
		answered(e, context.WithValue(reader.ask(), statementLogKey{}, log), "query filedAll()")
		require.Equal(t, hits+1, e.cache.Stats().Hits, "%s: the answer is kept", reader.name)
		allPeople := slices.DeleteFunc(slices.Clone(log.statements), func(s string) bool {
			return !strings.Contains(s, "DISTINCT ON (id)") || !strings.Contains(s, "'"+conceptIdentityUser+"'")
		})
		assert.Len(t, allPeople, reader.allPeople, reader.name)
		t.Logf("%s: %d statements", reader.name, len(log.statements))
	}
}

// Whoever is told the same shares what is kept: the people signed in, where every row is
// everybody's, and the visitors among themselves.
func TestAKeptAnswerIsSharedByThoseItIsTheSameFor(t *testing.T) {
	authtest.RolesDecide(t)
	mountLeading(t)
	e := boundaryCast(t)
	seedRowIn(t, e, leadingKind("open"), "one", "", "", "", nil)
	seedRowIn(t, e, leadingKind("distant"), "one", "", "", "", map[string]any{"holds0": []string{leadingKind("open") + ":one"}})
	visitor := func() context.Context { return auth.ContextWithAnonymousActor(context.Background()) }
	for i, reader := range []context.Context{
		ownSession(t, e, "member", clientOwnerRole), ownSession(t, e, "stranger", clientOwnerRole), visitor(), visitor(),
	} {
		hits := e.cache.Stats().Hits
		rows, _ := answered(e, reader, "query distantAll()")
		require.Len(t, rows, 2)
		require.Equal(t, i%2, int(e.cache.Stats().Hits-hits), "reader %d", i)
	}
}
