package groups

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
)

// A CLIENT ACCOUNT'S GROUPS ARE MANAGED BY THE ACCOUNT'S OWN RULE, AND ITS
// PEOPLE ARE LISTED ONLY TO ITS MANAGERS AND THE CLUSTER OWNER.
//
// Against a real engine over a connection-local graph, with the PRODUCTION
// adapter (engineAdapter, plugin.go), because the answers are the engine's
// account access state: who is in the client account, at which role, and
// whether the caller sees its people (accountAccess's seesPeople).
//
// THE CAST. A client account `client`, owned by its own person `client-owner`
// (cluster role viewer), with a client's own member `member` and a custom group
// `client-team`. The primary owner `owner`, the person the primary account
// names, a second owner-role person `own2` and a primary developer `dev` are in
// no client account. `lead`, a primary developer, is in `client` as a
// Developer its owner placed (the approval is on the membership row).

type boundaryWorld struct {
	eng   *memql.MemQLEngine
	db    *sql.DB
	graph *bun.DB
	i     *Integration
}

func newBoundaryWorld(t *testing.T) *boundaryWorld {
	t.Helper()
	eng, db := connectionLocalEngine(t, "client group boundary")
	previousCatalog, previousGrants, previousMembers := auth.InstalledCapabilityCatalog(), auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	t.Cleanup(func() {
		auth.SetCapabilityCatalog(previousCatalog)
		auth.SetGrantSource(previousGrants)
		auth.SetMembershipSource(previousMembers)
	})
	// The roles answer from the compiled mirror: owner and developer hold
	// `update` on `group`.
	auth.SetCapabilityCatalog(nil)
	eng.InstallGrantResolution()
	w := &boundaryWorld{eng: eng, db: db.DB, graph: db, i: New(engineAdapter{eng}, nil)}
	for id, role := range map[string]string{"owner": "owner", "dev": "developer", "lead": "developer", "client-owner": "viewer", "member": "writer"} {
		w.exec(t, fmt.Sprintf(`insert("v1:identity:user", id=%s, payload={"displayName":%s, "primaryEmail":%s, "role":%s, "active":true})`,
			langparser.QuoteString(id), langparser.QuoteString(id), langparser.QuoteString(id+"@example.test"), langparser.QuoteString(role)))
	}
	// A second owner-role person, as an older install or a test database holds
	// one. The engine refuses to write it (account_single_owner), so it is
	// inserted directly.
	w.write(t, "v1:identity:user", "own2", map[string]any{"displayName": "own2", "primaryEmail": "own2@example.test", "role": "owner", "active": true})
	// The primary account names `owner`: the primary owner, the one person
	// outside a client account its roster shows the people to
	// (primaryOwnerInTx), and not every owner-role person.
	w.exec(t, `insert("v1:accounts:account", id="self", payload={"name":"Primary", "ownerUserId":"owner", "status":"active", "domainStatus":"unverified"})`)
	// The account and its group as the engine writes them: the accountId of
	// an account's own group is stored bare (it carries no @relationship,
	// concepts.memql says why).
	w.exec(t, `insert("v1:accounts:account", id="client", payload={"name":"Client", "ownerUserId":"client-owner", "status":"active", "domainStatus":"unverified"})`)
	require.NoError(t, w.i.store.WriteGroup(SystemActorContext(context.Background()), Group{ID: "acct-client", Name: "Client", Kind: KindAccount, AccountID: "client", Status: StatusActive}))
	w.member(t, "acct-client", "client-owner", nil)
	w.member(t, "acct-client", "member", nil)
	w.member(t, "acct-client", "lead", map[string]any{"organizationRole": "developer", "addedBy": "client-owner", "clientApprovedBy": "client-owner"})
	require.NoError(t, w.i.store.WriteGroup(SystemActorContext(context.Background()), Group{ID: "client-team", Name: "Client team", Kind: KindCustom, AccountID: "client", Status: StatusActive}))
	return w
}

func (w *boundaryWorld) exec(t *testing.T, q string) {
	t.Helper()
	_, err := w.eng.Execute(SystemActorContext(context.Background()), q)
	require.NoError(t, err, q)
}

// member inserts an active membership of group for user directly, as the
// account access writer would store it, with extra merged last. A direct
// insert because only that writer may set the role and approval fields, and
// this suite tests the doors, not the writer.
func (w *boundaryWorld) member(t *testing.T, group, user string, extra map[string]any) {
	t.Helper()
	payload := map[string]any{
		"ownerUserId": "", "accountId": "client", "groupId": "v1:identity:group:" + group,
		"userId": "v1:identity:user:" + user, "status": "active", "origin": OriginAdded,
	}
	for key, value := range extra {
		payload[key] = value
	}
	w.write(t, "v1:identity:groupMembership", group+"-"+user, payload)
}

// write stores a version of a row as it is given.
func (w *boundaryWorld) write(t *testing.T, concept, id string, payload map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = w.db.ExecContext(context.Background(),
		`INSERT INTO "MemoryNodes" (id,"createdAt","createdBy",concept,type,schema,payload,provenance) VALUES ($1,$2,'test-fixture',$3,'object','{}',$4,'{"kind":"system","name":"test-fixture"}')`,
		concept+":"+id, time.Now().UTC(), concept, string(raw))
	require.NoError(t, err)
	w.eng.InvalidateCacheForConcept(concept)
}

// as is a signed-in person on the request path: their actor and the token the
// engine attributes writes to.
func as(user string, role auth.Role) context.Context {
	return auth.ContextWithToken(callerCtx(user, role), &auth.TokenInfo{Subject: user})
}

func rosterIds(t *testing.T, w *boundaryWorld, ctx context.Context, group string) ([]string, error) {
	t.Helper()
	nodes, err := w.i.handleGroupPeople(ctx, map[string]any{"groupId": group}, 0)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, node := range nodes {
		ids = append(ids, node.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

func TestGroupPeopleOfAClientAccount(t *testing.T) {
	w := newBoundaryWorld(t)
	people := []string{"client-owner", "lead", "member"}

	// A PRIMARY DEVELOPER OUTSIDE IT holds group management by role, and the
	// account answers that they do not see its people. Nor does an owner-role
	// person the primary account does not name: the role is not the power.
	for _, group := range []string{"acct-client", "client-team"} {
		for name, ctx := range map[string]context.Context{
			"a primary developer outside the client":        as("dev", auth.RoleDeveloper),
			"a second owner-role person outside the client": as("own2", auth.RoleOwner),
		} {
			_, err := rosterIds(t, w, ctx, group)
			require.Equal(t, CodeCapabilityMissing, RefusalCode(err), "%s read the people of %s: %v", name, group, err)
		}
	}

	// THE PRIMARY OWNER OUTSIDE IT sees its people (replacing its owner
	// needs them), and so does a manager inside it.
	for name, ctx := range map[string]context.Context{
		"the primary owner outside the client": as("owner", auth.RoleOwner),
		"the client's Developer":               as("lead", auth.RoleDeveloper),
	} {
		got, err := rosterIds(t, w, ctx, "acct-client")
		require.NoError(t, err, name)
		require.Equal(t, people, got, "%s", name)
	}
}

// WHOEVER WEARS A BADGE is shown an account's people where somebody is who has the role on the
// call. The right to manage groups is asked for with that role. A client account's own roster
// counts their place there as far as the terminal's role goes, and nobody as the primary owner.
// The same people's own sessions are judged by who they are.
func TestGroupPeopleForABadgeGoByItsTerminalsRole(t *testing.T) {
	w := newBoundaryWorld(t)
	require.NoError(t, w.i.store.WriteGroup(SystemActorContext(context.Background()), Group{ID: "acct-self", Name: "Primary", Kind: KindAccount, AccountID: "self", Status: StatusActive}))
	w.member(t, "acct-self", "owner", map[string]any{"accountId": "self"})

	const mayNot, outside, below = "", "account_access_refused: this client account has not added you", "account_access_refused: this account requires an owner, developer or admin"
	asked := func(name string, ctx context.Context, group string, people []string, refused string) {
		t.Helper()
		got, err := rosterIds(t, w, ctx, group)
		switch {
		case people != nil:
			require.NoError(t, err, "%s, of %s", name, group)
			require.Equal(t, people, got, "%s, of %s", name, group)
		case refused == mayNot:
			require.Equal(t, CodeCapabilityMissing, RefusalCode(err), "%s, of %s: %v", name, group, err)
		default:
			require.ErrorContains(t, err, refused, "%s, of %s", name, group)
		}
	}
	ofClient, ofPrimary := []string{"client-owner", "lead", "member"}, []string{"owner"}
	type told struct {
		people  []string
		refused string
	}
	for _, tc := range []struct {
		wearer          string
		role            auth.Role
		at              []auth.Role
		client, primary told
	}{
		{"owner", auth.RoleOwner, []auth.Role{auth.RoleReader, auth.RoleWriter}, told{refused: mayNot}, told{refused: mayNot}},
		{"owner", auth.RoleOwner, []auth.Role{auth.RoleAdmin}, told{refused: outside}, told{people: ofPrimary}},
		{"owner", auth.RoleOwner, []auth.Role{auth.RoleDeveloper}, told{refused: mayNot}, told{people: ofPrimary}},
		{"owner", auth.RoleOwner, nil, told{people: ofClient}, told{people: ofPrimary}},
		{"lead", auth.RoleDeveloper, []auth.Role{auth.RoleReader, auth.RoleWriter}, told{refused: mayNot}, told{refused: mayNot}},
		{"lead", auth.RoleDeveloper, []auth.Role{auth.RoleAdmin, auth.RoleDeveloper}, told{people: ofClient}, told{people: ofPrimary}},
		{"lead", auth.RoleDeveloper, nil, told{people: ofClient}, told{people: ofPrimary}},
		{"client-owner", "viewer", []auth.Role{auth.RoleReader, auth.RoleWriter, auth.RoleAdmin, auth.RoleDeveloper}, told{refused: mayNot}, told{refused: mayNot}},
	} {
		sessions := map[string]context.Context{}
		for _, terminal := range tc.at {
			sessions[fmt.Sprintf("%s's badge at a terminal of the role %s", tc.wearer, terminal)] = badgeCtx(tc.wearer, tc.role, terminal)
		}
		if tc.at == nil {
			sessions[tc.wearer+" in their own session"] = as(tc.wearer, tc.role)
		}
		for name, ctx := range sessions {
			for _, group := range []string{"acct-client", "client-team"} {
				asked(name, ctx, group, tc.client.people, tc.client.refused)
			}
			asked(name, ctx, "acct-self", tc.primary.people, tc.primary.refused)
		}
	}

	// A grant of their own, or of a group they are in, counts for a badge as it counts at every
	// other call of it (auth.SubjectFromContext). It lets the groups be managed, and the
	// account still says who sees its people.
	seed := SystemActorContext(context.Background())
	require.NoError(t, w.i.store.WriteGroup(seed, Group{ID: "board", Name: "Board", Kind: KindCustom, Status: StatusActive}))
	for _, person := range []string{"lead", "member"} {
		require.NoError(t, w.i.store.WriteMembership(seed, Membership{ID: MembershipID("board", person), GroupID: "board", UserID: person, Origin: OriginAdded, Status: StatusActive}, "owner", ""))
	}
	w.exec(t, fmt.Sprintf(`mutation writeGrant(grantId: %s, subjectKind: "group", subjectId: "board", verb: "update", resourceType: "group", effect: "allow", grantedBy: "people-boundary-fixture")`,
		langparser.QuoteString(auth.GrantRowID(auth.SubjectKindGroup, "board", auth.VerbUpdate, auth.ResourceGroup))))
	asked("lead's badge at a writer's terminal, with the grant", badgeCtx("lead", auth.RoleDeveloper, auth.RoleWriter), "acct-client", nil, below)
	asked("member's badge at a reader's terminal, with the grant", badgeCtx("member", auth.RoleWriter, auth.RoleReader), "acct-client", ofClient, "")
	asked("member in their own session, with the grant", as("member", auth.RoleWriter), "acct-client", ofClient, "")
}

// THE OTHER DOORS ALREADY ASK THE ACCOUNT: a client account's group
// is created, renamed, archived and its members changed only through account
// access management, which refuses somebody the account has not added. This
// holds that for the five doors, against a manager inside who passes them.
func TestGroupDoorsFollowTheAccountsOwnRule(t *testing.T) {
	w := newBoundaryWorld(t)
	doors := []struct {
		name string
		call func(ctx context.Context) error
	}{
		{"groupCreate", func(ctx context.Context) error {
			_, err := w.i.handleGroupCreate(ctx, map[string]any{"name": "Made from outside", "accountId": "client"}, 0)
			return err
		}},
		{"groupUpdate", func(ctx context.Context) error {
			_, err := w.i.handleGroupUpdate(ctx, map[string]any{"groupId": "client-team", "name": "Renamed"}, 0)
			return err
		}},
		{"groupMemberAdd", func(ctx context.Context) error {
			_, err := w.i.handleGroupMemberAdd(ctx, map[string]any{"groupId": "client-team", "userId": "member"}, 0)
			return err
		}},
		{"groupMemberRemove", func(ctx context.Context) error {
			_, err := w.i.handleGroupMemberRemove(ctx, map[string]any{"groupId": "acct-client", "userId": "member"}, 0)
			return err
		}},
		{"groupArchive", func(ctx context.Context) error {
			_, err := w.i.handleGroupArchive(ctx, map[string]any{"groupId": "client-team"}, 0)
			return err
		}},
	}
	for _, outsider := range []struct {
		name string
		ctx  context.Context
	}{
		{"a primary developer", as("dev", auth.RoleDeveloper)},
		{"the primary owner", as("owner", auth.RoleOwner)},
	} {
		for _, door := range doors {
			err := door.call(outsider.ctx)
			require.Error(t, err, "%s outside the client passed %s", outsider.name, door.name)
			require.True(t, strings.Contains(err.Error(), "account_access_refused"), "%s outside the client, %s: %v", outsider.name, door.name, err)
		}
	}
	// The client's Developer passes every door; archiving last, because it
	// ends the group the others act on.
	for _, door := range doors {
		require.NoError(t, door.call(as("lead", auth.RoleDeveloper)), "the client's Developer, %s", door.name)
	}
	ended, err := w.i.store.GroupByID(SystemActorContext(context.Background()), "client-team")
	require.NoError(t, err)
	require.Equal(t, StatusArchived, ended.Status, "the group that the client's Developer archived")
}

// THE ORGANIZATION'S GROUPS AND THE LIST OF ITS PEOPLE ARE ITS MANAGERS' while it has an owner
// of its own: whoever helps run the instance needs a place in it for both, Admin or above. While
// one person has both owner roles, the people of the primary account are the instance's, and
// roles on it keep their meaning.
func TestTheOrganizationsGroupsAreItsManagers(t *testing.T) {
	w := newBoundaryWorld(t)
	seed := SystemActorContext(context.Background())
	for id, kind := range map[string]string{"acct-self": KindAccount, "self-team": KindCustom} {
		require.NoError(t, w.i.store.WriteGroup(seed, Group{ID: id, Name: id, Kind: kind, AccountID: "self", Status: StatusActive}))
	}
	for id, role := range map[string]string{"self-owner": "viewer", "colleague": "writer", "looks": "developer", "works": "admin", "manages": "developer", "administers": "admin"} {
		w.write(t, "v1:identity:user", id, map[string]any{"displayName": id, "primaryEmail": id + "@example.test", "role": role, "active": true})
	}
	people := []string{"administers", "colleague", "looks", "manages", "self-owner", "works"}
	for _, id := range people {
		w.member(t, "acct-self", id, map[string]any{"accountId": "self", "addedBy": "self-owner", "clientApprovedBy": "self-owner", "organizationRole": map[string]string{
			"looks": "viewer", "works": "member", "manages": "admin", "administers": "admin",
		}[id]})
	}
	lists := func(who string, role auth.Role, may bool) {
		t.Helper()
		for how, ctx := range map[string]context.Context{"in person": as(who, role), "with a badge": badgeCtx(who, role, auth.RoleDeveloper)} {
			if how == "with a badge" && role != auth.RoleOwner && role != auth.RoleDeveloper {
				continue // a terminal lends no higher role than their own
			}
			for _, group := range []string{"acct-self", "self-team"} {
				got, err := rosterIds(t, w, ctx, group)
				if may {
					require.NoError(t, err, "%s, %s", who, how)
					require.Equal(t, people, got, "%s, %s", who, how)
					continue
				}
				require.Equal(t, CodeCapabilityMissing, RefusalCode(err), "%s, %s, of %s: %v", who, how, group, err)
			}
		}
	}
	staff := map[string]auth.Role{"owner": auth.RoleOwner, "dev": auth.RoleDeveloper, "looks": auth.RoleDeveloper, "works": auth.RoleAdmin, "manages": auth.RoleDeveloper, "administers": auth.RoleAdmin}
	for who, role := range staff {
		lists(who, role, true)
	}

	w.write(t, "v1:accounts:account", "self", map[string]any{"name": "Primary", "ownerUserId": "self-owner", "separateOwnership": true, "status": "active", "domainStatus": "unverified"})
	manages := map[string]bool{"owner": true, "manages": true, "administers": true}
	for who, role := range staff {
		lists(who, role, manages[who])
		changes := map[string]func(ctx context.Context) error{
			"make one": func(ctx context.Context) error {
				_, err := w.i.handleGroupCreate(ctx, map[string]any{"name": "By " + who, "accountId": "self"}, 0)
				return err
			},
			"rename one": func(ctx context.Context) error {
				_, err := w.i.handleGroupUpdate(ctx, map[string]any{"groupId": "self-team", "name": "Renamed by " + who}, 0)
				return err
			},
			"put somebody in it": func(ctx context.Context) error {
				_, err := w.i.handleGroupMemberAdd(ctx, map[string]any{"groupId": "self-team", "userId": "colleague"}, 0)
				return err
			},
			"take them out": func(ctx context.Context) error {
				_, err := w.i.handleGroupMemberRemove(ctx, map[string]any{"groupId": "self-team", "userId": "colleague"}, 0)
				return err
			},
		}
		for _, what := range []string{"make one", "rename one", "put somebody in it", "take them out"} {
			err := changes[what](as(who, role))
			if manages[who] {
				require.NoError(t, err, "%s: %s", who, what)
				continue
			}
			require.ErrorContains(t, err, "account_access_refused", "%s: %s", who, what)
		}
	}

	// In a group of no account only roles on the instance are compared, and what was given and
	// denied to it binds whoever is in it, its people of the organization too.
	w.write(t, "v1:identity:group", "board", map[string]any{"name": "board", "kind": KindCustom, "status": StatusActive})
	w.write(t, "v1:identity:user", "outside", map[string]any{"displayName": "outside", "primaryEmail": "outside@example.test", "role": "writer", "active": true})
	may := map[string]func(who string) bool{
		"self-owner": func(who string) bool { return who == "owner" },
		"colleague":  func(who string) bool { return manages[who] },
		"outside":    func(string) bool { return true },
	}
	for who, role := range staff {
		for person, may := range may {
			for _, move := range []struct {
				what string
				do   func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error)
			}{{"put in", w.i.handleGroupMemberAdd}, {"taken out", w.i.handleGroupMemberRemove}} {
				_, err := move.do(as(who, role), map[string]any{"groupId": "board", "userId": person}, 0)
				if may(who) {
					require.NoError(t, err, "%s, %s by %s", person, move.what, who)
					continue
				}
				require.Equal(t, CodeCapabilityMissing, RefusalCode(err), "%s, %s by %s: %v", person, move.what, who, err)
			}
			// Ending such a group takes everybody out of it, so it is theirs to end who may take out each.
			old := "old-" + who + "-" + person
			w.write(t, "v1:identity:group", old, map[string]any{"name": old, "kind": KindCustom, "status": StatusActive})
			for _, in := range []string{"outside", who, person} {
				w.member(t, old, in, map[string]any{"accountId": ""})
			}
			_, err := w.i.handleGroupArchive(as(who, role), map[string]any{"groupId": old}, 0)
			left, unread := w.i.store.MembersOfGroup(seed, old)
			require.NoError(t, unread)
			if may(who) {
				require.NoError(t, err, "a group with %s in it, ended by %s", person, who)
				require.Empty(t, left)
				continue
			}
			require.Equal(t, CodeCapabilityMissing, RefusalCode(err), "a group with %s in it, ended by %s: %v", person, who, err)
			require.Len(t, left, 3)
			group, unread := w.i.store.GroupByID(seed, old)
			require.NoError(t, unread)
			require.Equal(t, StatusActive, group.Status)
		}
	}
}

// TestGroupPeopleIsAsBeforeForPeopleTheBoundaryDoesNotJudge: the roster
// narrowing is for primary staff alone (requireClientPeopleSeen). Everybody
// the client boundary
// does not judge is answered by the organization guard, as before client
// approval, and lists a client's group's people whenever that guard admits
// them: a client's own person below Admin who manages groups through an
// organization grant, the operator credential, and a person whose role is
// scoped to the client's account. Each was refused by the roster before this
// rule, so each case fails without it. The judged people keep the narrowing
// (TestGroupPeopleOfAClientAccount above).
func TestGroupPeopleIsAsBeforeForPeopleTheBoundaryDoesNotJudge(t *testing.T) {
	w := newBoundaryWorld(t)
	people := []string{"client-owner", "lead", "member"}
	seed := SystemActorContext(context.Background())

	t.Run("a client's own person below Admin who manages groups by an organization grant", func(t *testing.T) {
		// member (a writer, the client's Member) is given `update` on `group`
		// by an allow on board, a group of no account, which takes part in
		// every decision about one account.
		require.NoError(t, w.i.store.WriteGroup(seed, Group{ID: "board", Name: "Board", Kind: KindCustom, Status: StatusActive}))
		require.NoError(t, w.i.store.WriteMembership(seed, Membership{ID: MembershipID("board", "member"), GroupID: "board", UserID: "member", Origin: OriginAdded, Status: StatusActive}, "owner", ""))
		grant := auth.GrantRowID(auth.SubjectKindGroup, "board", auth.VerbUpdate, auth.ResourceGroup)
		w.exec(t, fmt.Sprintf(`mutation writeGrant(grantId: %s, subjectKind: "group", subjectId: "board", verb: "update", resourceType: "group", effect: "allow", grantedBy: "people-boundary-fixture")`,
			langparser.QuoteString(grant)))
		require.False(t, w.eng.ClientBoundaryJudges(as("member", auth.RoleWriter)), "precondition: the boundary does not judge a client's own person")
		got, err := rosterIds(t, w, as("member", auth.RoleWriter), "acct-client")
		require.NoError(t, err)
		require.Equal(t, people, got)
	})

	t.Run("the operator credential", func(t *testing.T) {
		// Kept outside the boundary on purpose: it is how the cluster is operated.
		claims := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
		operator := auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims))
		require.False(t, w.eng.ClientBoundaryJudges(operator), "precondition: the boundary does not judge the operator credential")
		got, err := rosterIds(t, w, operator, "acct-client")
		require.NoError(t, err)
		require.Equal(t, people, got)
	})

	t.Run("a person whose role is scoped to the client's account", func(t *testing.T) {
		// At a rank above admin, which makes nobody primary staff. They manage
		// groups by that role, in that account, as its own member.
		auth.SetCapabilityCatalog(scopedGroupCatalog{role: "client-lead", account: "v1:accounts:account:client"})
		t.Cleanup(func() { auth.SetCapabilityCatalog(nil) })
		w.exec(t, `insert("v1:identity:user", id="scoped", payload={"displayName":"scoped", "primaryEmail":"scoped@example.test", "role":"client-lead", "active":true})`)
		w.member(t, "acct-client", "scoped", nil)
		require.False(t, auth.IsClusterOperator("client-lead"), "precondition: a scoped role is not primary staff, whatever its rank")
		require.False(t, w.eng.ClientBoundaryJudges(as("scoped", "client-lead")), "precondition: the boundary does not judge a scoped role")
		got, err := rosterIds(t, w, as("scoped", "client-lead"), "acct-client")
		require.NoError(t, err)
		require.Equal(t, []string{"client-owner", "lead", "member", "scoped"}, got)
	})
}

// scopedGroupCatalog is the role level of the scoped case: the seeded ranks,
// one role more, scoped to one account and holding group management there
// (an administrator writes such a role for one organization), and the owner
// role holding everything, which the
// store's own reads run as (SystemActorContext).
type scopedGroupCatalog struct{ role, account string }

func (c scopedGroupCatalog) Rank(slug string) (int, bool) {
	if slug == c.role {
		return 250, true
	}
	rank, ok := map[string]int{"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100, "viewer": 50, "reader": 50}[slug]
	return rank, ok
}
func (c scopedGroupCatalog) Name(slug string) string { return slug }
func (c scopedGroupCatalog) Scope(slug string) string {
	if slug == c.role {
		return c.account
	}
	return ""
}
func (c scopedGroupCatalog) Active(slug string) bool { _, ok := c.Rank(slug); return ok }
func (c scopedGroupCatalog) Holds(slug, verb, resource string) bool {
	return slug == "owner" || (slug == c.role && resource == auth.ResourceGroup && (verb == auth.VerbRead || verb == auth.VerbUpdate))
}
func (c scopedGroupCatalog) Grants(slug string) []auth.VerbResource {
	if slug == c.role {
		return []auth.VerbResource{{Verb: auth.VerbRead, Resource: auth.ResourceGroup}, {Verb: auth.VerbUpdate, Resource: auth.ResourceGroup}}
	}
	return nil
}
