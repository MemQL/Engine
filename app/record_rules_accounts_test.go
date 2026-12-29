package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// PEOPLE IN ACCOUNTS.
//
// An account has people, and what they may do in it goes by the place that it gave
// them, not by their role on the instance. So some rules can be asked about only where
// an account has people of each sort, and rows that are recorded under it.

const (
	groupKind      = "v1:identity:group"
	membershipKind = "v1:identity:groupMembership"
	grantKind      = "v1:rbac:grant"

	teamRoleKind    = "v1:rbac:permissionSet"
	personsRoleKind = "v1:rbac:personSet"
	attachmentKind  = "v1:common:attachment"
	roleKind        = "v1:rbac:role"
	rightKind       = "v1:rbac:capability"

	anApp      = "app:notes"   // the people of an account are given it here
	aDeniedApp = "app:letters" // whoever asks is denied it, and no call asks for it
	aLowRole   = "low-role"
	aHighRole  = "high-role"
	aConflict  = "ambiguous" // why a file is in no account
)

// ownersOwn is a right that nobody but the owner of the instance holds by their role.
var ownersOwn = [2]string{"execute", "app:accounts/placement"}

// add stores one more row of a kind, filled like the others but for these fields. With
// no id it goes by its own word.
func (r *recordRules) add(t *testing.T, kind, id string, fields map[string]any) *madeRow {
	t.Helper()
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == kind })
	require.GreaterOrEqual(t, at, 0, kind)
	c, word := r.kinds[at], fmt.Sprintf("held%dx", len(r.word)+1)
	filled := r.fieldsOf(t, c, word, choices(t, c)[0], false, nil)
	maps.Copy(filled, fields)
	row := nodesOwn(c, kind+":"+cmp.Or(id, word), filled)
	row.word = word
	r.rows[kind], r.word[word] = append(r.rows[kind], row), row
	payload, err := json.Marshal(filled)
	require.NoError(t, err)
	_, err = r.db.NewInsert().Model(&concept.MemoryNode{
		ID: row.id, Concept: kind, Type: concept.NodeTypeObject, CreatedAt: time.Now(), CreatedBy: word + "." + itsMaker,
		Schema: json.RawMessage(`{}`), Payload: payload, Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
	}).Exec(context.Background())
	require.NoError(t, err, row.id)
	r.app.engine.InvalidateCacheForConcept(kind)
	return row
}

// aClientsAccount is an account of a client's own, with the group that its people are in.
func (r *recordRules) aClientsAccount(t *testing.T, owner string) string {
	t.Helper()
	account := r.add(t, clientAccount, "", map[string]any{
		"status": "active", "domainStatus": "unverified", "joinOnDomain": false, "ownerUserId": owner, "allowedApps": []any{anApp}, "accessRevision": "first",
	}).word
	r.add(t, groupKind, groups.AccountGroupID(account), map[string]any{
		"kind": "account", "status": "active", "accountId": account, "ownerUserId": "", "allowedApps": []any{},
	})
	r.in[account] = map[string]auth.AccountRole{}
	if owner != "" {
		r.in[account][owner] = auth.AccountOwner
	}
	return account
}

// aGroup is one that the people of an account made.
func (r *recordRules) aGroup(t *testing.T, account string) *madeRow {
	t.Helper()
	return r.add(t, groupKind, "", map[string]any{
		"kind": "custom", "status": "active", "accountId": account, "ownerUserId": "", "allowedApps": []any{},
	})
}

// places puts somebody into an account, and into these of its groups.
func (r *recordRules) places(t *testing.T, account, user string, as auth.AccountRole, more ...*madeRow) {
	t.Helper()
	into, named := shortIdsOf(more), as
	if r.in[account][user] != as { // else the account has taken them in already
		into = append([]string{groups.AccountGroupID(account)}, into...)
	}
	if as == auth.AccountOwner { // the account names its owner, and no membership does
		named = auth.AccountDeveloper
	}
	for _, group := range into {
		r.add(t, membershipKind, group+"-"+memqlengine.BareShortId(user), map[string]any{
			"groupId": groupKind + ":" + group, "userId": user, "accountId": clientAccount + ":" + account, "ownerUserId": "",
			"origin": "added", "status": "active", "organizationRole": string(named), "allowedApps": []any{anApp},
		})
	}
	if r.in[account] == nil {
		r.in[account] = map[string]auth.AccountRole{}
	}
	r.in[account][user] = as
}

func shortIdsOf(rows []*madeRow) []string {
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = memqlengine.BareShortId(row.id)
	}
	return out
}

// grantOf is the id of what somebody was given or denied by name.
func grantOf(user, verb, resource string) string {
	return grantKind + ":" + auth.GrantRowID("user", memqlengine.BareShortId(user), verb, resource)
}

// grants gives somebody a right by name, or denies it to them.
func (r *recordRules) grants(t *testing.T, effect, user, verb, resource string) string {
	t.Helper()
	return r.add(t, grantKind, memqlengine.BareShortId(grantOf(user, verb, resource)), map[string]any{
		"subjectKind": "user", "subjectId": memqlengine.BareShortId(user), "verb": verb, "resourceType": resource, "effect": effect, "active": true,
	}).id
}

// aSubject is somebody whom a call is about, with an id of each kind that goes with them.
type aSubject struct {
	*rulePerson
	rows map[string]string
}

// about is the row of a kind that a call about this person names, or some row where
// none goes with them.
func (r *recordRules) about(s *aSubject, kind string) string {
	switch {
	case kind == personKind:
		return s.user
	case kind == sessionKind:
		return s.sid
	case s.rows[kind] != "":
		return s.rows[kind]
	}
	of := func(row *madeRow) bool { return row.whose == s.user }
	return r.rows[kind][max(slices.IndexFunc(r.rows[kind], of), 0)].id
}

// arrange puts people into two accounts, so that there is somebody and something for each
// call to be about. The instance's own account has one person who asks and one who does
// not, and a client's has an owner, a manager and a member who ask and one more person.
// What goes with somebody is a place in a group, an invitation to it, two grants and a
// file, and one file is in no account yet. Three people go with an account that they are
// not in as well, and so does one who is in no account yet. Two of the others are to be
// deleted, sign in with a passkey alone and have been signed out everywhere before. A role
// that nobody holds stands below everybody who asks, so that only the right to change it
// is between them and it, and another above a developer. And whoever asks is denied
// something. The owner asks once more with their badge, at the terminal of a viewer and at
// an administrator's. Where the organization has an owner of its own, calls are about that person
// too and about an administrator of the organization, and both are in that group as well.
func (r *recordRules) arrange(t *testing.T) {
	t.Helper()
	r.filesNothing(t)
	r.filesPlaces(t)
	r.closeAccounts(t, append(r.askers[1:len(r.askers):len(r.askers)], r.others...))

	asks := r.askers[slices.IndexFunc(r.askers, func(p *rulePerson) bool { return p.role == "user" })]
	ours, colleague := r.aGroup(t, primaryAccount), r.someone(t, "writer")
	r.places(t, primaryAccount, asks.user, auth.AccountMember, ours)
	r.places(t, primaryAccount, colleague.user, auth.AccountMember, ours)
	called := asks.as
	*asks = *r.connect(t, asks.role, asks.user) // whoever is put into an account acts in it from the next sign-in on
	asks.as = called

	for _, leaves := range []*rulePerson{colleague, r.others[0]} { // one below an administrator and one above
		r.change(t, leaves.user, map[string]any{"deletionScheduledAt": aTime, "signInPolicy": identity.SignInPolicyPasskeyOnly})
		_, err := r.store.BumpUserRevocationEpoch(standingWriter(), leaves.user)
		require.NoError(t, err)
	}

	person, owner := r.someone(t, "viewer"), r.person(t, "viewer")
	client := r.aClientsAccount(t, owner)
	theirs := r.aGroup(t, client)
	r.places(t, client, person.user, auth.AccountMember, theirs)
	for _, one := range []struct {
		user string
		is   auth.AccountRole
	}{{owner, auth.AccountOwner}, {r.person(t, "viewer"), auth.AccountAdmin}, {r.person(t, "viewer"), auth.AccountMember}} {
		if one.is != auth.AccountOwner {
			r.places(t, client, one.user, one.is, theirs)
		} else { // with the account comes a developer's place in it, to fall back to when it goes to somebody else
			r.places(t, client, one.user, auth.AccountDeveloper)
			r.in[client][one.user] = one.is
		}
		p := r.connect(t, "viewer", one.user)
		p.as = "client's " + string(one.is)
		r.askers = append(r.askers, p)
	}

	invited := func(account string, as auth.AccountRole, group *madeRow) string {
		return r.add(t, invitationKind, "", map[string]any{
			"active": true, "kind": "user", "status": "pending", "inviteeRole": "viewer", "accountRole": string(as), "accountId": account, "groupIds": []any{group.id},
		}).id
	}
	goesWith := func(p *rulePerson, account string, group *madeRow) *aSubject {
		return &aSubject{rulePerson: p, rows: map[string]string{
			clientAccount:  clientAccount + ":" + account,
			groupKind:      group.id,
			invitationKind: invited(account, auth.AccountMember, group),
			attachmentKind: r.add(t, attachmentKind, "", map[string]any{"uploadedBy": p.user, "accountId": account}).id,
		}}
	}
	ofTheirs := map[string]string{clientAccount: clientAccount + ":" + client, groupKind: theirs.id, invitationKind: invited(client, auth.AccountOwner, theirs)}
	r.subjects = []*aSubject{
		goesWith(colleague, primaryAccount, ours),
		goesWith(person, client, theirs),
		{rulePerson: r.askers[len(r.askers)-3], rows: ofTheirs}, // the client's owner, and an invitation of a new one
	}
	for _, one := range []struct {
		who     *rulePerson
		account string
		group   *madeRow
	}{{colleague, client, theirs}, {r.others[0], client, theirs}, {person, primaryAccount, ours}, {r.someone(t, "viewer"), primaryAccount, ours}} {
		r.elsewhere = append(r.elsewhere, &aSubject{rulePerson: one.who, rows: map[string]string{
			clientAccount: clientAccount + ":" + one.account, groupKind: one.group.id,
		}})
	}
	alsoAbout := append([]*rulePerson{r.owner}, r.others...)
	for _, p := range r.askers {
		if r.ownsIt(p.user) {
			manager := r.someone(t, "writer")
			r.places(t, primaryAccount, manager.user, auth.AccountAdmin, ours)
			r.places(t, primaryAccount, p.user, auth.AccountOwner, ours)
			alsoAbout = append(alsoAbout, p, manager)
		}
	}
	for _, p := range alsoAbout {
		r.subjects = append(r.subjects, &aSubject{rulePerson: p, rows: map[string]string{
			clientAccount: clientAccount + ":" + primaryAccount, groupKind: ours.id, attachmentKind: r.add(t, attachmentKind, "", map[string]any{"uploadedBy": p.user}).id,
		}})
	}
	_, err := r.db.ExecContext(context.Background(), `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates) VALUES (?, ?, ?, '', '{self}')`,
		attachmentKind, r.about(r.subjects[4], attachmentKind), aConflict)
	require.NoError(t, err)

	r.add(t, grantKind, auth.GrantRowID("group", groups.AccountGroupID(primaryAccount), "read", anApp), map[string]any{
		"subjectKind": "group", "subjectId": groups.AccountGroupID(primaryAccount), "verb": "read", "resourceType": anApp, "effect": "allow", "active": true,
	})
	for i, s := range r.subjects {
		r.change(t, s.user, map[string]any{"phone": fmt.Sprintf("+1555010%04d", i), "birthdate": fmt.Sprintf("1971-02-%02d", i+1)})
		s.rows[grantKind] = r.grants(t, "allow", s.user, "read", "data")
		if !slices.Contains(r.askers, s.rulePerson) {
			r.grants(t, "allow", s.user, ownersOwn[0], ownersOwn[1])
		}
	}
	for _, p := range r.askers {
		r.grants(t, "deny", p.user, "read", aDeniedApp)
	}
	for slug, rank := range map[string]int{aLowRole: 10, aHighRole: 350} {
		r.add(t, roleKind, slug, map[string]any{"slug": slug, "rank": rank, "predefined": false, "active": true, "aliases": []any{}})
		r.add(t, rightKind, "cap-"+slug+"-read-data", map[string]any{
			"roleSlug": slug, "verb": "read", "resourceType": "data", "effect": "allow", "predefined": false, "active": true,
		})
	}
	require.NoError(t, r.app.engine.ReloadCapabilityCatalog(context.Background()))
	for _, terminal := range []string{"viewer", "admin"} {
		p := r.someone(t, terminal)
		p.takesABadge(t, r.owner)
		r.askers = append(r.askers, p)
	}
}

// filesNothing has the job that files rows under accounts wait. It comes by every few
// seconds, and what it writes it writes into the versions and the lines that there are. So
// no kind is due, and the store keeps it from marking what a call has left for it, or the
// kinds that follow would be due.
func (r *recordRules) filesNothing(t *testing.T) {
	t.Helper()
	for _, statement := range []string{
		`CREATE OR REPLACE FUNCTION stays_unmarked() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$`,
		`CREATE OR REPLACE TRIGGER stays_unmarked BEFORE UPDATE ON account_follow_tasks FOR EACH ROW EXECUTE FUNCTION stays_unmarked()`,
	} {
		_, err := r.db.ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
	for _, c := range r.kinds {
		_, err := r.db.ExecContext(context.Background(), `INSERT INTO account_assignment_progress (concept, next_at) VALUES (?, '2099-01-01')
			ON CONFLICT (concept) DO UPDATE SET next_at = EXCLUDED.next_at`, c.Name)
		require.NoError(t, err)
	}
}

// filesPlaces has each place in a group stand under the account that the group is in, as
// the node has it stand with each that it writes.
func (r *recordRules) filesPlaces(t *testing.T) {
	t.Helper()
	under := map[any]string{}
	for _, group := range r.rows[groupKind] {
		under[group.id], _ = group.at("accountId").(string)
	}
	for _, row := range r.rows[membershipKind] {
		account := under[row.at("groupId")]
		if account == "" || row.at("accountId") != nil {
			continue
		}
		row.fields["accountId"] = account
		_, err := r.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{accountId}', to_jsonb(?::text)) WHERE id = ?`, account, row.id)
		require.NoError(t, err)
	}
	r.app.engine.InvalidateCacheForConcept(membershipKind)
}

// place is how high somebody stands in an account: by the role that it gave them, and in
// the instance's own by the role that they have here if they look after the instance. Where
// that account has an owner of its own, the instance's owner alone stands in it without a
// role that it gave them, as high as its owner.
func (r *recordRules) place(user, account string) int {
	switch is := r.rankOf(user); {
	case account != primaryAccount:
	case !r.apart && is >= r.ranks["admin"]:
		return is
	case r.apart && user == r.owner.user:
		return auth.AccountRoleRank(auth.AccountOwner)
	}
	return auth.AccountRoleRank(r.in[account][user])
}

// isIn says whether an account has somebody among its people. Where the instance has one owner for
// everything, whoever looks after it is in its own account by their role, and is not listed there.
func (r *recordRules) isIn(user, account string) bool {
	return r.in[account][user] != "" || r.apart && account == primaryAccount && r.place(user, account) > 0
}

// rankOf is how high somebody stands here, by the role on their row.
func (r *recordRules) rankOf(user string) int {
	return r.ranks[fmt.Sprint(r.held[user].at("role"))]
}

// manages says whether somebody decides about the people of an account: its owner and
// the managers that it has, and of a client's account the owner of the instance too. With
// a badge they stand in it no higher than the terminal's role does.
func (r *recordRules) manages(p *rulePerson, account string) bool {
	return p.role == "owner" || r.stands(p, account) >= auth.AccountRoleRank(auth.AccountAdmin)
}

// stands is how high somebody stands in an account while they ask, with a badge or without.
func (r *recordRules) stands(p *rulePerson, account string) int {
	if p.badge {
		return min(r.place(p.user, account), r.ranks[p.role])
	}
	return r.place(p.user, account)
}

// ownsIt says whether somebody owns the organization and not the instance.
func (r *recordRules) ownsIt(user string) bool {
	return r.in[primaryAccount][user] == auth.AccountOwner
}

// ofAClient is the client's account that somebody is in, if they are in one.
func (r *recordRules) ofAClient(user string) string {
	for account, people := range r.in {
		if account != primaryAccount && people[user] != "" {
			return account
		}
	}
	return ""
}

// decides says whether somebody holds a right over other people, here or in an account.
func (r *recordRules) decides(p *rulePerson) bool {
	client := r.ofAClient(p.user)
	return r.holds[p.role+"/read/principal"] || client != "" && r.manages(p, client) || r.ownsIt(p.user)
}

// knows says whether somebody may be told who a person is by a call that has a rule of
// its own for that: whoever reads people here, and whoever manages a client's account of
// its people and of those who look after the instance, whom it may let in. The people of
// a client's account are known to its managers and to the owner of the instance alone, and
// to an owner of the organization, who may let in anybody.
func (r *recordRules) knows(p *rulePerson, user string) bool {
	theirs := r.ofAClient(user)
	switch client := r.ofAClient(p.user); {
	case p.user == user, p.role == "owner", r.ownsIt(p.user):
		return true
	case client != "":
		return r.manages(p, client) && (theirs == client || r.rankOf(user) >= r.ranks["admin"])
	}
	return theirs == "" && r.holds[p.role+"/read/principal"]
}

// stranger is the person, the group or the client's account that a statement asks about
// although it is not this person's to know of, if there is one: somebody who stands above
// them or whom they do not know, and a group and an account that they are neither in nor
// decide about. Nobody stands above an owner of the organization, and what answers one at all
// goes by that (answersWithTwoOwners).
func (r *recordRules) stranger(p *rulePerson, statement string) string {
	names := func(id string) bool { return strings.Contains(statement, `"`+id+`"`) }
	for _, s := range r.subjects {
		account := memqlengine.BareShortId(r.about(s, clientAccount))
		switch {
		case s.user != p.user && names(s.user) && (!r.knows(p, s.user) || r.rankOf(s.user) > r.ranks[p.role] && !r.ownsIt(p.user)):
			return s.user
		case r.manages(p, account), r.place(p.user, account) > 0:
		case names(r.about(s, groupKind)):
			return r.about(s, groupKind)
		case account != primaryAccount && names(r.about(s, clientAccount)):
			return r.about(s, clientAccount)
		}
	}
	return ""
}

// toldBesides are the fields of a row that a logic or a builtin may tell somebody to whom
// the row's kind does not show it: who a person is, what the groups of an account are and
// to whom an invitation to it went, and the card and the owner of each row of the
// instance's own account and of none, for whoever moves rows between accounts.
func (r *recordRules) toldBesides(p *rulePerson, row *madeRow) []string {
	if r.byPlace {
		return r.toldByPlace(p, row)
	}
	account, _ := row.at("accountId").(string)
	account = memqlengine.BareShortId(account)
	var fields []string
	switch {
	case row.kind.Name == personKind && r.knows(p, row.id):
		fields = []string{"displayName", "firstName", "lastName", "primaryEmail"}
		if p.role == "owner" {
			fields = append(fields, "role") // who places the people that are in no account sees what they are here
		}
	case row.kind.Name == groupKind && account != "" && r.manages(p, account):
		fields = []string{"name", "allowedApps"}
	case row.kind.Name == invitationKind && account != "" && r.manages(p, account):
		fields = []string{"inviteeEmail"}
		if r.byPlace {
			fields = append(fields, "roleIds") // what whoever invites chose
		}
	}
	moves := row.kind.AccountScoped() && (account == "" || account == primaryAccount) && r.filesIn(p, account)
	if card := row.kind.DisplayCard; moves && card != nil {
		fields = append(fields, card.Primary, card.Secondary, card.Tertiary, card.Status, personField(row.kind))
	}
	return fields
}
