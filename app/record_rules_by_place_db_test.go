package app

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// THE SAME QUESTIONS WHERE PLACES DECIDE.
//
// An instance is one organization there, with an Owner, Managers and members
// (component/auth/places.go). The other tests work out what somebody may do from their role and
// what is declared. Here it is written down, kind by kind and call by call, for the Owner, a
// Manager, a member with nothing ticked, and whoever comes to a Manager's terminal with a badge,
// the Owner's or a Manager's. A badge makes nobody more than a member.

const (
	theOwner   = "Owner"
	aManager   = "Manager"
	aMember    = "member"
	aBadge     = "badge"
	runsIt     = theOwner + ", " + aManager
	inPerson   = runsIt + ", " + aMember
	everyPlace = inPerson + ", " + aBadge
)

// byPlace is for whom something is, by their places.
type byPlace string

func (is byPlace) names(p *rulePerson) bool {
	return slices.Contains(strings.Split(string(is), ", "), p.who())
}

// tellsWhoMade is who is told who made a row of a kind that everybody reads.
const tellsWhoMade = byPlace(runsIt)

// readByPlace is who reads which rows of each kind.
var readByPlace = map[string]struct {
	all     byPlace // every row
	its     byPlace // the organization's own record
	own     byPlace // those that name them as theirs, under the organization or under no account
	filed   byPlace // of these only what is under the organization
	abroad  byPlace // of these what is under a client's account
	nobodys byPlace // those under the organization that say that they are nobody's
}{
	"v1:accounts:account":           {all: theOwner, its: everyPlace},
	"v1:cluster:cluster":            {all: runsIt},
	"v1:cluster:database":           {all: theOwner},
	"v1:cluster:identityProvider":   {all: theOwner},
	"v1:cluster:license":            {all: theOwner},
	"v1:cluster:node":               {all: runsIt},
	"v1:cluster:nodeType":           {all: runsIt},
	"v1:cluster:spawnEvent":         {all: runsIt},
	"v1:common:attachment":          {own: everyPlace, abroad: theOwner},
	"v1:identity:accessRequest":     {},
	"v1:identity:account":           {own: everyPlace},
	"v1:identity:approvalLink":      {},
	"v1:identity:approvalRequest":   {},
	"v1:identity:auditEvent":        {all: theOwner},
	"v1:identity:authActivity":      {own: everyPlace}, // the Owner and a Manager get everybody's from a query of its own, identity.recentAuthActivity
	"v1:identity:authCode":          {},
	"v1:identity:authSession":       {own: everyPlace},
	"v1:identity:clusterSettings":   {},
	"v1:identity:connectTicket":     {},
	"v1:identity:deviceCode":        {},
	"v1:identity:enrolmentToken":    {},
	"v1:identity:group":             {all: theOwner, filed: everyPlace, nobodys: aManager},
	"v1:identity:groupMembership":   {all: theOwner, filed: everyPlace, nobodys: aManager},
	"v1:identity:identity":          {own: everyPlace},
	"v1:identity:invitation":        {},
	"v1:identity:magicLinkRequest":  {},
	"v1:identity:oauthClient":       {},
	"v1:identity:user":              {own: everyPlace},
	"v1:platform:automationNode":    {all: everyPlace},
	"v1:platform:dataOrigin":        {all: theOwner},
	"v1:platform:globalSecret":      {all: theOwner},
	"v1:platform:globalVariable":    {all: everyPlace},
	"v1:platform:inboundRequest":    {all: theOwner},
	"v1:platform:outboundRequest":   {all: theOwner},
	"v1:platform:partitionSecret":   {all: theOwner},
	"v1:platform:partitionVariable": {all: everyPlace},
	"v1:rbac:capability":            {all: everyPlace},
	"v1:rbac:grant":                 {all: runsIt},
	"v1:rbac:permissionSet":         {all: runsIt},
	"v1:rbac:personSet":             {all: runsIt},
	"v1:rbac:role":                  {all: everyPlace},
	"v1:rbac:tick":                  {all: runsIt},
}

func (r *recordRules) readsByPlace(p *rulePerson, row *madeRow) bool {
	is, account := readByPlace[row.kind.Name], ""
	if row.kind.AccountScoped() {
		account, _ = row.at("accountId").(string)
		account = memqlengine.BareShortId(account)
	}
	switch {
	case is.all.names(p), is.its.names(p) && row.id == clientAccount+":"+primaryAccount,
		is.nobodys.names(p) && account == primaryAccount && row.at(personField(row.kind)) == "":
		return true
	case row.whose != p.user:
		return false
	case account != "" && account != primaryAccount:
		return is.abroad.names(p)
	}
	return is.own.names(p) || is.filed.names(p) && account == primaryAccount
}

// calledByPlace is whom a query, a logic, a builtin or a mutation answers.
type calledByPlace []callsFor

type callsFor struct {
	whom  byPlace
	calls []string
}

func (is calledByPlace) names(p *rulePerson, call string) bool {
	for _, line := range is {
		if slices.Contains(line.calls, call) {
			return line.whom.names(p)
		}
	}
	return byPlace(everyPlace).names(p)
}

// callsByPlace has every construct that does not answer everybody.
var callsByPlace = calledByPlace{
	{runsIt, []string{
		"accounts.invitationsForAccount", "cluster.clusterNodeTypes", "cluster.clusterNodes", "cluster.clusterSpawnEvents", "cluster.existingCluster",
		"cluster.nodesForDeployment", "cluster.nodesNotInDeployment", "cluster.staleClusterNodes",
		"identity.accessRequestById", "identity.badgeIdentitiesForUser", "identity.clusterSettingsCurrent", "identity.groupsForUser", "identity.invitationById",
		"identity.nodeTokenIdentitiesAdmin", "identity.patIdentitiesForUser", "identity.patIdentityById", "identity.pendingAccessRequests",
		"identity.pendingEnrolmentLinks", "identity.pendingUserInvitations", "identity.recentAuthActivity", "identity.registeredOAuthClients",
		"identity.searchUsers", "identity.sessionsForSubjectAdmin", "identity.userById", "identity.userCount",
		"rbac.grantById", "rbac.grantsForResource", "rbac.grantsForSubject",
	}},
}

// writtenByPlace is who writes with each mutation that a client can call. Whoever is not named here
// for one is refused it for a rule. Which rows are theirs lets says.
var writtenByPlace = calledByPlace{
	{"", []string{"accounts.createClientAccount"}}, // there is one organization
	{theOwner, []string{
		"accounts.archiveClientAccount", "accounts.configureAccountDomains",
		"cluster.createDatabase", "cluster.createIdentityProvider", "cluster.createNode", "cluster.updateNodeHealth",
		"platform.setGlobalSecret", "platform.setPartitionSecret", "platform.stageOutboundRequest", "platform.updateOutboundRequestStatus",
	}},
	{runsIt, []string{
		"accounts.updateClientAccount", // a Manager the organization's name
		"identity.createUser", "identity.setAuthoredAutomationsEnabled", "platform.setGlobalVariable", "platform.setPartitionVariable",
	}},
	// Everybody keeps what is their own.
	{everyPlace, []string{
		"identity.archiveAccount", "identity.createAccount", "identity.updateAccount",
		"identity.updateMyName", "identity.updateMyPreferences", "identity.setMyAvatar", "identity.clearMyAvatar",
	}},
	{inPerson, []string{
		"identity.createPATIdentity", "identity.revokePATIdentity",
		"identity.scheduleMyAccountDeletion", "identity.cancelMyScheduledDeletion",
	}},
}

// insertedByPlace is who writes each kind with no mutation. No other kind is written like that.
var insertedByPlace = calledByPlace{
	{theOwner, []string{
		"v1:accounts:account", "v1:cluster:database", "v1:cluster:identityProvider", "v1:cluster:node", "v1:cluster:nodeType", "v1:common:attachment",
		"v1:identity:account", "v1:platform:globalSecret", "v1:platform:globalVariable", "v1:platform:inboundRequest", "v1:platform:outboundRequest",
		"v1:platform:partitionSecret", "v1:platform:partitionVariable",
	}},
}

func (is calledByPlace) has(call string) bool {
	return slices.ContainsFunc(is, func(line callsFor) bool { return slices.Contains(line.calls, call) })
}

func mayWriteByPlace(p *rulePerson, w aWrite) bool {
	if w.with == nil {
		return insertedByPlace.has(w.kind.Name) && insertedByPlace.names(p, w.kind.Name)
	}
	return writtenByPlace.has(callName(w.with)) && writtenByPlace.names(p, callName(w.with))
}

// leavesByPlace says whether somebody who writes like this may leave this row as they did.
func (r *recordRules) leavesByPlace(p *rulePerson, w aWrite, is version, was map[string]any) bool {
	if is.kind != w.kind.Name || !mayWriteByPlace(p, w) {
		return false
	}
	field := personField(w.kind)
	theirs := is.fields[field] == p.user && (was == nil || was[field] == p.user)
	switch is.kind {
	case clientAccount: // the organization is handed on at the ownership page, and a Manager changes its name alone
		return (is.fields["ownerUserId"] == was["ownerUserId"] || was["ownerUserId"] == "" && is.fields["ownerUserId"] == p.user) &&
			(p.who() == theOwner || is.id == clientAccount+":"+primaryAccount && len(differ(was, is.fields, "name", "configuredAt")) == 0)
	case "v1:identity:account", attachmentKind: // whose it is, and nobody else
		return theirs
	case "v1:identity:identity": // a token is its person's alone, and no new one takes the place of another
		return theirs && (was == nil || callName(w.with) == "identity.revokePATIdentity")
	case personKind:
		if was == nil { // a new person is a member whom this person brought in, and has an address of their own
			role, _ := is.fields["role"].(string)
			return is.fields["place"] == "member" && is.fields["broughtInBy"] == memqlengine.BareShortId(p.user) &&
				r.ranks[role] > 0 && r.ranks[role] < r.ranks[p.role] && !r.isSomebodys(is.fields["primaryEmail"])
		}
		// A place is given under the permissions.
		return is.id == p.user && is.fields["place"] == was["place"] && is.fields["role"] == was["role"] && is.fields["primaryEmail"] == was["primaryEmail"]
	case "v1:platform:globalVariable", "v1:platform:partitionVariable": // one about people is the Owner's
		return p.who() == theOwner || !namesPeople(is.fields) && !namesPeople(was)
	}
	return true
}

func namesPeople(variable map[string]any) bool {
	name, _ := variable["name"].(string)
	return strings.HasPrefix(name, "MEMQL_IDENTITY_") || strings.HasPrefix(name, "IDENTITY_")
}

// toldByPlace are the fields of a row that a logic or a builtin tells somebody to whom the row
// itself is not shown.
func (r *recordRules) toldByPlace(p *rulePerson, row *madeRow) []string {
	runs, account := byPlace(runsIt).names(p), ""
	if row.kind.AccountScoped() {
		account, _ = row.at("accountId").(string)
		account = memqlengine.BareShortId(account)
	}
	switch its := account == primaryAccount || p.who() == theOwner; {
	case row.kind.Name == personKind && runs:
		fields := []string{"displayName", "firstName", "lastName", "primaryEmail"}
		if off, _ := row.at("removedAt").(string); off != "" && (p.who() == theOwner || p.who() == aManager) {
			fields = append(fields, "removedPermissions") // for whoever brings them back
		}
		return fields
	case row.kind.Name == personKind:
		return []string{"displayName"} // everybody knows who is on the team
	case row.kind.Name == groupKind && runs && its:
		return []string{"name", "allowedApps"}
	case row.kind.Name == invitationKind && runs && its:
		return []string{"inviteeEmail"}
	case row.kind.Name == attachmentKind && p.who() == theOwner: // whoever moves rows sees which
		return []string{"fileName", "mimeType"}
	}
	return nil
}

// newRecordRulesByPlace is newRecordRules where places decide. The badge is the Owner's or a
// Manager's, and with alone nobody else asks.
func newRecordRulesByPlace(t *testing.T, whose string, alone bool) *recordRules {
	t.Helper()
	require.True(t, auth.PlacesDecide())
	r := emptyRecordRules(t)
	r.byPlace = true
	badge, member := r.someone(t, "admin"), r.someone(t, "viewer")
	switch whose {
	case theOwner:
		badge.takesABadge(t, r.owner)
	case aManager:
		badge.takesABadge(t, r.someone(t, "admin"))
	}
	r.askers = []*rulePerson{r.owner, r.admin, member, badge}
	for i, is := range []string{theOwner, aManager, aMember, aBadge} {
		r.askers[i].as = is
	}
	if alone {
		r.askers = r.askers[3:]
	}
	r.others = []*rulePerson{r.someone(t, "admin"), r.someone(t, "viewer")}
	r.fills(t)
	for _, c := range r.kinds {
		_, said := readByPlace[c.Name]
		require.True(t, said, "say in readByPlace who reads %s", c.Name)
	}
	require.Len(t, readByPlace, len(r.kinds), "readByPlace has a kind that is not there")
	return r
}

func TestARecordIsReadByWhomTheTableNamesWherePlacesDecide(t *testing.T) {
	aRecordIsReadByWhomItsKindNames(t, newRecordRulesByPlace(t, theOwner, false))
}

func TestARecordIsWrittenByWhomTheTableNamesWherePlacesDecide(t *testing.T) {
	t.Run("each of them", func(t *testing.T) {
		writesByTheTable(t, newRecordRulesByPlace(t, aManager, false))
	})
	// What was written says who wrote it, and not that they came with a badge.
	t.Run("the Owner's badge", func(t *testing.T) {
		writesByTheTable(t, newRecordRulesByPlace(t, theOwner, true))
	})
}

func writesByTheTable(t *testing.T, r *recordRules) {
	t.Helper()
	for _, fn := range r.calls {
		if fn.FunctionKind == "mutation" {
			require.Equal(t, !fn.ServerOnly, writtenByPlace.has(callName(fn)), "say in writtenByPlace who writes with %s", callName(fn))
		}
	}
	for _, kind := range []string{"v1:platform:globalVariable", "v1:platform:partitionVariable"} {
		r.add(t, kind, "", map[string]any{"name": "MEMQL_IDENTITY_HELD"}) // one about people
	}
	aRecordIsWrittenByWhomItsKindNames(t, r)
}

// olderByPlace is what says who may do what in another way than by a place. It answers nobody.
var olderByPlace = slices.Concat(
	updates(aClients, slices.Collect(maps.Keys(operations))...), updates(theInstances, slices.Collect(maps.Keys(operations))...), []string{
		"accounts.accountlessPlace", "identity.groupArchive", "identity.groupCreate", "identity.groupMemberAdd", "identity.groupMemberRemove", "identity.groupUpdate",
		"rbac.grantRevoke", "rbac.grantSet", "rbac.roleCreate", "rbac.roleDeactivate", "rbac.roleUpdate",
	})

// answeredByPlace is whom each logic and builtin answers that does not answer everybody.
var answeredByPlace = calledByPlace{
	{"", olderByPlace},
	{"", []string{ // the server's own
		"accounts.accountNoticesSend", "accounts.selfAccountAbsent", "identity.accessRequestExpirySweep", "identity.accountDeletionSweep",
		"identity.configureSelfAccount", "identity.groupArchiveForAccount", "identity.groupEnsureForAccount", "identity.groupEnsureOperatorMembership",
		"identity.magicLinkExpirySweep", "identity.usersDueDeletionReminder",
	}},
	{theOwner, []string{
		"accounts.accountAssignmentStatus", "accounts.accountConflictLeaveOut", "accounts.accountInventory", "accounts.accountMoves",
		"accounts.accountOwnerChangePreview", "accounts.accountRows", "accounts.accountRowsMove", "accounts.accountUnplaced", "accounts.accountlessPeople",
		"common.dataOrigins", "identity.transferRowOwnership", "platform.closedChunkCompaction", "platform.conceptRetentionSweep",
		"identity.groupPeople", // a place goes by no group
		// a logic that asks for no right is for whoever writes data
		"cluster.bootstrapCluster", "cluster.clusterInfraRefresh", "cluster.pruneStaleClusterNodes",
		"rbac.governanceCanCreatePrincipal", "rbac.governanceCanManagePrincipal",
		"rbac.erasingGoOn", "rbac.peopleKeep",
	}},
	{runsIt, []string{
		"accounts.accountAccess", "common.automationGraph", "common.languageStatus",
		"identity.cancelUserDeletion", "identity.personInvitationCallOff", "identity.personInvite", "identity.personInviteCheck",
		"identity.revokeUserSession", "identity.setUserDisplayName",
		"rbac.effectiveAccessForSubject", "rbac.peopleRemoved", "rbac.permissionsOffered", "rbac.personBringBack", "rbac.personRemove", "rbac.personRemoveCheck", "rbac.personPermissions", "rbac.personPermissionsCheck", "rbac.personPermissionsSet",
		"rbac.personRolesCheck", "rbac.personRolesSet", "rbac.roleCheck", "rbac.roleDelete", "rbac.roleReset", "rbac.roleSave", "rbac.rolesList",
	}},
	{inPerson, []string{"accounts.accountSwitch", "accounts.myAccounts"}},
}

// leftByPlace is what each of them writes besides the trail. The others write nothing.
var leftByPlace = map[string][]string{
	"accounts.accountConflictLeaveOut": {"account_assignment_conflict"},
	"accounts.accountRowsMove":         {"account_row_moves", "account_follow_tasks", "account_assignment_conflict", attachmentKind},
	"accounts.accountSwitch":           {"session_account", "account_last_used"},
	"identity.cancelUserDeletion":      {personKind},
	"identity.personInvitationCallOff": {invitationKind},
	"identity.personInvite":            {invitationKind},
	"identity.revokeUserSession":       {sessionKind},
	"identity.setUserDisplayName":      {personKind},
	"rbac.erasingGoOn":                 {"erasing_waits"},
	"rbac.peopleKeep":                  {personKind},
	"rbac.personBringBack":             {personKind, membershipKind, personsRoleKind, clientAccount, sessionKind},
	"rbac.personPermissionsSet":        {"v1:rbac:tick"},
	"rbac.personRemove": {personKind, membershipKind, personsRoleKind, clientAccount, sessionKind, invitationKind, // and all else by which they come in
		"v1:identity:identity", "v1:identity:enrolmentToken", "v1:identity:authCode", "v1:identity:connectTicket", "v1:identity:deviceCode", "v1:identity:approvalRequest"},
	"rbac.personRolesSet": {personsRoleKind},
	"rbac.roleDelete":     {teamRoleKind, personsRoleKind},
	"rbac.roleReset":      {teamRoleKind},
	"rbac.roleSave":       {teamRoleKind},
}

// aShippedRole is a role that comes with the program, which somebody has changed.
const aShippedRole = "held"

// someRoles is a role that everybody else has beside that one, and answers its id.
func (r *recordRules) someRoles(t *testing.T) string {
	t.Helper()
	auth.RegisterTeamRole(aShippedRole, "Held", "settings/automations")
	t.Cleanup(func() { auth.UnregisterTeamRole(aShippedRole) })
	r.add(t, teamRoleKind, aShippedRoleID, map[string]any{"name": "Changed", "permissions": []any{"settings/automations"}, "active": true})
	made := r.add(t, teamRoleKind, "", map[string]any{"name": "Made here", "permissions": []any{"settings/automations"}, "active": true}).id
	for _, p := range r.others {
		for _, role := range []string{aShippedRoleID, memqlengine.BareShortId(made)} {
			person := memqlengine.BareShortId(p.user)
			r.add(t, personsRoleKind, auth.PersonsRoleRowID(person, role), map[string]any{"userId": person, "setId": role, "active": true})
		}
	}
	return made
}

const aShippedRoleID = "shipped-" + aShippedRole

// confirms puts the revision into a call about roles that somebody gets who looks first, and
// a role into one that invites somebody.
func (r *recordRules) confirms(t *testing.T, call string, args map[string]any) {
	t.Helper()
	word := func(name string) string {
		text, _ := args[name].(string)
		return memqlengine.BareShortId(text)
	}
	if strings.HasPrefix(call, "identity.personInvite") && args["roleIds"] == nil { // nobody is invited without a role
		args["roleIds"] = []any{r.subjects[0].rows[teamRoleKind]}
	}
	switch call {
	case "rbac.personRemove":
		if is, err := r.app.engine.CheckRemoval(t.Context(), r.owner.user, word("userId")); err == nil {
			args["revision"] = is.Revision
		}
	case "rbac.personBringBack": // about whoever is off the team; anybody else is on it
		removed, _, err := r.app.engine.PeopleOffTheTeam(t.Context())
		require.NoError(t, err)
		at := slices.IndexFunc(removed, func(one memqlengine.RemovedPerson) bool { return !one.BeingErased }) // the rows with every field filled are
		require.NotEqual(t, -1, at)
		args["userId"], args["revision"] = removed[at].ID, removed[at].Revision
	case "rbac.erasingGoOn":
		waits, err := r.app.engine.ErasingWaits(t.Context())
		require.NoError(t, err)
		args["since"] = waits.Since.Format(time.RFC3339Nano)
	case "rbac.peopleKeep":
		_, leaving, err := r.app.engine.PeopleOffTheTeam(t.Context())
		require.NoError(t, err)
		args["userIds"] = []any{leaving[0].ID}
	}
	if call == "rbac.personRolesSet" || call == "rbac.personPermissionsSet" {
		_, revision, err := r.app.engine.PersonsRoles(t.Context(), word("userId"))
		require.NoError(t, err)
		args["revision"] = revision
	}
	does := map[string]string{"rbac.roleSave": memqlengine.RoleSaved, "rbac.roleReset": memqlengine.RoleReset, "rbac.roleDelete": memqlengine.RoleDeleted}[call]
	if does == "" {
		return
	}
	change := memqlengine.RoleChange{Does: does, Role: word("roleId"), Replacement: word("replacementRoleId"), Name: word("name")}
	if list, _ := args["permissions"].([]any); does == memqlengine.RoleSaved {
		for _, permission := range list {
			change.Permissions = append(change.Permissions, fmt.Sprint(permission))
		}
	}
	if outcome, err := r.app.engine.CheckRoles(t.Context(), r.owner.user, change); err == nil {
		args["revision"] = outcome.Revision
	}
}

func TestACallAnswersWhomTheTableNamesWherePlacesDecide(t *testing.T) {
	r := newRecordRulesByPlace(t, theOwner, false)
	r.emailsInvitations(t)
	client := r.aClientsAccount(t, r.owner.user)
	theirs, ours := r.aGroup(t, client), r.aGroup(t, primaryAccount)
	outside, role := r.someone(t, "viewer"), r.someRoles(t)
	r.places(t, client, outside.user, auth.AccountMember, theirs)
	for _, p := range append(slices.Clone(r.others), r.owner, outside) {
		group, account := ours, primaryAccount
		if p == outside {
			group, account = theirs, client
		}
		r.subjects = append(r.subjects, &aSubject{rulePerson: p, rows: map[string]string{
			clientAccount: clientAccount + ":" + account, groupKind: group.id, teamRoleKind: role,
			invitationKind: r.add(t, invitationKind, "", map[string]any{"active": true, "kind": "user", "status": "pending", "inviteeRole": "viewer",
				"accountRole": "member", "accountId": account, "groupIds": []any{group.id}, "roleIds": []any{role}}).id,
		}})
	}
	_, err := r.db.ExecContext(t.Context(), `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates) VALUES (?, ?, ?, '', '{self}')`,
		attachmentKind, r.about(r.subjects[0], attachmentKind), aConflict)
	require.NoError(t, err)
	_, err = r.db.ExecContext(t.Context(), `INSERT INTO erasing_waits (since, why) VALUES (now(), 'A test.')`)
	require.NoError(t, err)
	leaving := r.others[1]
	r.change(t, leaving.user, map[string]any{"deletionScheduledAt": aTime})
	gone, goes := r.someone(t, "viewer"), r.someone(t, "viewer")
	r.change(t, gone.user, map[string]any{"active": false, "removedAt": aTime, "removedPlace": "member"})
	r.change(t, goes.user, map[string]any{"leavesAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	r.everybody(func(p *rulePerson) { p.everyRoute(t, "query currentUser()") })
	r.writesDown(t)
	r.takeStock(t)

	called, wrote := map[string]bool{}, map[string]bool{}
	for _, fn := range r.calls {
		for _, what := range namesOf(fn) {
			called[what] = true
		}
		if len(namesOf(fn)) == 0 {
			continue
		}
		t.Run(callName(fn), func(t *testing.T) {
			for _, p := range r.askers {
				putBack := func() {
					left := r.left(t)
					for _, one := range left {
						wrote[callName(fn)+" "+one.kind+", as the "+p.who()] = true
						if why := r.notLeftByPlace(p, callName(fn), one); why != "" {
							t.Errorf("%s, as the %s, left %s %s behind, and %s.\nBefore: %v\nNow, by %s: %v", callName(fn), p.who(), one.kind, one.id, why, one.was, one.by, one.is)
						}
					}
					r.putBack(t, left)
				}
				answered, last := map[string]bool{}, map[string]string{}
				for _, one := range r.callsOf(t, fn, p) {
					got := r.ask(t, p, one.statement)
					r.judge(t, p, one.what, fn, got, nil)
					no := saysNo(got.ruleAnswer)
					answered[one.what] = answered[one.what] || no == ""
					if no != "" {
						last[one.what] = one.statement + ": " + no
					} else if leftByPlace[callName(fn)] != nil {
						putBack()
					}
				}
				for _, what := range namesOf(fn) {
					assert.Equal(t, answeredByPlace.names(p, what), answered[what], "%s, as the %s, who was told last: %s", what, p.who(), last[what])
				}
				putBack()
			}
		})
	}
	for call, kinds := range leftByPlace {
		for _, p := range r.askers {
			some := slices.ContainsFunc(kinds, func(kind string) bool { return wrote[call+" "+kind+", as the "+p.who()] })
			assert.Equal(t, answeredByPlace.names(p, call), some, "%s, as the %s: it wrote", call, p.who())
		}
	}
	for _, line := range answeredByPlace {
		for _, what := range line.calls {
			assert.True(t, called[what], "a line is about %s, and there is no such call", what)
		}
	}
}

// notLeftByPlace says why a change is not one that this person makes with this call.
func (r *recordRules) notLeftByPlace(p *rulePerson, call string, one change) string {
	if ofTheTrail(one.kind) {
		if by, _ := one.is["actorUserId"].(string); one.was != nil || r.behind(by) != p.user {
			return "the trail says something else than who did it"
		}
		return ""
	}
	if !slices.Contains(leftByPlace[call], one.kind) {
		return "no line of leftByPlace says so"
	}
	if one.id != "" && one.inPlace { // whoever moves rows files every version of one, and changes nothing else of it
		if call != "accounts.accountRowsMove" || one.is == nil || len(differ(one.was, one.is, "accountId", "accountIds")) > 0 {
			return "a version that was there says something else now, or is gone"
		}
		return ""
	}
	if one.id != "" && r.behind(one.by) != p.user {
		return "it is written in another name"
	}
	if p.badge {
		return "nobody does that with a badge"
	}
	// A Manager decides about members, and about no Owner and no other Manager.
	whom := one.id
	switch one.kind {
	case sessionKind, "v1:rbac:tick", personsRoleKind:
		whom, _ = one.is["userId"].(string)
	case "session_account", "account_last_used":
		if r.behind(fmt.Sprint(one.is["user_id"])) != p.user {
			return "that is the account that somebody else acts in"
		}
		return ""
	case personKind:
	default:
		return ""
	}
	if whom = r.behind(whom); p.who() != theOwner && whom != p.user && fmt.Sprint(r.held[whom].at("role")) != "viewer" {
		return "that person is not a member"
	}
	return ""
}
