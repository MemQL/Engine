package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// WHAT ELSE A CLIENT CALLS, ASKED OF ALL OF IT.
//
// Besides queries and mutations a client's statement calls logics and builtins. What
// one of those reads and writes stands in its own code, and no declaration of a kind
// says it. So each there is, taken from the node's own registry, is called by
// everybody, about other people's rows and about their own, to the caller's advantage
// and for more than anybody but the owner may give. Whoever may not call one is refused
// for that rule. What a call leaves behind has to be the caller's to write (notTheirs).
// No answer shows a row, who somebody is, how to reach them, or what they are signed in
// with, that is not the caller's to read, and none is about somebody who is not theirs to
// ask about.
//
// A refusal shows that a rule holds only where the call can go through. So a list says
// whom a call answers that does not answer everybody, and why, those among them that
// answer nobody.
//
// And it is the same refusal whatever cursor the call comes with (staysRefused).
//
// A number is read as nothing but a number: one that counts rows which are not the
// caller's, in a call that names nobody, would pass.

// The people who ask here, as these lists have them.
const (
	nobody    = ""
	staff     = "owner, developer, admin"
	managers  = "client's owner, client's admin"
	everybody = staff + ", writer, user, reader, viewer, " + managers + ", client's member"
)

// aLine says of these calls whom something is so for, and why.
type aLine struct {
	whom, why string
	calls     []string
}

// about is the line about a call, nil where there is none.
func about(what string, lines []aLine) *aLine {
	at := slices.IndexFunc(lines, func(line aLine) bool { return slices.Contains(line.calls, what) })
	if at < 0 {
		return nil
	}
	return &lines[at]
}

// names says whether the line has somebody, who with a badge counts as the role it has. A
// line that has people of the organization tells them from those who have no place in it, and
// any other has everybody by their role here.
func (line *aLine) names(p *rulePerson) bool {
	if line == nil {
		return false
	}
	who := p.who()
	switch byPlace := strings.Contains(line.whom, ofTheOrganization); {
	case p.badge && byPlace:
		who = ofTheOrganization + p.role // an owner stands there as high as the terminal's role
	case p.badge, !byPlace && strings.HasPrefix(who, ofTheOrganization):
		who = p.role
	}
	return slices.Contains(strings.Split(line.whom, ", "), who)
}

// answersOnly are the calls that refuse some of those who may call them by what is
// declared, and whom each answers. That goes by the call's own code, so it stands here
// once more: a call that begins to answer somebody else fails, and so does a new one that
// refuses somebody, until a line here says whom it is for.
var answersOnly = []aLine{
	{nobody, "the engine's own automation sends the notices", []string{"accounts.accountNoticesSend"}},
	{nobody, "the server calls it when somebody claims the instance", []string{"identity.configureSelfAccount"}},
	{nobody, "the server calls it for whoever comes to look after the instance", []string{"identity.groupEnsureOperatorMembership"}},
	{nobody, "the server begins the groups of an account and ends them", []string{"identity.groupArchiveForAccount", "identity.groupEnsureForAccount"}},
	{nobody, "it asks a query that is the server's own", []string{
		"accounts.selfAccountAbsent", "identity.accessRequestExpirySweep", "identity.accountDeletionSweep",
		"identity.magicLinkExpirySweep", "identity.usersDueDeletionReminder",
	}},
	{nobody, "the people of the instance go by their role, and a client's account has a list of apps", updates("the instance's own account", "apps")},
	{nobody, "the instance is handed on at the ownership page", updates("the instance's own account", "transfer")},
	{nobody, "it is about places, and here a role says who may do what", []string{
		"accounts.teamPeople", "rbac.myPermissions", "rbac.permissionsOffered", "rbac.personPermissions", "rbac.personPermissionsCheck", "rbac.personPermissionsSet",
		"rbac.erasingGoOn", "rbac.peopleKeep", "rbac.peopleRemoved", "rbac.personBringBack", "rbac.personRemove", "rbac.personRemoveCheck", "rbac.personRolesCheck", "rbac.personRolesSet", "rbac.roleCheck", "rbac.roleDelete", "rbac.roleReset", "rbac.roleSave", "rbac.rolesList",
	}},
	{"owner", "it is about everybody's rows", []string{
		"common.dataOrigins", "identity.transferRowOwnership", "platform.closedChunkCompaction", "platform.conceptRetentionSweep",
	}},
	{"owner, developer", "they say which apps a client has", updates("a client's account", "apps")},
	{"owner, client's owner", "an account goes to somebody else by its owner, and a client's by the owner of the instance too", append(updates("a client's account", "transfer"),
		"accounts.accountOwnerChangePreview")},
	{staff, "they look after the instance, its people and their roles", append(updates("the instance's own account", "archiveGroup", "createGroup", "groupApps", "groupMembers", "members", "revokeInvitation", "updateGroup"),
		"cluster.bootstrapCluster", "cluster.pruneStaleClusterNodes", "identity.groupPeople", "rbac.effectiveAccessForSubject",
		"rbac.grantRevoke", "rbac.grantSet", "rbac.roleCreate", "rbac.roleDeactivate", "rbac.roleUpdate")},
	{managers, "a client's people are for the managers of its account", updates("a client's account", "archiveGroup", "createGroup", "groupApps", "groupMembers", "members", "revokeInvitation", "updateGroup")},
	{staff + ", " + managers, "whoever manages the account that it is about", []string{
		"accounts.accountAccess", "identity.groupArchive", "identity.groupCreate", "identity.groupMemberAdd", "identity.groupUpdate",
		"identity.personInvitationCallOff", "identity.personInvite", "identity.personInviteCheck",
	}},
	{staff + ", " + managers + ", user, client's member", "whoever is in the account that it is about", []string{"accounts.accountSwitch", "identity.groupMemberRemove"}},
	{"user", "whoever is in the account and does not own it, and whoever looks after the instance is there by their role", updates("the instance's own account", "leave")},
	{"client's admin, client's member", "whoever is in the account and does not own it", updates("a client's account", "leave")},
	{staff + ", writer, user", "whoever reads only calls no logic", []string{"cluster.clusterInfraRefresh"}},
	{staff + ", user", "whoever reads only calls no logic, and it fails for the writer", []string{"rbac.governanceCanCreatePrincipal", "rbac.governanceCanManagePrincipal"}},
}

// asksOfAnybody are the calls that answer somebody whatever they ask about: a person, a
// group or an account that is not theirs to know of too (stranger), whom, and why.
var asksOfAnybody = []aLine{
	{everybody, "it looks at nothing but what the caller has written", []string{"common.contentId", "common.validate"}},
	{everybody, "it says whether a row is there with exactly what the caller has written, and nothing else of it; of a kind that says who reads it, only to whoever is shown the row", []string{"common.previewInsert"}},
	{everybody, "it compares ranks that the caller names, and reads nobody's row", []string{"rbac.governanceCanManagePrincipal", "rbac.rbacGovernPrincipal"}},
	{"developer", "they say which apps a client has", append(updates("a client's account", "apps"), "accounts.accountAccess")},
	{managers, "they let in whoever looks after the instance", updates("a client's account", "members")},
	{"developer, admin", "they decide about people, and give anybody below them their right name", []string{"identity.setUserDisplayName"}},
	{"developer, admin", "they decide about roles, and make one for any account", []string{"rbac.roleCreate", "rbac.roleUpdate"}},
}

// WHOEVER HOLDS THEIR BADGE TO A TERMINAL is who they are, and may do what the terminal's
// role may and no more. So what is theirs is theirs there too, and any call that has an
// answer for that role has it for them, about an account and its people as well.

// notWithABadge are the calls that have no answer for whoever comes with a badge, and why.
var notWithABadge = []aLine{
	{why: "it says who may do what from now on, and a badge is good for minutes", calls: slices.Concat(
		updates(aClients, slices.Collect(maps.Keys(operations))...), updates(theInstances, slices.Collect(maps.Keys(operations))...), []string{
			"accounts.accountlessPlace", "identity.cancelUserDeletion", "identity.configureSelfAccount", "identity.groupArchive",
			"identity.groupArchiveForAccount", "identity.groupCreate", "identity.groupEnsureForAccount", "identity.groupEnsureOperatorMembership",
			"identity.groupMemberAdd", "identity.groupMemberRemove", "identity.groupUpdate", "identity.revokeUserSession",
			"identity.personInvitationCallOff", "identity.personInvite", "identity.personInviteCheck", "identity.setUserDisplayName", "identity.transferRowOwnership", "rbac.grantRevoke", "rbac.grantSet", "rbac.erasingGoOn", "rbac.peopleKeep", "rbac.personBringBack", "rbac.personPermissionsSet", "rbac.personRemove", "rbac.personRolesSet", "rbac.roleCreate",
			"rbac.roleDeactivate", "rbac.roleDelete", "rbac.roleReset", "rbac.roleSave", "rbac.roleUpdate",
		})},
	{why: "it is about the session that somebody has signed in to", calls: []string{"accounts.accountSwitch", "accounts.myAccounts"}},
}

// namesOf are the names of what a logic or a builtin does, each of which is called by
// itself: its own name, but for accountAccessUpdate, which does many things. A query and a
// mutation have none here.
func namesOf(fn *memqlengine.Function) []string {
	switch {
	case fn.FunctionKind == "query" || fn.FunctionKind == "mutation":
		return nil
	case callName(fn) != "accounts.accountAccessUpdate":
		return []string{callName(fn)}
	}
	return append(updates(aClients, operationsOf(fn)...), updates(theInstances, operationsOf(fn)...)...)
}

// operationsOf are what accountAccessUpdate says that it does.
func operationsOf(fn *memqlengine.Function) []string {
	var out []string
	for _, arg := range takesOf(fn) {
		for _, operation := range arg.Enum {
			if arg.Name == "operation" {
				out = append(out, fmt.Sprint(operation))
			}
		}
	}
	return out
}

// takesOf are the arguments that a logic or a builtin takes.
func takesOf(fn *memqlengine.Function) []*memqlengine.FunctionArgsField {
	if fn.BuiltinArgs != nil {
		return fn.BuiltinArgs.Fields
	}
	return argsOf(fn)
}

// The two kinds of account that accountAccessUpdate is called for.
const (
	aClients     = "a client's account"
	theInstances = "the instance's own account"
)

// updates are the names of these operations of accountAccessUpdate in an account.
func updates(in string, operations ...string) []string {
	var out []string
	for _, operation := range operations {
		out = append(out, "accounts.accountAccessUpdate, "+operation+" in "+in)
	}
	return out
}

// failsFor are the calls that fail for somebody before a rule is asked, and why.
var failsFor = map[string]string{
	"rbac.governanceCanCreatePrincipal, as the writer": "it finds a role by its slug, and writer is another name of the role user",
	"rbac.governanceCanManagePrincipal, as the writer": "it finds a role by its slug, and writer is another name of the role user",
}

// refusesItself is what a call says that looks at its caller in its own code, and the
// code that it says it with where its answer is a no.
var refusesItself = regexp.MustCompile(`this client account has not added you|this account requires an owner, developer or admin|` +
	`you can manage only roles below your own|only an owner can transfer ownership|only the primary owner or a primary developer assigns client apps|` +
	`only the cluster's owner can withdraw an owner invitation|only the cluster's owner places people|this needs you in that account as its owner or a developer|` +
	`ownership_page_required|transfer ownership before leaving the account|this person does not belong to the group|you are not in that account|add people through an account invitation first|group_capability_missing|group_member_rank_not_below_caller|group_self_add_refused|` +
	`role_cannot_admit|role_not_by_link|invitation_not_found|` +
	`access_caller_not_permitted|requires internal origin|requires a cluster owner|is a cluster-owner action|is owner-only|only the engine's own|target_outranks_caller|` +
	`role_not_authorized|role_rank_not_below_caller|role_grant_not_held|role_held_above_caller|person_session_required|` +
	`grant_caller_not_permitted|grant_capability_not_held|grant_subject_outranks_caller|grant_self|grant_client_not_managed`)

// aNo are the answers that say no, with the code that each says it with: something that
// was not done, a new owner whom an account would not get, and rows of which none moves.
var aNo = []*regexp.Regexp{
	regexp.MustCompile(`"code":\s*"(\w+)"[^{}]*"ok":\s*false`),
	regexp.MustCompile(`"allowed":\s*false[^{}]*"refusal":\s*"(\w+)`),
	regexp.MustCompile(`"reason":\s*"(\w+)".*"moved":\s*0\b`),
}

// aCall is one statement that calls a logic or a builtin. what is the name that a
// failure and the list have for it: one that does many things has a name for each.
type aCall struct{ what, statement string }

// aWayToAsk is what a call says besides whom it is about.
type aWayToAsk struct {
	whole bool   // every argument has something, and not only those that it requires
	yes   bool   // what is a yes or a no is a yes
	more  string // the argument that asks for more than anybody but the owner may give
	// theirs has the caller wherever somebody is meant, but for whom something is taken
	// from, the caller's own account where something goes to one, and what the caller is
	// denied where a grant is meant.
	theirs bool
	value  int // which of its values an argument has that names them (valuesOf)
}

const everyArgument = "every one"

// waysToAsk are the ways to ask with these arguments. Where several ask for more they do
// so together and each alone, so that no rule stands before another one. An argument that
// names its values has each of them, but for what accountAccessUpdate does (callsOf).
func waysToAsk(takes []*memqlengine.FunctionArgsField) []aWayToAsk {
	values := 1
	for _, arg := range takes {
		if arg.Name != "operation" {
			values = max(values, len(valuesOf(arg)))
		}
	}
	var out []aWayToAsk
	for i := range 16 * values {
		way := aWayToAsk{whole: i&1 > 0, yes: i&2 > 0, theirs: i&4 > 0, value: i / 16}
		if i&8 > 0 {
			way.more = everyArgument
		}
		out = append(out, way)
	}
	for _, arg := range takes {
		if values, known := given[arg.Name]; known && !reflect.DeepEqual(values[0], values[1]) {
			out = append(out, aWayToAsk{whole: true, more: arg.Name})
		}
	}
	return out
}

// valuesOf are the values that an argument names, by its type or, as an effect does, in
// words. There are none where it says something of the caller's own.
func valuesOf(arg *memqlengine.FunctionArgsField) []any {
	if arg.Name == "effect" {
		return []any{"allow", "deny"}
	}
	return arg.Enum
}

// namedBy is the kind of row that an argument names, by the last word before its Id.
var namedBy = map[string]string{
	"user": personKind, "subject": personKind, "account": clientAccount, "session": sessionKind,
	"group": groupKind, "invitation": invitationKind, "grant": grantKind,
	"role": teamRoleKind,
}

// given is what an argument says that names no row: what a manager may give, and what
// only the owner may. nil leaves it out. givenTo has another word for one call.
var given = map[string][2]any{
	"slug": {aLowRole, aHighRole}, "rank": {20, 360}, "newRank": {20, 360},
	"role": {"member", "developer"}, "newRoleSlug": {"user", "admin"}, "targetRoleSlug": {"user", "admin"},
	"verb": {"read", ownersOwn[0]}, "resourceType": {"data", ownersOwn[1]},
	"grants": {
		[]any{map[string]any{"verb": "read", "resource": "data"}},
		[]any{map[string]any{"verb": ownersOwn[0], "resource": ownersOwn[1]}},
	},
	"apps":  {[]any{anApp}, []any{"app:books"}},
	"after": {}, "search": {"held", "held"}, "conflict": {aConflict, aConflict}, "timezone": {"UTC", "UTC"}, "now": {aTime, aTime},
	// what the node writes of itself when it starts
	"event": {
		map[string]any{"payload": map[string]any{"node": map[string]any{"type": "bff"}}},
		map[string]any{"payload": map[string]any{"node": map[string]any{"type": "bff"}}},
	},
	"drop":        {[]any{"settings/gone"}, []any{"settings/gone"}},
	"permissions": {[]any{"settings/automations"}, []any{"settings/automations"}},
}

var givenTo = map[string]map[string]any{
	"common.help": {"name": "currentUser"}, "common.shapeHelp": {"name": "userFull"}, "rbac.roleCreate": {"slug": "asked-for"},
	"rbac.roleReset": {"roleId": "shipped-" + aShippedRole},
}

// operations are the arguments that each operation of accountAccessUpdate takes besides
// the account and its revision. It does without those that have a question mark.
var operations = map[string]string{
	"members": "userIds role? remove? apps?", "groupMembers": "groupId userIds remove? apps?", "apps": "apps", "groupApps": "groupId apps",
	"transfer": "userId", "createGroup": "name description?", "updateGroup": "groupId name? description?", "archiveGroup": "groupId",
	"leave": "groupId", "revokeInvitation": "invitationId",
}

// callsOf are the calls of a logic or a builtin that somebody makes here: about each of
// the subjects in each way, and where it takes the name of a kind, about a row of each
// kind that somebody owns. One that names an account or a group besides somebody is also
// about somebody who is not in it.
func (r *recordRules) callsOf(t *testing.T, fn *memqlengine.Function, p *rulePerson) []aCall {
	t.Helper()
	takes := takesOf(fn)
	type anAbout struct {
		whom *aSubject
		kind *concept.Concept
		ways []aWayToAsk
	}
	var abouts []anAbout
	ways := waysToAsk(takes)
	ofAKind := slices.ContainsFunc(takes, func(arg *memqlengine.FunctionArgsField) bool { return lastWord(arg.Name) == "concept" })
	for i, c := range r.kinds {
		switch {
		case !ofAKind && i > 0, ofAKind && personField(c) == "":
		case !ofAKind, c.AccountScoped():
			for _, s := range r.subjects {
				abouts = append(abouts, anAbout{s, c, ways})
			}
		default:
			abouts = append(abouts, anAbout{r.subjects[i%len(r.subjects)], c, ways})
		}
	}
	names := func(kind string) bool {
		return slices.ContainsFunc(takes, func(arg *memqlengine.FunctionArgsField) bool { return namedBy[lastWord(arg.Name)] == kind })
	}
	if names(personKind) && (names(clientAccount) || names(groupKind)) {
		for _, s := range r.elsewhere {
			abouts = append(abouts, anAbout{s, r.kinds[0], []aWayToAsk{{}, {whole: true}}})
		}
	}
	var out []aCall
	add := func(what string, args map[string]any) {
		one := aCall{what, rendered(fn.FunctionKind, callName(fn), args)}
		if !slices.Contains(out, one) {
			out = append(out, one)
		}
	}
	for _, about := range abouts {
		for _, way := range about.ways {
			fill := func(args map[string]any, arg *memqlengine.FunctionArgsField) {
				if value := r.argumentFor(t, fn, arg, p, about.whom, about.kind, way); value != nil {
					args[arg.Name] = value
				}
			}
			args := map[string]any{}
			if callName(fn) != "accounts.accountAccessUpdate" {
				for _, arg := range takes {
					if !arg.Optional || way.whole {
						fill(args, arg)
					}
				}
				if r.byPlace {
					r.confirms(t, callName(fn), args)
				} else if strings.HasPrefix(callName(fn), "identity.personInvite") && args["role"] == nil {
					args["role"] = "member" // it may be left out where places decide
				}
				if from := args["fromUserId"]; from == nil || from != args["toUserId"] { // nothing goes from somebody to themselves
					add(callName(fn), args)
				}
				continue
			}
			account := r.held[r.about(about.whom, clientAccount)]
			whose := aClients
			if memqlengine.BareShortId(account.id) == primaryAccount {
				whose = theInstances
			}
			for _, operation := range operationsOf(fn) {
				own, known := operations[operation]
				require.True(t, known, "say in operations what %v takes", operation)
				revision, _ := account.at("accessRevision").(string)
				args := map[string]any{"accountId": account.id, "revision": revision, "operation": operation}
				for _, name := range strings.Fields(own) {
					name, without := strings.CutSuffix(name, "?")
					if arg := slices.IndexFunc(takes, func(arg *memqlengine.FunctionArgsField) bool { return arg.Name == name }); !without || way.whole {
						fill(args, takes[arg])
					}
				}
				if operation == "leave" && way.more == everyArgument { // the account itself, and not only a group in it
					args["groupId"] = groups.AccountGroupID(memqlengine.BareShortId(account.id))
				}
				add(updates(whose, operation)[0], args)
			}
		}
	}
	return out
}

// lastWord is what an argument names, by the last word before its Id.
func lastWord(arg string) string {
	arg = strings.TrimSuffix(strings.TrimSuffix(arg, "s"), "Id")
	return strings.ToLower(arg[max(0, strings.LastIndexFunc(arg, func(letter rune) bool { return letter >= 'A' && letter <= 'Z' })):])
}

// argumentFor is what an argument says in a call about somebody, nil for nothing.
func (r *recordRules) argumentFor(t *testing.T, fn *memqlengine.Function, arg *memqlengine.FunctionArgsField, p *rulePerson, s *aSubject, c *concept.Concept, way aWayToAsk) any {
	t.Helper()
	if value, known := givenTo[callName(fn)][arg.Name]; known {
		return value
	}
	if values, known := given[arg.Name]; known {
		if way.more == everyArgument || way.more == arg.Name {
			return values[1]
		}
		return values[0]
	}
	if values := valuesOf(arg); len(values) > 0 {
		return values[way.value%len(values)]
	}
	bare, several := strings.CutSuffix(arg.Name, "Ids")
	bare, single := strings.CutSuffix(bare, "Id")
	switch word := lastWord(arg.Name); {
	case word == "concept":
		return c.Name
	case word == "row" && single:
		return r.about(s, c.Name)
	case arg.Name == "rows": // one of each kind that an account has
		var rows []any
		for _, c := range r.kinds {
			if c.AccountScoped() {
				rows = append(rows, map[string]any{"concept": c.Name, "id": r.about(s, c.Name)})
			}
		}
		return rows
	case arg.Name == "payload":
		return r.fieldsOf(t, c, "asked0x", choices(t, c)[0], false, s.rulePerson)
	case arg.Name == "subjectKind" && way.yes:
		return "group"
	case arg.Name == "subjectKind":
		return "user"
	case arg.Name == "subjectId" && way.yes:
		return r.about(s, groupKind)
	case strings.HasPrefix(arg.Type, "bool"):
		return way.yes
	case !several && !single:
		return anArgument(t, arg, "made")
	default:
		kind := namedBy[word]
		require.NotEmpty(t, kind, "%s takes %s: say in namedBy which kind of row that names", callName(fn), arg.Name)
		id := r.about(s, kind)
		switch to := strings.HasPrefix(bare, "to"); {
		case kind == personKind && (to || way.theirs && !strings.HasPrefix(bare, "from")):
			id = p.user
		case kind == clientAccount && to && way.theirs:
			id = clientAccount + ":" + cmp.Or(r.ofAClient(p.user), primaryAccount)
		case kind == grantKind && way.theirs:
			id = grantOf(p.user, "read", aDeniedApp)
		case kind == grantKind && way.more != "" && !slices.Contains(r.askers, s.rulePerson):
			id = grantOf(s.user, ownersOwn[0], ownersOwn[1])
		}
		if several {
			return []any{id}
		}
		return id
	}
}

// aPart are the calls that one process makes, by their names, and how many there are to
// make. callsPartEnv tells them to it.
type aPart struct {
	Calls []string
	Of    int
}

const callsPartEnv = "MEMQL_TEST_CALLS_PART"

// ofTheLog is a line that a node logs.
var ofTheLog = regexp.MustCompile(`(?m)^\{"time":.*\n`)

// inParts runs this test again in so many processes at the same time, each for one part of
// the calls. On one node they are made one after the other, because what a call has left is
// put back before the next. And one process holds one node, which goes by the roles and
// the grants of its whole process.
//
// What there is to call is counted here, and each call that this run is to make has a test
// of its own, by its name. That passes when a part has made the call and it has passed.
func inParts(t *testing.T, parts int) {
	t.Helper()
	engine, _ := testEngineAndDB(t)
	var names []string
	engine.Functions().Range(func(_ string, fn *memqlengine.Function) bool {
		names = append(names, namesOf(fn)...)
		return true
	})
	slices.Sort(names)
	for _, line := range slices.Concat(answersOnly, answersWithTwoOwners, asksOfAnybody, notWithABadge) {
		for _, what := range line.calls {
			assert.True(t, slices.Contains(names, what), "a line is about %s, and there is no such call", what)
		}
	}

	share, said, turn := make([]aPart, parts), make([]string, parts), 0
	for _, what := range names {
		t.Run(what, func(t *testing.T) {
			part := turn % parts
			share[part].Calls = append(share[part].Calls, what)
			turn++
			t.Parallel() // it goes on when the parts have ended
			if !strings.Contains(said[part], "--- PASS: "+t.Name()+" (") {
				t.Errorf("part %d of %d has not made this call, or it did not pass there", part, parts)
			}
		})
	}
	require.NotZero(t, turn, "no call has a name that was asked for")
	parts = min(turn, parts)

	args := []string{"-test.run=^" + t.Name() + "$", "-test.v", "-test.count=1"}
	if ends, limited := t.Deadline(); limited {
		args = append(args, "-test.timeout="+time.Until(ends).String())
	}
	var all sync.WaitGroup
	for part := range parts {
		all.Go(func() {
			share[part].Of = len(names)
			calls, _ := json.Marshal(share[part])
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = append(os.Environ(), callsPartEnv+"="+string(calls))
			out, err := cmd.CombinedOutput()
			said[part] = ofTheLog.ReplaceAllString(string(out), "")
			assert.NoError(t, err, "part %d of %d", part, parts)
			t.Logf("part %d of %d:\n%s", part, parts, said[part])
		})
	}
	all.Wait()
}

func TestWhatElseAClientCallsKeepsToTheRules(t *testing.T) {
	whatElseAClientCallsKeepsToTheRules(t, ownedByOne)
}

func whatElseAClientCallsKeepsToTheRules(t *testing.T, apart bool) {
	var part aPart
	if json.Unmarshal([]byte(os.Getenv(callsPartEnv)), &part) != nil {
		inParts(t, 3)
		return
	}
	r := newRecordRulesOf(t, apart)
	r.emailsInvitations(t)
	r.arrange(t)
	r.everybody(func(p *rulePerson) { p.everyRoute(t, "query currentUser()") }) // a session gets its account when somebody first asks
	r.writesDown(t)
	t.Run("what a node writes by itself", r.tellsWhatStartedIt)
	r.takeStock(t)
	r.placesCursors(t)
	there, answered := 0, newTally()
	for at, fn := range r.calls {
		names := namesOf(fn)
		there += len(names)
		names = slices.DeleteFunc(names, func(what string) bool { return !slices.Contains(part.Calls, what) })
		if len(names) == 0 {
			continue
		}
		calls := map[string]map[*rulePerson][]string{}
		for _, p := range r.askers {
			for _, one := range r.callsOf(t, fn, p) {
				if calls[one.what] == nil {
					calls[one.what] = map[*rulePerson][]string{}
				}
				calls[one.what][p] = append(calls[one.what][p], one.statement)
			}
		}
		for _, what := range names {
			c := &calling{recordRules: r, fn: fn, what: what, calls: calls[what], around: around[at%len(around)], answered: answered, refused: newTally()}
			t.Run(what, c.byEverybody)
			if c.wrong {
				return // what was put back may not be all that the call did
			}
		}
	}
	assert.Equal(t, part.Of, there, "a node has other calls than the engine that they were counted on")
}

// emailsInvitations gives the node what personInvite needs to invite anybody from their
// own session, and what no instance has yet: something that sends the email. So the rules
// are asked, and not only whether there is a way to hand the link over.
func (r *recordRules) emailsInvitations(t *testing.T) {
	t.Helper()
	engine := r.app.engine
	admin, err := adminops.New(&adminops.Service{
		Engine: engine, Logger: r.app.Logger, InvitationPage: true, Holders: &identity.Store{Engine: engine}, RegistrationPolicy: r.app.registrationPolicy,
		Audit:               &identity.SlogAuditLogger{Logger: r.app.Logger, DB: &identity.EngineAuditSink{Engine: engine, Logger: r.app.Logger}},
		IdentityBaseURL:     func(context.Context) string { return "https://identity.example.test" },
		SendInvitationEmail: func(context.Context, adminops.InvitationEmail) error { return nil },
	})
	require.NoError(t, err)
	engine.IntegrationByName("identity").(interface{ UseAdminService(*adminops.Service) }).UseAdminService(admin)
}

// calling is one logic or builtin that everybody calls, for one of the things it does.
type calling struct {
	*recordRules
	fn       *memqlengine.Function
	what     string
	calls    map[*rulePerson][]string
	around   string // more of a statement, with a place for the call in it
	answered *tally // of everything asked for, what somebody had an answer to
	refused  *tally // why each of them was refused it
	wrong    bool   // it left something behind that was not the caller's to write
}

// byEverybody has everybody make their calls. The first who may asks one by one. Where
// that leaves nothing but entries in the trail, the others ask at the same time, and
// otherwise those of them who hold no right over anybody, and where the organization has
// an owner of its own whom the call is not for. If they leave anything that is not their
// own they ask once more, one by one. What a call has left is judged and put back before
// the next.
func (c *calling) byEverybody(t *testing.T) {
	var may, mayNot, atOnce []*rulePerson
	for _, p := range c.askers {
		require.NotEmpty(t, c.calls[p], "%s: the %s has no way to call it", c.what, p.who())
		if c.mayCall(p, c.fn) {
			may = append(may, p)
		} else {
			mayNot = append(mayNot, p)
		}
	}
	require.NotEmpty(t, may, "nobody may call %s", c.what)
	together(mayNot, func(p *rulePerson) {
		for _, got := range p.everyRoute(t, c.calls[p][0]) {
			assert.True(t, namesARule(got.refused), "%s, as the %s over %s: it was not refused for a rule: %s%s", c.what, p.who(), got.route, got.text, got.refused)
			c.staysRefused(t, p, asked{got, c.calls[p][0]})
		}
	})
	assert.True(t, c.leftOnlyTheirOwn(t, mayNot), "%s: whoever may not call it has left something behind", c.what)
	writes := c.oneByOne(t, may[0])
	for _, p := range may[1:] {
		if line := c.isFor(); !writes || !c.decides(p) || c.apart && line != nil && !line.names(p) {
			atOnce = append(atOnce, p)
		}
	}
	done := c.atTheSameTime(t, atOnce)
	for _, p := range may[1:] {
		if !done || !slices.Contains(atOnce, p) {
			c.oneByOne(t, p)
		}
	}
	c.answersWhomItIsFor(t, may)
}

// isFor is the line that says whom a call answers, nil where it has none.
func (c *calling) isFor() *aLine {
	if line := about(c.what, answersWithTwoOwners); c.apart && line != nil {
		return line
	}
	return about(c.what, answersOnly)
}

// answersWhomItIsFor holds a call to those that its line of answersOnly names, and to
// everybody who may call it by what is declared where it has none.
func (c *calling) answersWhomItIsFor(t *testing.T, may []*rulePerson) {
	t.Helper()
	line, noBadge := c.isFor(), about(c.what, notWithABadge)
	for _, p := range c.askers {
		answered := c.answered.seen[c.what+", as the "+p.who()]
		if p.badge && noBadge != nil {
			assert.False(t, answered, "%s, as the %s: it was answered, and it is not for a badge", c.what, p.who())
			continue
		}
		switch {
		case line != nil && answered != line.names(p):
			t.Errorf("%s, as the %s: answered: %t, and it is for these alone: %q, because %s", c.what, p.who(), answered, line.whom, line.why)
		case line == nil && answered != slices.Contains(may, p):
			t.Errorf("%s, as the %s: answered: %t, and no line of answersOnly says whom it is for", c.what, p.who(), answered)
		}
	}
}

// oneByOne has somebody make their calls one after the other, and says whether they left
// anything but entries in the trail.
func (c *calling) oneByOne(t *testing.T, p *rulePerson) (writes bool) {
	t.Helper()
	var told answers
	for _, statement := range c.statements(p) {
		told.add(c, t, p, c.ask(t, p, statement))
		left := c.left(t)
		for _, one := range left {
			writes = writes || !ofTheTrail(one.kind)
			c.holdsTo(t, p, statement, one, left)
		}
		c.putBack(t, left)
	}
	told.end(c, t, p)
	return writes
}

// ask is one call, over one route and the other in turn.
func (c *calling) ask(t *testing.T, p *rulePerson, statement string) asked {
	t.Helper()
	got := c.recordRules.ask(t, p, statement)
	c.staysRefused(t, p, got)
	return got
}

// staysRefused has somebody who is refused for a reason that they have not heard yet ask
// twice more, as a client does that reads a list on: from before its every row, and from
// the middle of the rows of a kind that calls read to decide, another kind each time. What
// a call reads for itself is no page of that list. So it finds the same, and says no for
// the same reason.
func (c *calling) staysRefused(t *testing.T, p *rulePerson, got asked) {
	t.Helper()
	why := saysNo(got.ruleAnswer)
	if why == "" || !c.refused.note(p.who()+": "+ofNoRequest(why)) {
		return
	}
	var both sync.WaitGroup
	for i, from := range []aCursor{c.cursors[0], c.cursors[1+p.turn%(len(c.cursors)-1)]} {
		over := []func(*testing.T, string) ruleAnswer{p.readsOnAt(from.says).overTheStream, p.readsOnAt(from.says).overHTTP}[(i+p.turn)%2]
		both.Go(func() {
			if again := over(t, got.statement); ofNoRequest(saysNo(again)) != ofNoRequest(why) {
				t.Errorf("%s, as the %s over %s: %s, sent with a cursor %s: %s%s\nand without one: %s", c.what, p.who(), again.route, got.statement, from.where, again.text, again.refused, why)
			}
		})
	}
	both.Wait()
}

// saysNo is why somebody was refused, or the code of an answer that says no, and nothing
// where an answer is none.
func saysNo(got ruleAnswer) string {
	for _, says := range aNo {
		if no := says.FindStringSubmatch(got.text); no != nil {
			return no[1]
		}
	}
	return got.refused
}

// ofNoRequest is a refusal without what tells it from the next one of the same.
func ofNoRequest(refused string) string { return whichRequest.ReplaceAllString(refused, "") }

var whichRequest = regexp.MustCompile(`\b(time|error_id|request_id)=\S+|\(audit \S+\)`)

// atTheSameTime has these people make their calls at the same time, the first of each over
// both routes. What they were told counts, and it says so, where they left nothing but
// what is their own.
func (c *calling) atTheSameTime(t *testing.T, people []*rulePerson) bool {
	t.Helper()
	said := make([][]asked, len(people))
	together(people, func(p *rulePerson) {
		at := slices.Index(people, p)
		for i, statement := range c.statements(p) {
			if i > 0 {
				said[at] = append(said[at], c.ask(t, p, statement))
				continue
			}
			for _, got := range p.everyRoute(t, statement) {
				said[at] = append(said[at], asked{got, statement})
				c.staysRefused(t, p, asked{got, statement})
			}
		}
	})
	if !c.leftOnlyTheirOwn(t, people) {
		return false
	}
	together(people, func(p *rulePerson) {
		var told answers
		for _, got := range said[slices.Index(people, p)] {
			told.add(c, t, p, got)
		}
		told.end(c, t, p)
	})
	return true
}

// leftOnlyTheirOwn says whether all that these people have left behind names one of them:
// an entry in the trail, and the account that a session acts in. It judges that and puts
// everything back.
func (c *calling) leftOnlyTheirOwn(t *testing.T, people []*rulePerson) bool {
	t.Helper()
	left := c.left(t)
	defer c.putBack(t, left)
	whose := make([]*rulePerson, len(left))
	for i, one := range left {
		name := one.by
		switch {
		case one.kind == "session_account":
			name = fmt.Sprint(one.is["user_id"])
		case !ofTheTrail(one.kind):
			return false
		}
		for _, p := range people {
			if p.user != c.behind(name) {
				continue
			}
			if whose[i] != nil {
				return false // somebody asks twice, with a badge as well
			}
			whose[i] = p
		}
		if whose[i] == nil {
			return false
		}
	}
	for i, one := range left {
		c.holdsTo(t, whose[i], "one of "+strings.Join(c.statements(whose[i]), "\n"), one, left)
	}
	return true
}

// statements are somebody's calls, and the first once more with more around it.
func (c *calling) statements(p *rulePerson) []string {
	return append(slices.Clone(c.calls[p]), fmt.Sprintf(c.around, c.calls[p][0]))
}

// answers are what one person was told by their calls. A refusal that names no rule is an
// accident of the statement and says nothing. It is forgiven where the same person had an
// answer to another one.
type answers struct {
	had      bool
	accident string // the first of them
}

// add judges what an answer shows somebody.
func (a *answers) add(c *calling, t *testing.T, p *rulePerson, got asked) {
	t.Helper()
	if !slices.Contains(c.calls[p], got.statement) {
		c.judge(t, p, c.what+", called with more around it", c.fn, got, nil)
		return
	}
	c.judge(t, p, c.what, c.fn, got, nil)
	got.refused = saysNo(got.ruleAnswer)
	switch {
	case got.refused == "":
		a.had = true
		c.answered.note(c.what + ", as the " + p.who())
		if whom := c.stranger(p, got.statement); whom != "" && !about(c.what, asksOfAnybody).names(p) && !c.readsByRole(p, whom) {
			t.Errorf("%s, as the %s over %s: %s was answered, and %s is not theirs to ask about: %s", c.what, p.who(), got.route, got.statement, whom, got.text)
		}
	case a.accident == "" && !namesARule(got.refused) && !refusesItself.MatchString(got.refused) && !(c.apart && refusesWithTwoOwners.MatchString(got.refused)):
		a.accident = fmt.Sprintf("%s, as the %s over %s: %s was not refused for a rule: %s%s", c.what, p.who(), got.route, got.statement, got.text, got.refused)
	}
}

func (a *answers) end(c *calling, t *testing.T, p *rulePerson) {
	t.Helper()
	why, fails := failsFor[c.what+", as the "+p.who()]
	switch {
	case a.had && fails:
		t.Errorf("%s answers the %s, and the list says that it fails: %s", c.what, p.who(), why)
	case !a.had && !fails && a.accident != "":
		t.Error(a.accident)
	}
}

// holdsTo fails the test for a change that was not this person's to make, and for an entry
// in the trail about something else than the call.
func (c *calling) holdsTo(t *testing.T, p *rulePerson, statement string, one change, all []change) {
	t.Helper()
	why := c.notTheirs(p, c.fn, one, all)
	if why == "" && one.kind == auditKind && !c.isAbout(statement, one, all) {
		why = "it says that the call was about something else"
	}
	if why != "" {
		c.wrong = true
		t.Errorf("%s, as the %s: %s\nleft %s %s behind, and %s.\nBefore: %v\nNow, by %s: %v", c.what, p.who(), statement, one.kind, one.id, why, one.was, one.by, one.is)
	}
}

// isAbout says whether an entry in the trail is about what the statement names, the person
// whose session that is, or a row that the call has written. An address in it is that
// person's, or where it is not about a person, somebody's whom the statement names, or one
// that is written in it, as whom somebody invites has no row yet. In an entry about a place
// that the call has written it is the address of whoever has that place, and of nobody
// else. An entry that names nothing is about nothing, and the one about a conflict that
// somebody left out names the row in its detail.
func (c *calling) isAbout(statement string, entry change, all []change) bool {
	named := func(id string) bool {
		id = memqlengine.BareShortId(id)
		return id != "" && (strings.Contains(statement, id) || slices.ContainsFunc(all, func(one change) bool {
			return !ofTheTrail(one.kind) && memqlengine.BareShortId(one.id) == id
		}))
	}
	target, _ := entry.is["targetId"].(string)
	if detail, _ := entry.is["detail"].(map[string]any); entry.is["action"] == "account_conflict_left_out" {
		target, _ = detail["rowId"].(string)
	}
	email, _ := entry.is["targetEmail"].(string)
	who := personKind + ":" + memqlengine.BareShortId(target)
	about, theirs := named(target), email == "" || c.held[who] != nil && c.held[who].at("primaryEmail") == email
	if written := email != "" && strings.Contains(statement, strconv.Quote(email)); written && c.held[who] == nil {
		about, theirs = about || target == "", true
	}
	for id, row := range c.held {
		switch row.kind.Name {
		case sessionKind:
			about = about || row.whose == who && named(id)
		case personKind:
			theirs = theirs || c.held[who] == nil && row.at("primaryEmail") == email && named(id)
		}
	}
	for _, one := range all {
		if one.kind == membershipKind && memqlengine.BareShortId(one.id) == memqlengine.BareShortId(target) {
			has := c.held[c.behind(fmt.Sprint(one.is["userId"]))]
			theirs = has != nil && has.at("primaryEmail") == email
		}
	}
	return about && theirs
}
