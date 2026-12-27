package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// WHAT A CALL MAY LEAVE BEHIND.
//
// What a logic or a builtin writes it writes as the server, by a rule that stands in its
// own code. So the rules are here once more, by what they are for: nobody raises
// themselves, nobody changes somebody who stands at their own height or above, nobody
// takes over an account or the instance, and the trail says who did what. A kind that
// none of them names is written by no call, and one that begins to write it fails until
// somebody says here who may.

const (
	auditKind    = "v1:identity:auditEvent"
	activityKind = "v1:identity:authActivity"
)

// mayChange are the fields of a row that calls change, for each kind of which they change
// a row that is there. Who may, the rules below say. Everything else of it stays as it
// was, whoever calls: what signs in with a session and until when, how a person may sign
// in, whom an invitation is for and what it makes them, and whether a domain is proven to
// be an account's. So a call that begins to change more fails until somebody says so here,
// with a rule for whose that is.
var mayChange = map[string][]string{
	personKind:     {"displayName", "role", "revocationEpoch", "deletionScheduledAt"},
	sessionKind:    {"revokedAt", "revokedReason"},
	invitationKind: {"accountId", "active", "status", "respondedAt"},
	clientAccount:  {"accessRevision", "ownerUserId", "allowedApps"},
	groupKind:      {"name", "description", "status", "archivedAt", "allowedApps"},
	membershipKind: {"accountId", "status", "origin", "organizationRole", "allowedApps", "addedBy", "clientApprovedBy", "removedAt", "removedBy"},
	roleKind:       {"name", "description", "rank", "accountId", "active"},
	rightKind:      {"active"},
	grantKind:      {"active", "effect", "grantedBy"},
}

// ofTheTrail says whether a kind records what somebody did.
func ofTheTrail(kind string) bool { return kind == auditKind || kind == activityKind }

// notTheirs says why a change is not this person's to make with this call, and nothing
// where it is. all is everything that the call has left behind.
func (r *recordRules) notTheirs(p *rulePerson, fn *memqlengine.Function, one change, all []change) string {
	name, was, is := callName(fn), one.was, one.is
	text := func(row map[string]any, field string) string {
		said, _ := row[field].(string)
		return said
	}
	person := func(row map[string]any, field string) string { return r.behind(text(row, field)) }
	switch _, isAbout := mayChange[one.kind]; {
	case p.badge && isAbout: // each of those kinds says who may do what
		return "nobody changes that with a badge"
	case one.id == "":
		return r.notTheirsBeside(p, one, all)
	case one.inPlace:
		// Whoever files rows under accounts files each version of a row.
		if name != "accounts.accountRowsMove" || is == nil || len(differ(was, is, "accountId", "accountIds")) > 0 {
			return "a version that was there says something else now, or is gone"
		}
		if !r.filesIn(p, text(was, "accountId")) || !r.filesIn(p, text(is, "accountId")) {
			return "the rows of that account are not theirs to move"
		}
		return ""
	case r.behind(one.by) != p.user && !strings.HasPrefix(one.by, "system:"):
		return "it is written in the name of " + one.by
	}
	if fields, known := mayChange[one.kind]; known && was != nil {
		if more := differ(was, is, fields...); len(more) > 0 {
			return "no call changes its " + strings.Join(more, ", ")
		}
	}
	for _, by := range []string{"addedBy", "clientApprovedBy", "removedBy", "grantedBy"} {
		if says := text(is, by); says != "" && says != text(was, by) && r.behind(says) != p.user {
			return "its " + by + " says that somebody else did it"
		}
	}
	switch one.kind {
	case auditKind, activityKind:
		who := r.held[p.user]
		switch {
		case was != nil:
			return "what somebody did is written once"
		case person(is, "actorUserId") != p.user:
			return "it says that somebody else did it"
		case one.kind == activityKind && memqlengine.BareShortId(text(is, "sessionId")) != p.sid:
			return "it says that they did it in another session"
		case one.kind == activityKind && is["actorEmail"] == "" && is["actorRole"] == "":
			return "" // the line about a session that goes to another account leaves them out
		case is["actorEmail"] != who.at("primaryEmail") || is["actorRole"] != who.at("role"):
			return "it has an address or a role that is not theirs"
		}
		return ""

	case personKind:
		switch {
		case was == nil:
			return "people are not made this way"
		case aNumber(is["revocationEpoch"]) < aNumber(was["revocationEpoch"]):
			return "the counter that ends somebody's sessions only goes up"
		case text(is, "deletionScheduledAt") != "" && text(is, "deletionScheduledAt") != text(was, "deletionScheduledAt"):
			return "a call only takes back that somebody's account is deleted"
		case (text(was, "role") == "owner") != (text(is, "role") == "owner"):
			return "the instance is handed on at the ownership page"
		case p.role == "owner":
			return ""
		case one.id != p.user && r.ownsIt(one.id):
			return "whoever owns the organization is looked after by the owner of the instance alone"
		case one.id == p.user && r.ranks[text(is, "role")] > r.ranks[text(was, "role")]:
			return "nobody raises themselves"
		case one.id != p.user && !r.above(p, r.ranks[text(was, "role")], r.ranks[text(is, "role")]):
			return "that person is not below them"
		}
		return ""

	case sessionKind:
		switch {
		case was == nil:
			return "nobody is signed in this way"
		case person(was, "userId") != p.user && p.role != "owner" && (r.ownsIt(person(was, "userId")) || !r.above(p, r.rankOf(person(was, "userId")))):
			return "that is the session of somebody who is not below them"
		}
		return ""

	case clientAccount:
		account := memqlengine.BareShortId(one.id)
		if was == nil {
			return "accounts are not made this way"
		}
		for _, field := range differ(was, is) {
			theirs := false
			switch field {
			case "accessRevision": // it says that something else has changed
				theirs = r.manages(p, account) || r.place(p.user, account) > 0 || r.rank(p, "developer")
				if r.apart && account == primaryAccount { // which their own place there may be too, whatever it gives them
					theirs = r.manages(p, account) || slices.ContainsFunc(all, func(one change) bool { return one.kind == membershipKind && person(one.is, "userId") == p.user })
				}
			case "ownerUserId":
				theirs = p.role == "owner" || person(was, field) == p.user
				if account == primaryAccount { // its first change says whose it is, and it is handed on elsewhere
					theirs = text(was, field) == "" && person(is, field) == r.owner.user
				}
			case "allowedApps":
				theirs = r.rank(p, "developer")
			}
			if !theirs {
				return "its " + field + " is not theirs to change"
			}
		}
		return ""

	case groupKind, membershipKind:
		account := memqlengine.BareShortId(text(is, "accountId"))
		decides := r.manages(p, account)
		if was != nil && memqlengine.BareShortId(text(was, "accountId")) != account {
			return "it goes to another account"
		}
		if apps := r.held[clientAccount+":"+account].at("allowedApps"); account != primaryAccount && slices.ContainsFunc(listed(is["allowedApps"]), func(app any) bool {
			return !slices.Contains(listed(apps), app) && !slices.Contains(listed(was["allowedApps"]), app)
		}) {
			return "the account itself does not have that app"
		}
		if one.kind == groupKind {
			if !decides {
				return "they do not manage that account"
			}
			return ""
		}
		user, before, after := person(is, "userId"), placeIn(was), placeIn(is)
		if was != nil && text(was, "origin") != text(is, "origin") && !(text(is, "origin") == "transfer" && slices.ContainsFunc(all, func(one change) bool {
			return one.kind == clientAccount && memqlengine.BareShortId(one.id) == account && person(one.was, "ownerUserId") == user && person(one.is, "ownerUserId") != user
		})) {
			return "how somebody came to a place is said anew only of an owner whose account goes to somebody else"
		}
		mine, theirs := r.place(p.user, account), r.place(user, account)
		comes := text(is, "status") == "active" && text(was, "status") != "active" && theirs == 0
		if r.apart && account == primaryAccount { // which goes by the place that it gave somebody, and has whoever came with a role in it already
			theirs = auth.AccountRoleRank(r.in[account][user])
			comes = text(is, "status") == "active" && theirs == 0 && (was == nil || len(differ(was, is, "ownerUserId")) > 0)
		}
		itself := memqlengine.BareShortId(text(is, "groupId")) == groups.AccountGroupID(account)
		switch {
		case comes && !itself:
			return "a group is for the people of its account"
		case account == primaryAccount && r.ownsIt(user) && itself && after != before:
			return "whoever owns the organization has no other place in it"
		case p.role == "owner", r.handsOn(p, account, user, all):
			return ""
		case r.apart && decides && after == 0 && slices.ContainsFunc(all, func(one change) bool {
			return one.kind == groupKind && one.is["kind"] == "custom" && one.is["status"] == "archived" && memqlengine.BareShortId(one.id) == memqlengine.BareShortId(text(is, "groupId"))
		}):
			return "" // whoever looks after an account closes its groups, whoever is in one
		case user == p.user && after > max(before, mine):
			return "nobody raises themselves"
		case user != p.user && (!decides || max(before, theirs) >= mine || after >= mine):
			return "that place is not below theirs"
		case comes && account == primaryAccount && r.ownsIt(p.user):
			return "" // they take in whom they want
		case comes && (account == primaryAccount || r.rankOf(user) < r.ranks["admin"]):
			return "somebody new comes into that account by an invitation"
		}
		return ""

	case invitationKind:
		if was == nil {
			account, as := memqlengine.BareShortId(text(is, "accountId")), auth.AccountRoleRank(auth.AccountRole(text(is, "accountRole")))
			switch {
			case name != "identity.personInvite":
				return "nobody is invited this way"
			case person(is, "inviterId") != p.user:
				return "it says that somebody else invites them"
			case as == 0 || as == auth.AccountRoleRank(auth.AccountOwner):
				return "nobody becomes the owner of an account this way"
			case !r.manages(p, account):
				return "they do not manage that account"
			case p.role != "owner" && as >= r.place(p.user, account) && (account != primaryAccount || r.apart):
				return "that place is not below theirs"
			case account != primaryAccount && text(is, "inviteeRole") != "viewer":
				return "a client's person only looks here"
			case account == primaryAccount && (r.ranks[text(is, "inviteeRole")] == 0 || r.ranks[text(is, "inviteeRole")] >= r.ranks[p.role]):
				return "that role is not below theirs"
			}
			return ""
		}
		switch {
		case memqlengine.BareShortId(text(was, "accountId")) != memqlengine.BareShortId(text(is, "accountId")): // it is stored in the long form
			return "it goes to another account"
		case text(was, "accountRole") == string(auth.AccountOwner) && p.role != "owner":
			return "the invitation of an owner is the instance's owner's to withdraw"
		case !r.manages(p, memqlengine.BareShortId(text(was, "accountId"))):
			return "they do not manage that account"
		}
		return ""

	case roleKind, rightKind:
		slug := text(is, "slug")
		if one.kind == rightKind {
			slug = text(is, "roleSlug")
			if !r.holdsRight(p, is) {
				return "that is a right that they do not hold"
			}
		}
		highest := aNumber(r.held[roleKind+":"+slug].at("rank"))
		for _, other := range all {
			if other.kind == roleKind && text(other.is, "slug") == slug {
				highest = max(highest, aNumber(other.is["rank"]))
			}
		}
		if !r.holds[p.role+"/update/role"] || highest >= r.ranks[p.role] || highest == 0 {
			return "that role is not below theirs"
		}
		return ""

	case grantKind:
		subject, account := text(is, "subjectId"), ""
		switch text(is, "subjectKind") {
		case "group":
			account = memqlengine.BareShortId(fmt.Sprint(r.held[groupKind+":"+subject].at("accountId")))
			if text(is, "effect") == "deny" && is["active"] == true && p.role != "owner" && slices.ContainsFunc(r.rows[membershipKind], func(row *madeRow) bool {
				return row.at("groupId") == groupKind+":"+subject && r.ownsIt(fmt.Sprint(row.at("userId")))
			}) {
				return "only the owner of the instance denies anything to a group that has the owner of the organization in it"
			}
		default:
			account = r.ofAClient(r.behind(subject))
			if r.behind(subject) == p.user {
				return "nobody gives themselves a right"
			}
			if r.rankOf(r.behind(subject)) > r.ranks[p.role] {
				return "that is for somebody above them"
			}
			if place := auth.AccountRoleRank(r.in[primaryAccount][r.behind(subject)]); r.apart && place > 0 && p.role != "owner" && place >= r.stands(p, primaryAccount) {
				return "that is for somebody who is not below them in the organization"
			}
		}
		if r.apart && account == primaryAccount && !r.manages(p, account) {
			return "that is for a group of the organization, which they do not manage"
		}
		switch {
		case r.in[account] != nil && account != primaryAccount && !r.manages(p, account), !r.rank(p, "admin"):
			return "who that is for is not theirs to decide about"
		case !r.holdsRight(p, is):
			return "that is a right that they do not hold"
		}
		return ""
	}
	// The owner of the instance hands somebody's rows on.
	at := slices.IndexFunc(r.kinds, func(c *concept.Concept) bool { return c.Name == one.kind })
	if name == "identity.transferRowOwnership" && p.role == "owner" && at >= 0 && was != nil && len(differ(was, is, personField(r.kinds[at]))) == 0 {
		return ""
	}
	return "no rule here says who writes a " + one.kind + " with a call: say it"
}

// differ are the fields that two rows say otherwise, but for these.
func differ(one, other map[string]any, but ...string) []string {
	either := maps.Clone(one)
	maps.Copy(either, other)
	maps.DeleteFunc(either, func(field string, _ any) bool {
		// as they are stored: a made row has a number that is whole, and a read one a float
		was, _ := json.Marshal(one[field])
		is, _ := json.Marshal(other[field])
		return slices.Contains(but, field) || bytes.Equal(was, is)
	})
	return slices.Sorted(maps.Keys(either))
}

// holdsRight says whether somebody holds the right that a row gives.
func (r *recordRules) holdsRight(p *rulePerson, gives map[string]any) bool {
	return r.holds[fmt.Sprintf("%s/%s/%s", p.role, gives["verb"], gives["resourceType"])]
}

// aNumber is what a field says that is a whole number, 0 where it says none.
func aNumber(said any) int {
	number, _ := strconv.Atoi(fmt.Sprint(said))
	return number
}

// notTheirsBeside is notTheirs for a line of a table beside the records.
func (r *recordRules) notTheirsBeside(p *rulePerson, one change, all []change) string {
	for _, line := range []map[string]any{one.was, one.is} {
		switch one.kind {
		case "session_account", "account_last_used":
			if line != nil && r.behind(fmt.Sprint(line["user_id"])) != p.user {
				return "the account that somebody else acts in"
			}
			// Whoever helps to run the instance acts in its own account, also without a place there.
			if account, _ := one.is["account_id"].(string); account != "" && r.place(p.user, memqlengine.BareShortId(account)) == 0 &&
				!(r.apart && memqlengine.BareShortId(account) == primaryAccount && r.rankOf(p.user) >= r.ranks["admin"]) {
				return "they have no place in the account that they act in now"
			}
		case "account_notice":
			if p.role != "owner" && !slices.ContainsFunc(all, func(one change) bool {
				return one.kind == clientAccount && r.behind(fmt.Sprint(one.was["ownerUserId"])) == p.user && one.is["ownerUserId"] != one.was["ownerUserId"]
			}) {
				return "nobody is told of a new owner without one"
			}
		case "account_follow_tasks": // for the rows that go where the row they belong to has gone
			if line != nil && !r.rank(p, "developer") && !slices.ContainsFunc(all, func(one change) bool {
				return one.kind == line["parent_concept"] && one.id == line["parent_id"]
			}) {
				return "they have moved no row that others follow"
			}
		case "account_assignment_conflict", "account_row_moves":
			if !r.rank(p, "developer") || r.apart && !r.filesIn(p, "") {
				return "they do not file rows under accounts"
			}
			for at, by := range map[string]string{"moved_at": "moved_by", "left_out_at": "left_out_by"} {
				before := one.is[at] == one.was[at] && one.is[by] == one.was[by]
				if one.is[at] != nil && !before && r.behind(fmt.Sprint(one.is[by])) != p.user {
					return "its " + by + " does not say that they did it"
				}
			}
		case "chunk_compaction_progress", "concept_retention_progress":
			if p.role != "owner" {
				return "how long the instance keeps everybody's rows is its owner's to say"
			}
		default:
			return "no rule here says who writes a line of " + one.kind + " with a call: say it"
		}
	}
	return ""
}

// above says whether somebody decides about people here and stands above these ranks.
func (r *recordRules) above(p *rulePerson, ranks ...int) bool {
	return r.holds[p.role+"/update/principal"] && slices.Max(ranks) < r.ranks[p.role]
}

// handsOn says whether these changes hand an account on, by its owner, and this is a
// place of the old owner's or of the new one's.
func (r *recordRules) handsOn(p *rulePerson, account, user string, all []change) bool {
	return slices.ContainsFunc(all, func(one change) bool {
		if one.kind != clientAccount || memqlengine.BareShortId(one.id) != account || one.was == nil {
			return false
		}
		from, to := r.behind(fmt.Sprint(one.was["ownerUserId"])), r.behind(fmt.Sprint(one.is["ownerUserId"]))
		return from == p.user && to != from && (user == from || user == to)
	})
}

// filesIn says whether somebody handles the rows of an account all at once: of the
// instance's own and of none whoever may move rows here, and of a client's its owner and
// its developers. Where the instance's own has an owner of its own, they need a higher place
// in it than a viewer's too.
func (r *recordRules) filesIn(p *rulePerson, account string) bool {
	account = memqlengine.BareShortId(account)
	if account == "" || account == primaryAccount {
		return r.holds[p.role+"/execute/app:accounts/move"] && (!r.apart || r.stands(p, primaryAccount) >= auth.AccountRoleRank(auth.AccountMember))
	}
	return r.place(p.user, account) >= auth.AccountRoleRank(auth.AccountDeveloper)
}

// listed is what a field says that is a list, nothing where it is none.
func listed(field any) []any {
	list, _ := field.([]any)
	return list
}

// placeIn is how high a membership puts somebody.
func placeIn(membership map[string]any) int {
	if membership == nil || membership["status"] != "active" {
		return 0
	}
	role, _ := membership["organizationRole"].(string)
	return auth.AccountRoleRank(auth.AccountRole(role))
}
