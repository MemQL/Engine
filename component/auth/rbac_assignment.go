package auth

// WHO MAY GIVE WHOM WHICH ROLE (epic memql#5166, decision D4).
//
// Two seams assign a role -- SetUserRole and invitation issue -- and until this
// existed they applied DIFFERENT rules. SetUserRole applied none at all beyond
// "the caller is an admin", which is the "uncapped SetUserRole" three comments
// elsewhere in the tree name as the second move in a path to owner. Invitation
// issue applied a rank cap plus the people-authority clause, correctly, in a
// paragraph of its own.
//
// One function now, for the reason the ladder is one model: two implementations
// of a rule this shape do not stay in step, and the failure is silent in both
// directions -- a seam that is stricter refuses work somebody may legitimately
// do, and a seam that is looser is an escalation nobody is looking at.
//
// It composes the three predicates that already existed rather than restating
// them: GovernPrincipal for the target's current rung, CanCreatePrincipal for
// the new one, GrantsPrincipalAuthorityBeyond for the pair rank cannot judge.
// The only rule added here is D10's scope check, which is new with this epic.

import "strings"

// AssignRefusal names why an assignment was refused. The empty value is
// "allowed", so a caller reads `if refusal != AssignAllowed`.
//
// TYPED RATHER THAN A BOOL because both call sites write an audit row, and a
// trail that cannot tell "you do not manage users" from "that role is above
// you" cannot answer the question an auditor asks of a refusal. The values are
// the reason strings the audit rows carry.
type AssignRefusal string

const (
	// AssignAllowed is the zero value: no refusal.
	AssignAllowed           AssignRefusal = ""
	AssignOwnershipTransfer AssignRefusal = "ownership_transfer_required"
	// AssignUnknownRole -- the slug names no role this cluster can assign.
	// Covers a typo, a role that never existed, and a DEACTIVATED one (D8:
	// a retired role stays as history and cannot be handed out).
	AssignUnknownRole AssignRefusal = "unknown_role"
	// AssignNotAUserManager -- the caller's role holds no update-on-principal.
	AssignNotAUserManager AssignRefusal = "role_cannot_manage_principals"
	// AssignTargetOutranks -- the caller does not outrank the person they are
	// trying to re-role, or the target is an owner and the caller is not.
	AssignTargetOutranks AssignRefusal = "target_outranks_caller"
	// AssignAboveCaller -- the NEW role is at or above the caller's own rung.
	AssignAboveCaller AssignRefusal = "role_above_caller"
	// AssignAuthorityBeyond -- the new role holds a principal verb the caller
	// does not, whatever the ranks say.
	AssignAuthorityBeyond AssignRefusal = "role_grants_authority_beyond_caller"
	// AssignNotAMember -- the role is scoped to an account (D10) and the target
	// is not a member of it, or membership could not be resolved.
	AssignNotAMember AssignRefusal = "target_not_a_member_of_the_scope"
)

// AssignKind names WHICH SEAM is assigning, and the seam says so rather than
// being inferred (memql#5236).
//
// This was read off `targetCurrentSlug == ""`, and that test does not mean what
// it was being used for. It means THE TARGET HAS NO CURRENT RUNG, which is a
// different fact from "this caller is issuing an invitation" -- and the two
// come apart, because `v1:identity:user.role` is declared `@default("reader")`
// with no `!` and a concept-field default is never applied on insert, so a
// blank role is reachable and SetUserRole passes `user.Role` straight through.
//
// It was harmless while the inference decided only which CAPABILITY to require
// (SetUserRole's outer gate is AtLeastAdmin == create-on-principal, so only
// owner and admin reach the re-role path and both hold every principal verb).
// It stops being harmless the moment it also decides whether a SECURITY clause
// runs, which is exactly what the exemption below does. A rule that infers its
// own caller is a rule that stops meaning what its comment says.
type AssignKind int

const (
	// AssignOnInvitation -- naming the role on an invitation. No principal
	// exists yet; one is created only if the recipient redeems it.
	AssignOnInvitation AssignKind = iota
	// AssignOnReRole -- moving an existing principal to a different rung.
	AssignOnReRole
	// AssignOnCreation -- adding a principal with the role already on it. There
	// is no current rung to outrank, as on an invitation, and the authority is
	// handed over at once, as on a re-role.
	AssignOnCreation
)

// MayAssignRole decides D4: may `actor` put `newSlug` on the principal named by
// `targetUserId`, who currently holds `targetCurrentSlug`?
//
// `targetCurrentSlug` is EMPTY for an invitation -- there is no principal yet,
// so there is no current rung to outrank, and the target half of the rule
// passes trivially. What stops an admin inviting an owner is the NEW-rank
// bound, which applies identically to an invitation and to a re-role.
//
// `kind` selects which CAPABILITY is required and whether the people-authority
// clause runs; see both below.
//
// `targetIsMember` answers "is this person in that account's groups", and is
// consulted only for a scoped role. A NIL function REFUSES a scoped role: a
// caller that cannot answer the question is not a caller whose answer is yes.
func MayAssignRole(
	actor UserContext,
	kind AssignKind,
	targetUserId, targetCurrentSlug, newSlug string,
	targetIsMember func(accountId string) bool,
) AssignRefusal {
	newSlug = normalizeSlug(newSlug)
	if !IsValidRole(Role(newSlug)) || NamesAPlace(Role(newSlug)) {
		return AssignUnknownRole
	}

	// THE CAPABILITY, FIRST. Everything below is relational narrowing on top of
	// a grant the caller must hold at all; asking the relational questions of a
	// caller who holds no people-authority would let the refusal name a rank
	// when the real answer is "this is not your job".
	//
	// WHICH GRANT DEPENDS ON WHICH SEAM IS ASKING, and that is the model's own
	// create-versus-update split rather than a convenience. Re-roling somebody
	// is `update` on `principal` (D4). Naming the role on an INVITATION is not:
	// there is no principal yet, and create-on-admission exists precisely so a
	// role can invite people without re-roling them (memql#4917; the developer
	// role held only that until 2026-11-25). Requiring update here would take
	// invitations away from every such role, through the one function whose
	// job is deciding which ROLE they may name.
	//
	// ROLE-LEVEL, DELIBERATELY (epic memql#5296). This is a statement about
	// which ROLE may name which role -- the assignment seams hand in a
	// UserContext, not a request -- and it is not one of the request-path
	// capability gates CapableFor replaced. A person granted `update` on
	// `principal` by a v1:rbac:grant does not thereby become a user manager
	// here; widening that is a governance decision the grants record does not
	// make, and it would have to be made at both seams together.
	switch kind {
	case AssignOnInvitation:
		if !roleHasCapability(actor.Role, VerbCreate, ResourceAdmission) &&
			!roleHasCapability(actor.Role, VerbCreate, ResourcePrincipal) {
			return AssignNotAUserManager
		}
	case AssignOnCreation:
		if !roleHasCapability(actor.Role, VerbCreate, ResourcePrincipal) {
			return AssignNotAUserManager
		}
	default:
		if !roleHasCapability(actor.Role, VerbUpdate, ResourcePrincipal) {
			return AssignNotAUserManager
		}
	}

	actorP := Principal{
		UserId:  actor.ID,
		Rank:    roleRank(actor.Role),
		IsOwner: isOwnerRung(string(actor.Role)),
	}
	if !GovernPrincipal(actorP, PrincipalOf(targetUserId, targetCurrentSlug), GovernUpdate) {
		return AssignTargetOutranks
	}

	// Ownership has one slot. Ordinary assignments and invitations cannot
	// add an owner or demote the current one; the ownership page changes both
	// at once.
	if newSlug == "owner" || normalizeSlug(targetCurrentSlug) == "owner" {
		return AssignOwnershipTransfer
	}
	if !CanCreatePrincipal(actorP, roleRank(Role(newSlug))) {
		return AssignAboveCaller
	}

	// RANK IS NOT AUTHORITY, and this is the clause that says so. A role may
	// rank above admin's 200 and hold fewer principal verbs -- developer did
	// until 2026-11-25 -- so every "must strictly outrank" rule admits that
	// role -> admin, while admin can then do the user management it cannot.
	//
	// NOT FOR AN INVITATION (memql#5236). Admitting somebody is not wielding their
	// powers: a re-role hands over authority immediately, as adding a person with
	// the role on them does, while an invitation
	// opens a door the recipient must still walk through, and the inviter still
	// holds no verb on the principal that results. The seeds grant developer
	// create-on-admission for exactly this -- "a developer standing a cluster up
	// alongside the owner can get colleagues in" (dsl/rbac/seeds.memql) -- and
	// this clause took most of it back, since `admin` is the rung such a person
	// most often needs to hand out.
	//
	// THE TRADE-OFF IS ACCEPTED AND DEFERRED, NOT OVERLOOKED. A developer can
	// invite an address they control as admin, redeem it, and act through that
	// account to do the people-management developers are denied. The cluster
	// owner accepted this knowingly; the open question -- a second sign-off from
	// somebody who holds the authority, an owner notification, or an explicit
	// per-role admission ceiling -- is recorded for a later epic. DO NOT
	// "restore" this clause to the invitation seam as a fix: that silently takes
	// invitations away from every developer in every cluster, which is the bug
	// this issue exists to close.
	if kind != AssignOnInvitation && GrantsPrincipalAuthorityBeyond(actor.Role, Role(newSlug)) {
		return AssignAuthorityBeyond
	}

	// D10: a scoped role is holdable only by a member of its account.
	if scope := roleScope(newSlug); scope != "" {
		if targetIsMember == nil || !targetIsMember(scope) {
			return AssignNotAMember
		}
	}

	return AssignAllowed
}

// AssignRefusalSentence renders a refusal for the person who hit it.
//
// It names the requirement and the caller's own role, and never names who
// COULD do it: that is a directory disclosure on a refusal path, and the same
// rule refuseBelowRequiredRank follows.
func AssignRefusalSentence(refusal AssignRefusal, actorRole Role, newSlug string) string {
	switch refusal {
	case AssignAllowed:
		return ""
	case AssignOwnershipTransfer:
		return "the owner is changed at the ownership page, with the passkey of whoever gives the role and of whoever gets it"
	case AssignUnknownRole:
		return newSlug + " is not a role this cluster can assign"
	case AssignNotAUserManager:
		return "your role (" + string(actorRole) + ") does not manage people"
	case AssignTargetOutranks:
		return "you do not outrank that person"
	case AssignAboveCaller:
		return "you cannot grant " + newSlug + " -- it is at or above your own role"
	case AssignAuthorityBeyond:
		return "you cannot grant " + newSlug + " -- it holds user-management authority yours does not"
	case AssignNotAMember:
		return newSlug + " belongs to one account, and that person is not a member of it"
	default:
		return "that role change is not permitted"
	}
}

// isOwnerRung reports whether a slug names the owner rung.
//
// THE SLUG, NOT THE RANK, matching the rbac integration's ownerFromArgs: a
// custom role authored at 400 is not an owner, and treating it as one would
// hand it the carve-outs GovernPrincipal reserves for the cluster's owner.
func isOwnerRung(slug string) bool {
	return normalizeSlug(slug) == string(RoleOwner)
}

// roleScope is the account a role is scoped to, or "" for a global one.
//
// A cluster with NO catalog installed has no scoped roles -- nothing but a role
// row can declare a scope -- so an absent catalog answers "" rather than
// declining, and the membership check is skipped because there is nothing to
// check against. That is not a fail-open: a scoped role cannot exist without
// the rows that define it.
func roleScope(slug string) string {
	if PlacesDecide() {
		return "" // a place is on the one team there is
	}
	return scopeInCatalog(slug)
}

// scopeInCatalog is what the catalog says of a role's scope, wherever places decide.
func scopeInCatalog(slug string) string {
	cat := InstalledCapabilityCatalog()
	if cat == nil {
		return ""
	}
	return strings.TrimSpace(cat.Scope(normalizeSlug(slug)))
}

// RoleAccountScope is the organization boundary declared by the installed role.
// Its value is configuration, never an account id supplied by a request.
func RoleAccountScope(role Role) string {
	if NamesAPlace(role) {
		return ""
	}
	return roleScope(string(role))
}

// IsClusterOperator excludes account-scoped roles regardless of their rank. Where places
// decide it is the Owner and the Managers.
func IsClusterOperator(role Role) bool {
	if PlacesDecide() {
		return RoleRank(role) >= RoleRank(RoleManager)
	}
	_, operator := OlderRole(role)
	return operator
}

// OlderRole is what the catalog says of a role, wherever places decide: the account it is
// scoped to, and whether whoever has it is an operator of the instance.
func OlderRole(role Role) (scope string, operator bool) {
	scope = scopeInCatalog(string(role))
	return scope, scope == "" && RankByRole(role) >= RankByRole(RoleAdmin) && RankByRole(RoleAdmin) > 0
}

// ScopedRoleMayUse bounds grants as well as role capabilities: a grant is not
// permission to turn an organization administrator into a cluster operator.
// A role scoped to one organization never holds the engine's own
// administration, whatever its rows or a grant say: managing people, roles and
// admission, authoring constructs, and deploying.
func ScopedRoleMayUse(role Role, resource string) bool {
	return scopeMayUse(RoleAccountScope(role), resource)
}

// scopeMayUse is ScopedRoleMayUse for a role of that scope. The resolver asks it with
// scopeInCatalog for whoever does not go by a place.
func scopeMayUse(scope, resource string) bool {
	if scope == "" {
		return true
	}
	switch resource {
	case ResourcePrincipal, ResourceRole, ResourceAdmission, ResourceDeployment, ResourceConstruct:
		return false
	}
	return true
}
