package auth

// AccountRole is authority in one organization. It is never a cluster Role:
// a client's Owner or Developer must not acquire cluster administration.
type AccountRole string

const (
	AccountOwner     AccountRole = "owner"
	AccountDeveloper AccountRole = "developer"
	AccountAdmin     AccountRole = "admin"
	AccountMember    AccountRole = "member"
	AccountViewer    AccountRole = "viewer"
)

func AccountRoleRank(role AccountRole) int {
	switch role {
	case AccountOwner:
		return 400
	case AccountDeveloper:
		return 300
	case AccountAdmin:
		return 200
	case AccountMember:
		return 100
	case AccountViewer:
		return 50
	default:
		return 0
	}
}

func ValidAccountRole(role AccountRole) bool { return AccountRoleRank(role) > 0 }

// Account managers can change only lower roles. Ownership is changed through
// an atomic transfer, never by adding another Owner or removing the last one.
func MayManageAccountMember(actor, target, next AccountRole) bool {
	if AccountRoleRank(actor) < AccountRoleRank(AccountAdmin) || !ValidAccountRole(actor) {
		return false
	}
	if target == AccountOwner || next == AccountOwner {
		return false
	}
	if target != "" && (!ValidAccountRole(target) || AccountRoleRank(target) >= AccountRoleRank(actor)) {
		return false
	}
	return next == "" || ValidAccountRole(next) && AccountRoleRank(next) < AccountRoleRank(actor)
}

// LinkMayGive says whether the link of an invitation may let somebody into an account at
// this role. Whoever has the link is who it lets in, and nothing shows that the address it
// was made for is theirs. So nobody comes by a link to own an account. On the primary
// account a role is one on the instance as well, so nobody comes to look after the instance
// either: they are let in below that, and somebody who knows them raises them.
func LinkMayGive(primary bool, role AccountRole) bool {
	if primary {
		return role == AccountMember || role == AccountViewer
	}
	return ValidAccountRole(role) && role != AccountOwner
}

// LinkMayGiveOnInstance is LinkMayGive for the role that a person has on the instance. By a
// link they have what a member or a viewer has, or a role that is an account's own. A role
// that the instance made for itself is none of these: it may manage people, whatever its
// name says and however low its rank is. Without a role they get a viewer's.
func LinkMayGiveOnInstance(role Role) bool {
	switch role {
	case "", RoleReader, seedSlugViewer, RoleWriter, seedSlugUser:
		return true
	}
	return RoleAccountScope(role) != ""
}
