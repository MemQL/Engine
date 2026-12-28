package auth

// UsableBadgeCeiling reports whether a role can be the limit of a badge at a shared terminal
// (the role_ceiling of its token): a role that the instance has and that stands below the
// owner. The owner's role is no limit, because it limits nobody.
//
// BY RANK, NOT BY NAME. Nobody makes a role that reaches their own (integrations/rbac), but
// the server's own seeds are not held to that, and a catalog takes a rank as a row has it. So
// it may have a role that stands with the owner or above, and that is no limit either.
//
// The name is folded first: the built-in table knows a rank by the exact name only, and would
// put "Owner" below everybody. Where the owner's own rank is not known, nothing is known to
// stand below it, and no role is a limit.
//
// Whoever reads a limit asks this. A role that is none counts as a limit that is missing, and
// not as leave to act without one: the badge acts as a reader (terminalRole), or is refused
// (VerifyForwardedAuthority, ContextWithPersistedOwner).
func UsableBadgeCeiling(role Role) bool {
	slug := Role(normalizeSlug(string(role)))
	return IsValidRole(slug) && roleRank(slug) < roleRank(RoleOwner)
}

// NoTerminalLends reports whether a role is one that this node knows and that is no limit
// (UsableBadgeCeiling): the owner's, or one that stands as high. A terminal that is signed in
// with it takes no badge, and no grant is minted that names it.
//
// A role that this node does not know is not taken for one of them. Its grant is minted, and
// whoever reads that asks for itself what it limits.
func NoTerminalLends(role Role) bool {
	return IsValidRole(role) && !UsableBadgeCeiling(role)
}

// terminalRole is the role that a shared terminal lends whoever holds their badge to it, by the
// limit that the badge's grant names, and "" for a credential of any other class. It is written as
// the instance knows it. A limit that is none (UsableBadgeCeiling) lends a reader's role. Where
// places decide, no terminal lends more than a member's.
func terminalRole(class, limit string) Role {
	if class != ForwardedClassBadge {
		return ""
	}
	if role := Role(normalizeSlug(limit)); UsableBadgeCeiling(role) {
		if PlacesDecide() && roleRank(role) > roleRank(RoleMember) {
			return RoleMember
		}
		return role
	}
	return RoleReader
}
