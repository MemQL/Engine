package memql

// WHAT PEOPLE BUILD IN AN ACCOUNT.
//
// An account's people share owned rows. Some are things a person BUILDS and
// the account goes on using, and organizationKind says which kinds those are.
//
// NOTHING HERE CHANGES THE OWNER OF THESE ROWS, and neither does a removal
// from the account. On a row of an organization-owned kind
// (organizationOwnedConcept) recorded under an account, the engine itself
// puts the stored owner back on every write, whoever writes
// (organizationRestore, executor_mutation.go). The cluster relies on an owner
// staying who it was: a credential, for one, never changes hands
// (owner_held_write_guard.go). So a person an account removes keeps what they
// built there, and it keeps running. What that person may still READ is the
// boundary's to decide; it is not decided by giving their rows to somebody
// else. How ownership should move, kind by kind, is the owner's decision and
// is not built.
//
// WHAT IS NOT AN ORGANIZATION KIND. A kind whose account field is a list
// (account="accountIds") is a person's own row shared WITH accounts. A
// credential and the engine's records about one are one person's (ownerHeld).
// An access code and its session are a site's bookkeeping about its visitors
// (visitorAccessKinds). The authority records (account, group, membership,
// invitation, user) are the account's structure (authorityRecordKinds).

import (
	"strings"

	langparser "github.com/MemQL/Engine/component/language/parser"
)

// visitorAccessKinds lists a site's access code and the session one opens.
// Both are owned and recorded under an account, so the predicate below would
// take them for organization kinds, and they are neither built by an
// account's people nor a record of their work: the server writes them, each
// stamped with whoever owned the site when the code was minted, and that
// owner never follows the site's.
var visitorAccessKinds = map[string]bool{
	"v1:platform:siteAccessCode":    true,
	"v1:platform:siteAccessSession": true,
}

// authorityRecordKinds lists the authority records: they are the account's
// structure, changed only through account access management.
var authorityRecordKinds = map[string]bool{
	conceptAccount:                 true,
	conceptIdentityGroup:           true,
	conceptIdentityGroupMembership: true,
	"v1:identity:invitation":       true,
	conceptIdentityUser:            true,
}

// organizationKind reports whether concept is a kind whose rows an account's
// people share and whose owner is a named field: the owned tier, an owner
// field other than "id", and either account="accountId" or
// organizationOwnedConcept. Never an owner-held kind, an access code or its
// session, or an authority record (account, group, membership, invitation,
// user).
func organizationKind(concept string) bool {
	concept = strings.TrimSpace(concept)
	if _, held := ownerHeld[concept]; held || visitorAccessKinds[concept] || authorityRecordKinds[concept] {
		return false
	}
	decl := rowAuthzDeclFor(concept)
	if decl == nil || decl.Tier != langparser.RowAuthzOwned {
		return false
	}
	owner := strings.TrimSpace(decl.Owner)
	if owner == "" || owner == langparser.RowAuthzSelfOwnedField {
		return false
	}
	// account="accountIds" (a list) is deliberately not matched: such a row
	// is its owner's, shared with accounts, and never the account's to keep.
	return strings.TrimSpace(decl.Account) == "accountId" || organizationOwnedConcept(concept)
}
