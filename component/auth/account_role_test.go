package auth

import "testing"

func TestAccountHierarchyDoesNotCreatePeerOrOwnerAuthority(t *testing.T) {
	for _, tc := range []struct {
		actor, target, next AccountRole
		allowed             bool
	}{
		{AccountOwner, "", AccountDeveloper, true},
		{AccountOwner, AccountDeveloper, AccountAdmin, true},
		{AccountOwner, "", AccountOwner, false},
		{AccountOwner, AccountOwner, AccountDeveloper, false},
		{AccountDeveloper, "", AccountDeveloper, false},
		{AccountDeveloper, AccountDeveloper, AccountViewer, false},
		{AccountDeveloper, AccountAdmin, AccountMember, true},
		{AccountAdmin, AccountMember, AccountViewer, true},
		{AccountAdmin, AccountMember, AccountDeveloper, false},
		{AccountMember, AccountViewer, "", false},
		{"unknown", AccountViewer, AccountMember, false},
		{AccountOwner, "unknown", AccountViewer, false},
	} {
		if got := MayManageAccountMember(tc.actor, tc.target, tc.next); got != tc.allowed {
			t.Errorf("%s changes %s to %s: got %v", tc.actor, tc.target, tc.next, got)
		}
	}
}

// WHOEVER HAS THE LINK OF AN INVITATION IS WHO IT LETS IN. So it makes nobody look after the
// instance, where a role in the primary account is one on the instance as well, and it gives
// nobody an account of a client.
func TestALinkMakesNobodyLookAfterTheInstance(t *testing.T) {
	for role, onPrimary := range map[AccountRole]bool{
		AccountOwner: false, AccountDeveloper: false, AccountAdmin: false, AccountMember: true, AccountViewer: true, "": false, "unknown": false,
	} {
		if got := LinkMayGive(true, role); got != onPrimary {
			t.Errorf("a link to the primary account as %q: got %v", role, got)
		}
		if got, want := LinkMayGive(false, role), ValidAccountRole(role) && role != AccountOwner; got != want {
			t.Errorf("a link to a client account as %q: got %v", role, got)
		}
	}

	previous := InstalledCapabilityCatalog()
	t.Cleanup(func() { SetCapabilityCatalog(previous) })
	SetCapabilityCatalog(ownRoles{})
	for role, may := range map[Role]bool{
		RoleOwner: false, RoleAdmin: false, RoleDeveloper: false, RoleWriter: true, RoleReader: true, "user": true, "viewer": true, "": true,
		// A role that the instance made may look after people, whatever its rank is.
		"people-desk": false, "unknown": false,
		// One that is an account's own never does (ScopedRoleMayUse).
		"acme-editor": true,
	} {
		if got := LinkMayGiveOnInstance(role); got != may {
			t.Errorf("a link that gives %q on the instance: got %v", role, got)
		}
	}
}

// ownRoles has two roles that people made: one of the instance, and one of an account.
type ownRoles struct{}

func (ownRoles) Rank(slug string) (int, bool)      { return 1, true }
func (ownRoles) Name(slug string) string           { return slug }
func (ownRoles) Holds(string, string, string) bool { return true }
func (ownRoles) Grants(string) []VerbResource      { return nil }
func (ownRoles) Active(string) bool                { return true }
func (ownRoles) Scope(slug string) string {
	if slug == "acme-editor" {
		return "acme"
	}
	return ""
}
