package auth

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// THE ROLES OF THE TEAM, where places decide (places.go).
//
// A role is a name for a set of permissions, as "Letters" for seeing and sending them. A
// member holds what any of their roles gives, beside what is ticked for them alone. The
// Owner and Managers have none. This is not the type Role, which is the older ladder.
//
// A role that comes with a program is registered by it, as an app registers its permissions,
// and is on every instance of the program. What somebody changes about one is stored and
// counts in place of what is registered, until it is put back (component/memql, team_roles.go).

// TeamRole is a role by its id, its name and the permissions it gives, as "letters/send".
type TeamRole struct {
	ID          string
	Name        string
	Permissions []string // sorted, each once
}

// shippedRoleID begins the id of every role that comes with a program, and of no other.
const shippedRoleID = "shipped-"

// ShippedRole reports whether a role comes with the program, by its bare id. This version of the
// program may not have it: another node can run another one.
func ShippedRole(id string) bool { return strings.HasPrefix(id, shippedRoleID) }

var (
	teamRolesMu  sync.RWMutex
	teamRoles    = map[string]TeamRole{}
	teamRoleSlug = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// RegisterTeamRole declares a role that comes with the program. Call it before the node
// starts. slug names it for good, and its name and permissions can be others in the next
// version. A permission that no app of this program declares gives nothing and stops nothing,
// and one that is money or not for the team gives nothing either. A faulty declaration panics.
func RegisterTeamRole(slug, name string, permissions ...string) {
	refuse := func(why string) { panic(fmt.Sprintf("auth.RegisterTeamRole: %q: %s", slug, why)) }
	if !teamRoleSlug.MatchString(slug) {
		refuse("a slug is small letters, digits and dashes")
	}
	if name == "" || name != strings.Join(strings.Fields(name), " ") {
		refuse("a role needs a name, with single spaces inside and none around it")
	}
	if CalledLikeAPlace(name) {
		refuse("this is the name of a place, not of a role")
	}
	if len(permissions) == 0 {
		refuse("a role has at least one permission")
	}
	for _, permission := range permissions {
		if app, id, _ := strings.Cut(permission, "/"); app == "" || id == "" || permission != strings.TrimSpace(permission) {
			refuse(fmt.Sprintf("%q is no permission: write it as letters/send", permission))
		}
	}
	role := TeamRole{ID: shippedRoleID + slug, Name: name, Permissions: SortedPermissions(permissions)}
	teamRolesMu.Lock()
	defer teamRolesMu.Unlock()
	for _, other := range teamRoles {
		if other.ID == role.ID || TeamRoleNameKey(other.Name) == TeamRoleNameKey(name) {
			refuse("there is a role with this slug or name already")
		}
	}
	teamRoles[role.ID] = role
}

// UnregisterTeamRole removes a test's registration.
func UnregisterTeamRole(slug string) {
	teamRolesMu.Lock()
	defer teamRolesMu.Unlock()
	delete(teamRoles, shippedRoleID+slug)
}

// ShippedTeamRoles is every role that comes with this program, by its id. It is a copy.
func ShippedTeamRoles() map[string]TeamRole {
	teamRolesMu.RLock()
	defer teamRolesMu.RUnlock()
	all := maps.Clone(teamRoles)
	for id, role := range all {
		role.Permissions = slices.Clone(role.Permissions)
		all[id] = role
	}
	return all
}

// TeamRoleNameKey is what two names have in common that people take for one: it leaves out
// capitals and every space.
func TeamRoleNameKey(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), ""))
}

// CalledLikeAPlace reports whether a role by this name would read as a place in the team, the Owner's
// or a Manager's. No role has such a name.
func CalledLikeAPlace(name string) bool {
	key := TeamRoleNameKey(name)
	return key == string(PlaceOwner) || key == string(PlaceManager)
}

// SortedPermissions is a list of permissions as a role keeps it.
func SortedPermissions(permissions []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(permissions)))
}

// GivenByARole reports whether a role can give the permission of this name: an app declares
// it for the team, and it is not money, which is ticked for one person.
func GivenByARole(permission string) bool {
	app, id, _ := strings.Cut(permission, "/")
	permissionsMu.RLock()
	defer permissionsMu.RUnlock()
	return slices.ContainsFunc(appPermissions[app].Permissions, func(p Permission) bool {
		return p.ID == id && p.For == ForTeam && p.Money == NotMoney
	})
}

// PersonsRoleRowID derives the one id that somebody's having a role ever has, whichever way
// the person's id is spelled.
func PersonsRoleRowID(userID, roleID string) string {
	return digestOfParts(bareUserId(userID), roleID)
}
