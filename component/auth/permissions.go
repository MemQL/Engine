package auth

// THE PERMISSION REGISTRY.
//
// A gate asks for a right as a (verb, resource) pair. A permission is a name in
// plain words for one or more of those pairs, declared by the app they belong
// to as it is linked into the program. It says what the app's rights are called,
// who each is for and whether it is money. A call is decided by it only where
// places decide (places.go).
//
// A right belongs to at most one permission, across every app. With two,
// taking one of them away would leave the right open.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// PermissionFor says who on a team a permission is for.
type PermissionFor int

const (
	ForTeam            PermissionFor = iota + 1 // can be ticked for a member, and the money of it for a Manager too
	ForEverybody                                // everybody on the team has it, nothing to tick
	ForOwnerAndManager                          // never the team's
	ForOwner                                    // the Owner's alone
)

// MoneyAnswer says whether a permission is money. It has no default: an app
// answers one way or the other.
type MoneyAnswer int

const (
	NotMoney MoneyAnswer = iota + 1
	IsMoney
)

// Permission is one thing somebody may do in an app.
type Permission struct {
	ID    string // "send"; unique in its app
	Says  string // "Send, and switch series on or off"
	For   PermissionFor
	Money MoneyAnswer
	Needs string // the ID of another permission of the same app, or ""
	Opens []VerbResource
}

// Offer says in which instances an app is on.
type Offer int

const (
	Core     Offer = iota + 1 // on in every instance
	Licensed                  // on where a license names it, or where no licensor is named
	Own                       // an instance's own app, always on there
)

// AppPermissions is what one app declared.
type AppPermissions struct {
	App         string // "campaigns"
	Offer       Offer
	Permissions []Permission
}

var (
	permissionsMu  sync.RWMutex
	appPermissions = map[string]AppPermissions{}
)

// RegisterPermissions declares an app's offer and its permissions. Call it
// alongside the app's DSL registration, before the node starts. A faulty
// declaration panics and registers nothing.
func RegisterPermissions(app string, offer Offer, permissions ...Permission) {
	refuse := func(format string, args ...any) {
		panic("auth.RegisterPermissions: " + fmt.Sprintf(format, args...))
	}
	if app == "" || app != strings.TrimSpace(app) {
		refuse("%q: an app needs a name, with no space around it", app)
	}
	if offer < Core || offer > Own {
		refuse("%s: say whether it is core, licensed or an instance's own", app)
	}
	declared := AppPermissions{App: app, Offer: offer, Permissions: clonePermissions(permissions)}

	needs := map[string]string{}
	for _, p := range declared.Permissions {
		if p.ID == "" || p.ID != strings.TrimSpace(p.ID) {
			refuse("%s: %q: a permission needs an ID, with no space around it", app, p.ID)
		}
		if _, twice := needs[p.ID]; twice {
			refuse("%s declares %s twice", app, p.ID)
		}
		needs[p.ID] = p.Needs
		if strings.TrimSpace(p.Says) == "" {
			refuse("%s %s needs words", app, p.ID)
		}
		if p.For < ForTeam || p.For > ForOwner {
			refuse("%s %s: say who it is for", app, p.ID)
		}
		if p.Money != NotMoney && p.Money != IsMoney {
			refuse("%s %s: say whether it is money", app, p.ID)
		}
		if p.Money == IsMoney && p.For != ForTeam && p.For != ForOwner {
			refuse("%s %s is money, which only the Owner has without a tick: say that it is for the team or for the Owner", app, p.ID)
		}
		if len(p.Opens) == 0 {
			refuse("%s %s opens nothing", app, p.ID)
		}
		listed := map[VerbResource]bool{}
		for _, right := range p.Opens {
			if right.Verb == "" || right.Verb != strings.TrimSpace(right.Verb) ||
				right.Resource == "" || right.Resource != strings.TrimSpace(right.Resource) {
				refuse("%s %s: %q %q: a right needs a verb and a resource, with no space around them", app, p.ID, right.Verb, right.Resource)
			}
			if listed[right] {
				refuse("%s %s lists %s %s twice", app, p.ID, right.Verb, right.Resource)
			}
			listed[right] = true
		}
	}

	for _, p := range declared.Permissions {
		seen := map[string]bool{p.ID: true}
		for from, id := p.ID, p.Needs; id != ""; from, id = id, needs[id] {
			if _, has := needs[id]; !has {
				refuse("%s %s needs %s, which %s does not have", app, from, id, app)
			}
			if seen[id] {
				refuse("%s %s needs itself", app, id)
			}
			seen[id] = true
		}
	}

	permissionsMu.Lock()
	defer permissionsMu.Unlock()
	if _, exists := appPermissions[app]; exists {
		refuse("%s is already registered", app)
	}
	opened := map[VerbResource]string{}
	for _, p := range declared.Permissions {
		for _, right := range p.Opens {
			other, taken := opened[right]
			if otherApp, q, ok := permissionThatOpens(right); ok {
				other, taken = otherApp+" "+q.ID, true
			}
			if taken {
				refuse("%s and %s %s both open %s %s", other, app, p.ID, right.Verb, right.Resource)
			}
			opened[right] = app + " " + p.ID
		}
	}
	appPermissions[app] = declared
}

// UnregisterPermissions removes a test's registration. Programs keep the
// registration for the life of the node.
func UnregisterPermissions(app string) {
	permissionsMu.Lock()
	defer permissionsMu.Unlock()
	delete(appPermissions, app)
}

// Permissions is every app's declaration, by app and then as declared. It is a
// copy.
func Permissions() []AppPermissions {
	permissionsMu.RLock()
	defer permissionsMu.RUnlock()
	all := make([]AppPermissions, 0, len(appPermissions))
	for _, app := range slices.Sorted(maps.Keys(appPermissions)) {
		a := appPermissions[app]
		a.Permissions = clonePermissions(a.Permissions)
		all = append(all, a)
	}
	return all
}

// PermissionThatOpens is the permission that opens a right, and its app. ok is
// false when no app has declared one.
func PermissionThatOpens(verb, resource string) (app string, p Permission, ok bool) {
	permissionsMu.RLock()
	defer permissionsMu.RUnlock()
	app, p, ok = permissionThatOpens(VerbResource{Verb: verb, Resource: resource})
	p.Opens = slices.Clone(p.Opens)
	return app, p, ok
}

// permissionThatOpens is PermissionThatOpens for a caller that holds the lock.
func permissionThatOpens(right VerbResource) (string, Permission, bool) {
	for app, a := range appPermissions {
		for _, p := range a.Permissions {
			if slices.Contains(p.Opens, right) {
				return app, p, true
			}
		}
	}
	return "", Permission{}, false
}

// OpensInAppOf reports whether a permission of app opens a right on something of another
// app, which is named by its resource: "app:letters" for a right on "app:letters/send".
func OpensInAppOf(app, resource string) bool {
	permissionsMu.RLock()
	defer permissionsMu.RUnlock()
	return slices.ContainsFunc(appPermissions[app].Permissions, func(p Permission) bool {
		return slices.ContainsFunc(p.Opens, func(right VerbResource) bool {
			return strings.HasPrefix(right.Resource, resource+"/")
		})
	})
}

// clonePermissions copies the list and each permission's rights, so that the
// registry shares no memory with whoever declares or reads it.
func clonePermissions(permissions []Permission) []Permission {
	clone := slices.Clone(permissions)
	for i := range clone {
		clone[i].Opens = slices.Clone(clone[i].Opens)
	}
	return clone
}
