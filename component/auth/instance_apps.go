package auth

// WHICH APPS THIS INSTANCE HAS.
//
// An instance that names a licensor has its core apps, its own, and those that its license
// names for this day. That holds for everybody there, the Owner included, so it is asked
// before anybody's place. Without a licensor every app is there and nothing is asked.
//
// This knows no app. Each says its offer with its permissions (RegisterPermissions), and one
// that is by license also in which bundle it is (RegisterBundle): a license names bundles. A
// bundle that a license names and nobody registered opens nothing.
//
// It is a question about people. Work of the server that is in nobody's name asks for itself
// (AppNow), or goes on.

import (
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// licensorEnv is license.URLEnv. A node where it is set has its core apps until a license is
// installed, whoever forgets to install one.
const licensorEnv = "MEMQL_LICENSOR_URL"

// InstanceLicense is the license that this node goes by.
type InstanceLicense interface {
	// Names reports whether the license names a bundle now. What time it is, it knows itself.
	Names(bundle string) bool
	// Settled reports whether a no is a no. Before the first fetch had its chance it is not.
	Settled() bool
}

type licensed struct {
	by       InstanceLicense // nil: none was read yet
	onlyTell bool
}

var (
	licensorInEnv = sync.OnceValue(func() *licensed {
		if strings.TrimSpace(os.Getenv(licensorEnv)) == "" {
			return nil
		}
		return &licensed{}
	})
	installedLicense atomic.Pointer[licensed]

	bundlesMu  sync.RWMutex
	bundleOf   = map[string]string{} // by app
	folderApps = map[string]string{} // by folder of DSL
)

func licensing() *licensed {
	if l := installedLicense.Load(); l != nil {
		return l
	}
	return licensorInEnv()
}

// SetInstanceLicense installs what this node goes by, until undo is called. A nil license is
// one that was not read yet, and leaves the core. With onlyTell nothing closes, and the log
// tells what would.
func SetInstanceLicense(l InstanceLicense, onlyTell bool) (undo func()) {
	before := installedLicense.Swap(&licensed{by: l, onlyTell: onlyTell})
	return func() { installedLicense.Store(before) }
}

// LicensorNamed reports whether a licensor says which apps are here.
func LicensorNamed() bool { return licensing() != nil }

// RegisterBundle says which apps a name in a license stands for. Each app says it for itself,
// beside its permissions, so a bundle can be registered in parts. An app is in one.
func RegisterBundle(bundle string, apps ...string) {
	bundlesMu.Lock()
	defer bundlesMu.Unlock()
	if bundle == "" || bundle != strings.TrimSpace(bundle) || len(apps) == 0 {
		panic(fmt.Sprintf("auth.RegisterBundle: %q: a bundle needs a name, with no space around it, and apps", bundle))
	}
	for _, app := range apps {
		if app == "" || app != strings.TrimSpace(app) || bundleOf[app] != "" {
			panic(fmt.Sprintf("auth.RegisterBundle: %q needs a name, with no space around it, and is in one bundle", app))
		}
		bundleOf[app] = bundle
	}
}

// UnregisterBundle removes a test's registration.
func UnregisterBundle(bundle string) {
	bundlesMu.Lock()
	defer bundlesMu.Unlock()
	maps.DeleteFunc(bundleOf, func(_, of string) bool { return of == bundle })
}

// Bundles is the bundle of every app that is in one.
func Bundles() map[string]string {
	bundlesMu.RLock()
	defer bundlesMu.RUnlock()
	return maps.Clone(bundleOf)
}

// RegisterAppFolder says of which app a folder of DSL is that has another name than the app.
func RegisterAppFolder(app, folder string) {
	bundlesMu.Lock()
	defer bundlesMu.Unlock()
	if app == "" || folder == "" || folderApps[folder] != "" {
		panic(fmt.Sprintf("auth.RegisterAppFolder: %q of %q: a folder is of one app", folder, app))
	}
	folderApps[folder] = app
}

// UnregisterAppFolder removes a test's registration.
func UnregisterAppFolder(folder string) {
	bundlesMu.Lock()
	defer bundlesMu.Unlock()
	delete(folderApps, folder)
}

// AppOfFolder is the app of a folder of DSL: the one that has said so, or that of its name.
func AppOfFolder(folder string) string {
	bundlesMu.RLock()
	defer bundlesMu.RUnlock()
	if app := folderApps[folder]; app != "" {
		return app
	}
	return folder
}

// AppOfResource is the app of a resource, "app:letters/send": the one with the permission that
// opens it, or that of its name. Two apps with one resource are none that a node with a
// licensor starts with (memql.CheckLicensedApps). Whether anybody declared it is not said.
func AppOfResource(resource string) string {
	permissionsMu.RLock()
	defer permissionsMu.RUnlock()
	for name, app := range appPermissions {
		if slices.ContainsFunc(app.Permissions, func(p Permission) bool {
			return slices.ContainsFunc(p.Opens, func(right VerbResource) bool { return right.Resource == resource })
		}) {
			return name
		}
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(resource, "app:"), "/")
	return name
}

// AppAnswer says whether an app is there.
type AppAnswer int

const (
	AppOff       AppAnswer = iota // stop
	AppOn                         // go on
	AppUndecided                  // the first fetch of a license had no chance yet: stop nothing for good
)

// InstanceHas reports whether this instance has an app now. One that nobody declared it has not.
func InstanceHas(app string) bool { return AppNow(app) == AppOn }

// AppNow is InstanceHas for work that is in nobody's name. While nothing is decided a person has
// the core apps, and what runs is left as it is.
func AppNow(app string) AppAnswer { return appAskedFor([]string{app}, app) }

// AppEnded reports whether this instance has not an app now that it had before, as far as its
// license says: one may offer NamedBefore, which reports whether it has named a bundle by now.
func AppEnded(app string) bool {
	l := licensing()
	if l == nil || AppNow(app) != AppOff {
		return false
	}
	remembers, ok := l.by.(interface{ NamedBefore(bundle string) bool })
	bundle := Bundles()[app]
	return ok && bundle != "" && remembers.NamedBefore(bundle)
}

// AnyAppAskedFor reports whether one of these apps is there, with a name of what is asked for:
// the log has it where the node only tells what would close.
func AnyAppAskedFor(apps []string, what string) bool {
	return appAskedFor(apps, what) == AppOn
}

func appAskedFor(apps []string, what string) AppAnswer {
	l := licensing()
	if l == nil {
		return AppOn
	}
	best := AppOff
	for _, app := range apps {
		switch l.answer(app) {
		case AppOn:
			return AppOn
		case AppUndecided:
			best = AppUndecided
		}
	}
	if l.onlyTell {
		tellOnce(strings.Join(apps, ","), what)
		return AppOn
	}
	return best
}

func (l *licensed) answer(app string) AppAnswer {
	permissionsMu.RLock()
	offer := appPermissions[app].Offer
	permissionsMu.RUnlock()
	switch offer {
	case Core, Own:
		return AppOn
	case Licensed:
	default:
		return AppOff
	}
	bundlesMu.RLock()
	bundle := bundleOf[app]
	bundlesMu.RUnlock()
	switch {
	case bundle == "":
		return AppOff
	case l.by == nil:
		return AppUndecided
	case l.by.Names(bundle):
		return AppOn
	case !l.by.Settled():
		return AppUndecided
	}
	return AppOff
}

// LicensedAppsNow is a name for the set of apps by license that are there, for whoever keeps an
// answer: it is another one on the day the set changes. Without a licensor it is "".
func LicensedAppsNow() string {
	l := licensing()
	if l == nil {
		return ""
	}
	if l.onlyTell {
		return "*"
	}
	bundles := slices.Compact(slices.Sorted(maps.Values(Bundles())))
	return strings.Join(slices.DeleteFunc(bundles, func(bundle string) bool { return l.by == nil || !l.by.Names(bundle) }), "|")
}

// tellAgain is how long the log says nothing more of the same.
const tellAgain = time.Hour

var (
	toldMu sync.Mutex
	told   = map[string]time.Time{}
)

func tellOnce(app, what string) {
	toldMu.Lock()
	last, before := told[app+" "+what]
	quiet := before && time.Since(last) < tellAgain
	if !quiet {
		told[app+" "+what] = time.Now()
	}
	toldMu.Unlock()
	if !quiet {
		slog.Warn("the license does not name this app: it would be closed, and is not while the node only tells", "app", app, "asked", what)
	}
}
