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
// (AppAt), or goes on.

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
	// Names reports whether the license names a bundle at a moment.
	Names(bundle string, at time.Time) bool
	// Settled reports whether a no is a no. Before the first fetch had its chance it is not.
	Settled(at time.Time) bool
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
// opens it, or that of its name. Whether anybody declared it is not said.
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

// InstanceHas reports whether this instance has an app at a moment. One that nobody declared
// it has not.
//
// The time of this node only goes forward here: a moment before one that was asked about is
// taken for that one, so a clock that is put back brings no app back until the node starts
// again.
func InstanceHas(app string, at time.Time) bool { return AppAt(app, at) == AppOn }

// AppAt is InstanceHas for work that is in nobody's name. While nothing is decided a person has
// the core apps, and what runs is left as it is.
func AppAt(app string, at time.Time) AppAnswer { return appAskedFor([]string{app}, app, at) }

// AnyAppAskedFor reports whether one of these apps is there, with a name of what is asked for:
// the log has it where the node only tells what would close.
func AnyAppAskedFor(apps []string, what string, at time.Time) bool {
	return appAskedFor(apps, what, at) == AppOn
}

func appAskedFor(apps []string, what string, at time.Time) AppAnswer {
	l := licensing()
	if l == nil {
		return AppOn
	}
	at = notBefore(at)
	best := AppOff
	for _, app := range apps {
		switch l.answer(app, at) {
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

func (l *licensed) answer(app string, at time.Time) AppAnswer {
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
	case l.by.Names(bundle, at):
		return AppOn
	case !l.by.Settled(at):
		return AppUndecided
	}
	return AppOff
}

// LicensedAppsAt is a name for the set of apps by license that are there, for whoever keeps an
// answer: it is another one on the day the set changes. Without a licensor it is "".
func LicensedAppsAt(at time.Time) string {
	l := licensing()
	if l == nil {
		return ""
	}
	if l.onlyTell {
		return "*"
	}
	at = notBefore(at)
	bundles := slices.Compact(slices.Sorted(maps.Values(Bundles())))
	return strings.Join(slices.DeleteFunc(bundles, func(bundle string) bool { return l.by == nil || !l.by.Names(bundle, at) }), "|")
}

// THE CLOCK. latest is the latest time that this node has read off it.
var (
	readClock = time.Now
	clockMu   sync.Mutex
	latest    time.Time
)

// notBefore is a moment, or the latest that the clock has shown if that is later. Of what the
// caller says nothing is kept.
func notBefore(at time.Time) time.Time {
	now := readClock().Round(0) // the wall clock, which can be put back
	clockMu.Lock()
	defer clockMu.Unlock()
	if now.After(latest) {
		latest = now
	}
	if at = at.Round(0); at.Before(latest) {
		return latest
	}
	return at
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
