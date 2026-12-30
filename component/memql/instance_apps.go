package memql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// The apps that this instance has (component/auth, instance_apps.go), asked about the kinds
// and the constructs of an app. Where a licensor is named and an app is not there, whoever goes
// by a place reads no row of it and changes none, the Owner neither, and no right of it is
// theirs. Work of the server that is in nobody's name is not asked here. Nothing is deleted.

// ErrNotLicensed answers whoever asks for something of an app that this instance has not. It
// is no question of permissions: nobody there has it.
var ErrNotLicensed = &BuiltinRefusal{
	Status:   9, // FailedPrecondition
	Code:     "not_licensed",
	Sentence: "this app is not part of what this instance has; the Owner or a Manager can say more",
}

// errAppEnded is ErrNotLicensed (errors.Is) where the instance has had the app.
var errAppEnded error = endedApp{&BuiltinRefusal{
	Status:   ErrNotLicensed.Status,
	Code:     ErrNotLicensed.Code,
	Sentence: "this app is no longer part of what this instance has; nothing was deleted, and the Owner or a Manager can say more",
}}

type endedApp struct{ *BuiltinRefusal }

func (e endedApp) Unwrap() []error { return []error{e.BuiltinRefusal, ErrNotLicensed} }

// NotLicensed is ErrNotLicensed for one of these apps, and says that nothing was deleted if the
// instance has had it.
func NotLicensed(apps ...string) error {
	if slices.ContainsFunc(apps, auth.AppEnded) {
		return errAppEnded
	}
	return ErrNotLicensed
}

// appsOfKind is the apps that a kind is of, any of which is enough: those whose permissions
// show it, else the one that it is filed under, else that of its folder. It is empty for the
// Engine's own kinds, for those of a mounted folder, which are the instance's own, and for what
// a builtin makes up.
func appsOfKind(concept string) []string {
	if shown, said := readersSaid(concept); said && !shown.personal {
		var apps []string
		for _, permission := range shown.permissions {
			app, _, _ := strings.Cut(permission, "/")
			apps = append(apps, app)
		}
		slices.Sort(apps)
		return slices.Compact(apps)
	}
	if resource := organizationApp(concept); resource != "" {
		return []string{auth.AppOfResource(resource)}
	}
	if domain, ok := guardedConceptDomain(concept); ok && memqldsl.IsPackDomain(domain) {
		return []string{auth.AppOfFolder(domain)}
	}
	return nil
}

// kindIsOff reports whether a kind is of an app that this instance has not, for whoever goes
// by a place.
func kindIsOff(ctx context.Context, concept string) bool {
	if !auth.LicensorNamed() || !goesByPlace(ctx) {
		return false
	}
	apps := appsOfKind(concept)
	return len(apps) > 0 && !auth.AnyAppAskedFor(apps, concept)
}

// RefuseOffKind refuses a write of such a kind, and a tool that reads its rows itself.
func RefuseOffKind(ctx context.Context, concept string) error {
	if kindIsOff(ctx, concept) {
		return refusedAsOff(ctx, appsOfKind(concept)...)
	}
	return nil
}

// refuseOffKinds refuses a read that is for rows of such kinds alone. They would be shown none,
// which looks as if there were none. Of any other read the rows are left out (rowAuthzReadTerms,
// rowAuthzAdmitsMode).
func (e *MemQLEngine) refuseOffKinds(ctx context.Context, plan *QueryPlan) error {
	if !auth.LicensorNamed() || !goesByPlace(ctx) {
		return nil
	}
	kinds := kindsReached(plan.Root, e.specBody)
	if bound := strings.TrimSpace(plan.BoundConcept); bound != "" {
		kinds = kindReach{names: []string{bound}}
	}
	if kinds.every || len(kinds.names) == 0 || slices.ContainsFunc(kinds.names, func(kind string) bool { return !kindIsOff(ctx, kind) }) {
		return nil
	}
	var apps []string
	for _, kind := range kinds.names {
		apps = append(apps, appsOfKind(kind)...)
	}
	return refusedAsOff(ctx, apps...)
}

// refusedAsOff is NotLicensed for whoever has a place. Nobody else is told which apps there are:
// they have no place, also where work is done in the name of somebody who left.
func refusedAsOff(ctx context.Context, apps ...string) error {
	if err := AskForAPlace(ctx); err != nil {
		return err
	}
	return NotLicensed(apps...)
}

// refuseOffRight refuses a right of an app that this instance has not. Whoever has no place is told
// nothing of the apps: they have no right at all.
func refuseOffRight(ctx context.Context, subject auth.Subject, right CapabilityRequirement, name string) error {
	if !auth.LicensorNamed() || !subject.GoesByPlace() {
		return nil
	}
	if app, _, ok := auth.PermissionThatOpens(right.Verb, right.Resource); ok && auth.HasAPlace(ctx, subject) && !auth.AnyAppAskedFor([]string{app}, name) {
		return NotLicensed(app)
	}
	return nil
}

// CheckLicensedApps says which app of this program has not said whether it is core, by license
// or an instance's own. A node with a licensor asks as it starts, so that no app is there by
// accident. The error has every problem, sorted, one to a line. A mounted folder is left out:
// it is the instance's own.
func CheckLicensedApps() error {
	offers, bundles := map[string]auth.Offer{}, auth.Bundles()
	for _, app := range auth.Permissions() {
		offers[app.App] = app.Offer
	}
	var problems []string
	for app, offer := range offers {
		if offer == auth.Licensed && bundles[app] == "" {
			problems = append(problems, fmt.Sprintf("%s is by license, and in no bundle (auth.RegisterBundle)", app))
		}
	}
	for app, bundle := range bundles {
		if offers[app] != auth.Licensed {
			problems = append(problems, fmt.Sprintf("%s is in the bundle %s, and no app by license", app, bundle))
		}
	}
	for _, resource := range organizationReadResources() {
		if offers[auth.AppOfResource(resource)] == 0 {
			problems = append(problems, fmt.Sprintf("%s has kinds, and is of no app that has declared itself (auth.RegisterPermissions)", resource))
		}
	}
	appOf := map[string]string{}
	for _, app := range auth.Permissions() {
		for _, permission := range app.Permissions {
			for _, right := range permission.Opens {
				if other := appOf[right.Resource]; other != "" && other != app.App {
					problems = append(problems, fmt.Sprintf("%s is of %s and of %s", right.Resource, min(app.App, other), max(app.App, other)))
				}
				appOf[right.Resource] = app.App
			}
		}
	}
	for _, folder := range memqldsl.PackDomains() {
		if offers[auth.AppOfFolder(folder)] == 0 {
			problems = append(problems, fmt.Sprintf("the folder %s is of no app that has declared itself (auth.RegisterPermissions, auth.RegisterAppFolder)", folder))
		}
	}
	slices.Sort(problems)
	problems = slices.Compact(problems)
	var all []error
	for _, problem := range problems {
		all = append(all, errors.New(problem))
	}
	return errors.Join(all...)
}
