package memql

// EVERY RIGHT OF AN APP HAS A PERMISSION.
//
// An app says in Go what its rights are called (auth.RegisterPermissions), and
// asks for them in its DSL. The two are written in two places, so a start
// compares them: a right without a permission could be ticked for nobody, and a
// permission that opens a misspelled right would open nothing.
//
// A right is an app's when its resource begins with "app:". Every other one is
// the engine's own, and belongs to no permission.
//
// ASKED FOR is what a loaded construct requires and what a shipped seed row
// gives to a role. The rows of the database are left out: one that an earlier
// version wrote is no reason to stop this one.
//
// A right that Go alone asks for is found through the seed row that gives it to a
// role. One that has neither a construct nor a seed row is not found here.
//
// A FOLDER MOUNTED FROM MEMQL_DSL_PATH IS LEFT OUT, its constructs and its rows. It
// brings DSL and no Go, so nothing in it can declare a permission, and the program
// was not built with it. So a permission that opens what a folder alone asks for
// opens nothing the program knows.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// appResourcePrefix begins the resource of every right that is an app's.
const appResourcePrefix = "app:"

// CheckAppPermissions compares the rights that the program's apps ask for with
// those that their permissions open, once the engine has loaded its tree. The
// error has every problem, sorted, one to a line. A node asks it as it starts,
// and not the load itself, which also serves programs that link no app.
func (e *MemQLEngine) CheckAppPermissions() error {
	askedBy, given := e.appRightsAskedFor()
	var problems []string
	for right, constructs := range askedBy {
		if _, _, opened := auth.PermissionThatOpens(right.Verb, right.Resource); !opened {
			slices.Sort(constructs)
			problems = append(problems, fmt.Sprintf("%s %s is asked for (%s), and no permission opens it",
				right.Verb, right.Resource, strings.Join(slices.Compact(constructs), ", ")))
		}
	}
	for right := range given {
		if _, _, opened := auth.PermissionThatOpens(right.Verb, right.Resource); !opened && askedBy[right] == nil {
			problems = append(problems, fmt.Sprintf("%s %s is given to a role, and no permission opens it", right.Verb, right.Resource))
		}
	}
	for _, app := range auth.Permissions() {
		for _, permission := range app.Permissions {
			for _, right := range permission.Opens {
				if strings.HasPrefix(right.Resource, appResourcePrefix) && askedBy[right] == nil && !given[right] {
					problems = append(problems, fmt.Sprintf("%s: permission %s opens %s %s, which nothing asks for",
						app.App, permission.ID, right.Verb, right.Resource))
				}
			}
		}
	}
	slices.Sort(problems)
	var all []error
	for _, problem := range problems {
		all = append(all, errors.New(problem))
	}
	return errors.Join(all...)
}

// appRightsAskedFor is the apps' rights that the program's constructs require,
// each with the names of those constructs, and the ones that its seeds give to a
// role.
func (e *MemQLEngine) appRightsAskedFor() (askedBy map[auth.VerbResource][]string, given map[auth.VerbResource]bool) {
	askedBy, given = map[auth.VerbResource][]string{}, map[auth.VerbResource]bool{}
	tree := memqldsl.Tree()
	mounted := func(origin string) bool {
		return memqldsl.SourceOf(tree, undecorateOrigin(origin)) == memqldsl.SourceRuntime
	}
	if e.functions != nil {
		e.functions.Range(func(_ string, fn *Function) bool {
			right := auth.VerbResource{
				Verb:     strings.TrimSpace(fn.RequiresCapability.Verb),
				Resource: strings.TrimSpace(fn.RequiresCapability.Resource),
			}
			if strings.HasPrefix(right.Resource, appResourcePrefix) && !mounted(fn.Origin) {
				askedBy[right] = append(askedBy[right], fn.Name)
			}
			return true
		})
	}
	shipped := slices.DeleteFunc(e.seeds.All(), func(def *SeedDefinition) bool { return def == nil || mounted(def.Origin) })
	for _, rights := range buildRbacCatalog(rbacRowsOf(shipped)).grants {
		for right := range rights {
			if strings.HasPrefix(right.Resource, appResourcePrefix) {
				given[right] = true
			}
		}
	}
	return askedBy, given
}
