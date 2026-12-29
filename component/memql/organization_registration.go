package memql

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	lang "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/baseparser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

var (
	organizationAppsMu sync.RWMutex
	organizationApps   = map[string]string{}
	kindsShown         = map[string]kindShown{}
	appPermissionName  = regexp.MustCompile(`^[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$`)
	appResourceName    = regexp.MustCompile(`^app:[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)
)

// RegisterOrganizationOwned binds a single app concept to the base app
// resource used for authorization in its owning account. Call it alongside
// the app's DSL registration, before the node starts.
func RegisterOrganizationOwned(concept, resource string) {
	concept = strings.TrimSpace(concept)
	if !namesAnAppConcept(concept) {
		panic(fmt.Sprintf("memql.RegisterOrganizationOwned: %q must name an app concept", concept))
	}
	if !appResourceName.MatchString(resource) || strings.Contains(resource, "/") {
		panic(fmt.Sprintf("memql.RegisterOrganizationOwned: %q must name one base app resource", resource))
	}
	if _, err := normalizeAccessApps([]string{resource}); err != nil {
		panic(fmt.Sprintf("memql.RegisterOrganizationOwned: %v", err))
	}
	organizationAppsMu.Lock()
	defer organizationAppsMu.Unlock()
	if _, exists := organizationApps[concept]; exists {
		panic(fmt.Sprintf("memql.RegisterOrganizationOwned: %s is already registered", concept))
	}
	organizationApps[concept] = resource
}

func namesAnAppConcept(concept string) bool {
	domain, ok := guardedConceptDomain(concept)
	name := strings.TrimPrefix(concept, "v1:"+domain+":")
	return ok && baseparser.IsSimpleIdentifier(name) && !memqldsl.IsCoreDomain(domain) && memqldsl.ValidateRuntimeDomainName(domain) == nil
}

// UnregisterOrganizationOwned removes a test's registration. Programs keep
// the registration for the life of the node.
func UnregisterOrganizationOwned(concept string) {
	organizationAppsMu.Lock()
	defer organizationAppsMu.Unlock()
	delete(organizationApps, strings.TrimSpace(concept))
}

func organizationApp(concept string) string {
	organizationAppsMu.RLock()
	defer organizationAppsMu.RUnlock()
	return organizationApps[concept]
}

func organizationReadResources() []string {
	organizationAppsMu.RLock()
	defer organizationAppsMu.RUnlock()
	resources := make([]string, 0, len(organizationApps))
	for _, resource := range organizationApps {
		resources = append(resources, resource)
	}
	sort.Strings(resources)
	return slices.Compact(resources)
}

// CheckOrganizationOwned checks the contract of every registered concept
// after loading DSL. A public or absent tier bypasses the SQL row predicate.
// A different account stamp could change the account after authorization.
func CheckOrganizationOwned(registry memorynodes.Registry) error {
	organizationAppsMu.RLock()
	names := slices.Collect(maps.Keys(organizationApps))
	organizationAppsMu.RUnlock()
	var issues []string
	for _, name := range names {
		var c *memorynodes.Concept
		if registry != nil {
			c, _ = registry.Get(name)
		}
		if c == nil {
			issues = append(issues, name+" is not loaded")
			continue
		}
		if !c.BelongsTo.AccountScoped() || !c.BelongsTo.Stated || c.RowAuthz == nil || c.RowAuthz.Tier == lang.RowAuthzPublic {
			issues = append(issues, name+" needs a stated account and a protected row authorization tier")
			continue
		}
		schema, err := decodedSchemaOf(c)
		if err != nil || schema.fields[lang.BelongsToAccountField].Type != "string" {
			issues = append(issues, name+" needs a string accountId")
		}
	}
	if len(issues) == 0 {
		return nil
	}
	sort.Strings(issues)
	return fmt.Errorf("organization ownership: %s", strings.Join(issues, "; "))
}

// kindShown is what an app says of who reads a kind where places decide: the permissions
// that show it, any of which is enough, or that a row is its owner's alone.
type kindShown struct {
	permissions []string // "campaigns/see"
	personal    bool
}

// RegisterShownBy names the permissions that show the rows of an app's kind where places
// decide. Any one of them is enough, and nobody reads the kind without. A kind that names
// none is shown by the read right of its app. Who writes the rows stays as it is, but
// a writer who is not shown the row is told no more of it than they wrote
// (shown_to_writer.go). A write guard's own words are the app's to choose. A builtin that asks
// for no right and changes something should not return rows of such a kind. Call it alongside
// the app's DSL registration, before the node starts.
//
// Where the kind states its account and its rule shares a row with the people of it, the
// rule goes on deciding about the rows. Of any other kind whoever has the permission reads
// every row that names no other account than the primary one.
func RegisterShownBy(concept string, permissions ...string) {
	if len(permissions) == 0 {
		panic(fmt.Sprintf("memql.RegisterShownBy: %s names no permission", concept))
	}
	for _, permission := range permissions {
		if !appPermissionName.MatchString(permission) {
			panic(fmt.Sprintf("memql.RegisterShownBy: %s: %q must name a permission as app/id", concept, permission))
		}
	}
	registerKindShown("memql.RegisterShownBy", concept, kindShown{permissions: slices.Clone(permissions)})
}

// RegisterPersonal says that a row of an app's kind is for its owner alone where places
// decide. Nobody else reads or writes it, the Owner of the instance included, and it stays
// theirs. An app that has to change one for somebody else writes as the instance, after it has
// asked for its permission. The kind needs a row rule that names the field with its owner, and
// @serverWritten or a write guard against a new row in somebody else's name.
func RegisterPersonal(concept string) {
	registerKindShown("memql.RegisterPersonal", concept, kindShown{personal: true})
}

// onesOwnKinds are the Engine's own kinds of which a row is one person's alone: what they note
// of their customers, and what they uploaded. Their row rules say who reads them. Where places
// decide nobody else makes, changes or hands on a row of them, the Owner included.
var onesOwnKinds = map[string]bool{conceptIdentityAccount: true, "v1:common:attachment": true}

// IsPersonal reports whether a row of a kind is its owner's alone: an app has said so
// (RegisterPersonal), or it is one of the Engine's own.
func IsPersonal(concept string) bool {
	shown, _ := readersSaid(concept)
	return shown.personal || onesOwnKinds[strings.TrimSpace(concept)]
}

func registerKindShown(caller, concept string, shown kindShown) {
	concept = strings.TrimSpace(concept)
	if !namesAnAppConcept(concept) {
		panic(fmt.Sprintf("%s: %q must name an app concept", caller, concept))
	}
	organizationAppsMu.Lock()
	defer organizationAppsMu.Unlock()
	if _, exists := kindsShown[concept]; exists {
		panic(fmt.Sprintf("%s: %s has said already who reads it", caller, concept))
	}
	kindsShown[concept] = shown
}

// UnregisterShown removes a test's RegisterShownBy or RegisterPersonal. Programs keep the
// registration for the life of the node.
func UnregisterShown(concept string) {
	organizationAppsMu.Lock()
	defer organizationAppsMu.Unlock()
	delete(kindsShown, strings.TrimSpace(concept))
}

func readersSaid(concept string) (shown kindShown, said bool) {
	organizationAppsMu.RLock()
	defer organizationAppsMu.RUnlock()
	shown, said = kindsShown[strings.TrimSpace(concept)]
	return shown, said
}

// kindsThatSay is every kind that says who reads it.
func kindsThatSay() []string {
	organizationAppsMu.RLock()
	defer organizationAppsMu.RUnlock()
	return slices.Collect(maps.Keys(kindsShown))
}

// sharedWithOneAccount reports whether the field of account= holds one account, or there is
// none. A list can name another account beside the primary one, and a row is either shown to
// the organization or not.
func sharedWithOneAccount(c *memorynodes.Concept) bool {
	field := strings.TrimSpace(c.RowAuthz.Account)
	if field == "" {
		return true
	}
	schema, err := decodedSchemaOf(c)
	return err == nil && schema.fields[field].Type == "string"
}

// CheckShownBy checks every kind that says who reads it, after loading DSL: it is loaded, its
// row rule is one that a permission or an owner can stand for, and its permissions are
// declared.
func CheckShownBy(registry memorynodes.Registry) error {
	organizationAppsMu.RLock()
	kinds := maps.Clone(kindsShown)
	organizationAppsMu.RUnlock()
	declared := map[string]bool{}
	for _, app := range auth.Permissions() {
		for _, permission := range app.Permissions {
			declared[app.App+"/"+permission.ID] = true
		}
	}
	var issues []string
	for name, shown := range kinds {
		for _, permission := range shown.permissions {
			if !declared[permission] {
				issues = append(issues, fmt.Sprintf("%s is shown by %s, which no app declares", name, permission))
			}
		}
		var c *memorynodes.Concept
		if registry != nil {
			c, _ = registry.Get(name)
		}
		switch {
		case c == nil:
			issues = append(issues, name+" is not loaded")
		case c.RowAuthz == nil || c.RowAuthz.Tier == lang.RowAuthzPublic || c.RowAuthz.Tier == lang.RowAuthzGranted:
			issues = append(issues, name+" needs a row rule that is not public and follows no relationship")
		case shown.personal && (c.RowAuthz.Tier != lang.RowAuthzOwned || strings.TrimSpace(c.RowAuthz.Owner) == "" || strings.TrimSpace(c.RowAuthz.Owner) == lang.RowAuthzSelfOwnedField):
			issues = append(issues, name+" is personal and needs a row rule that names the field with its owner")
		case !sharedWithOneAccount(c):
			issues = append(issues, name+" needs a row rule whose account= names one account and no list")
		}
	}
	if len(issues) == 0 {
		return nil
	}
	sort.Strings(issues)
	return fmt.Errorf("who reads a kind: %s", strings.Join(issues, "; "))
}
