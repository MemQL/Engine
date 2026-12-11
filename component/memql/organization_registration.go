package memql

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	lang "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/baseparser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

var (
	organizationAppsMu sync.RWMutex
	organizationApps   = map[string]string{}
	appResourceName    = regexp.MustCompile(`^app:[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)
)

// RegisterOrganizationOwned binds a single app concept to the base app
// resource used for authorization in its owning account. Call it alongside
// the app's DSL registration, before the node starts.
func RegisterOrganizationOwned(concept, resource string) {
	concept = strings.TrimSpace(concept)
	domain, ok := guardedConceptDomain(concept)
	name := strings.TrimPrefix(concept, "v1:"+domain+":")
	if !ok || !baseparser.IsSimpleIdentifier(name) || memqldsl.IsCoreDomain(domain) || memqldsl.ValidateRuntimeDomainName(domain) != nil {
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
