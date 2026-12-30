package memql

// `@requiresCapability("<verb>", "<resource>")` -- THE SIBLING OF
// `@requiresRank`.
//
// A RANK IS A FLOOR AND A CAPABILITY IS A GRANT, and the distinction is the
// whole reason this exists beside requires_rank.go rather than inside it.
// "developer and above" is a statement about the ladder and stays true however
// the cluster's roles are edited; "holds update on principal" is a statement
// about what a role was given, and a cluster may hold one without the other --
// developer ranks 300 above admin's 200 and holds strictly fewer principal
// verbs, so the two questions have opposite answers on the pair that matters
// most.
//
// WHY NOT A SPEC THAT COMPARES ROLE NAMES. A spec comparing the actor's role
// STRING against one or three literals has three problems, each of which this
// annotation removes:
//
//   - a slug comparison cannot see a custom role at all. `role == "admin"` is
//     false for a rank-250 role holding every principal verb, so every custom
//     role is refused every surface such a spec gates, whatever it holds.
//   - the names go stale silently: a spec named as a floor can be a
//     three-value set.
//   - a misspelled spec name is a missing conjunct nothing notices, while a
//     misspelled resource here refuses BOOT. That is the argument
//     @requiresRank makes, applied to the other half of the model.
//
// IT GATES WHO MAY CALL, NEVER WHICH ROWS COME BACK. @rowAuthz keeps that job,
// exactly as it does beside @requiresRank.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// CodeCapabilityNotHeld is the STABLE CODE a capability refusal carries, and
// it leads the refusal's sentence as `<code>: <detail>`, so a client can read
// the code out of it. A client may hide a control whose part the effective set
// does not hold; a call that reaches the engine anyway -- a stale page, a
// grant revoked mid-session, a deep link -- is refused here, and the code is
// what lets the client print its own copy beside the control rather than a
// neutral "something refused this" heading. The detail after the code names
// the requirement and the caller's role and nothing else, for the reasons the
// refusal below states.
const CodeCapabilityNotHeld = "capability_not_held"

// ErrCapabilityNotHeld is the refusal's identity: every capability refusal
// wraps it, so a transport matches it with errors.Is and answers with
// CodeCapabilityNotHeld rather than reading the sentence. Its text is the code,
// so the sentence reads exactly as it always has.
var ErrCapabilityNotHeld = errors.New(CodeCapabilityNotHeld)

// CapabilityRequirement is one (verb, resource) pair a construct requires.
//
// The zero value means "no requirement", which is what nearly every construct
// carries -- so the emptiness test is `Verb == "" && Resource == ""` and a
// HALF-filled value is a load error rather than a weaker requirement. The
// parser stores @requiresCapability's arguments as a list, so a one-argument
// form is exactly what a typo produces, and reading it as half a requirement
// would gate on nothing while still looking like a gate.
type CapabilityRequirement struct {
	Verb     string
	Resource string
}

// declared reports whether a requirement was stated at all.
func (r CapabilityRequirement) declared() bool {
	return strings.TrimSpace(r.Verb) != "" || strings.TrimSpace(r.Resource) != ""
}

// complete reports whether both halves are present.
func (r CapabilityRequirement) complete() bool {
	return strings.TrimSpace(r.Verb) != "" && strings.TrimSpace(r.Resource) != ""
}

func (r CapabilityRequirement) String() string {
	return r.Verb + " on " + r.Resource
}

// refuseBelowRequiredCapability enforces a construct's `@requiresCapability`.
//
// FAILS CLOSED IN BOTH UNRESOLVABLE DIRECTIONS, exactly as its rank sibling
// does. A caller whose role holds nothing is refused; a requirement that is
// half-declared is refused for EVERYONE rather than treated as no requirement,
// which would be a gate that admits the whole cluster. The load-time check
// below is what makes the second case unreachable in a booted engine -- this is
// its runtime backstop, not a duplicate of it.
func (e *MemQLEngine) refuseBelowRequiredCapability(ctx context.Context, fn *Function, name string, arguments ...map[string]any) error {
	if fn == nil {
		return nil
	}
	_, right := fn.asks()
	return e.refuseWithoutRight(ctx, right, name, builtinKey(fn))
}

// refuseWithoutRight is the rule of both gates. name is how the call names the construct, and
// builtin its whole name where it is one, which says whether it is open by place.
func (e *MemQLEngine) refuseWithoutRight(ctx context.Context, required CapabilityRequirement, name, builtin string) error {
	if !required.declared() {
		return nil
	}
	// INTERNAL ORIGIN passes, for the reason it passes the rank gate and the
	// @serverOnly gate: trusted server-side Go stamped for one call is not a
	// principal, and these rules govern principals. An automation that must
	// call a gated construct on a user's behalf stamps origin exactly as it
	// does for @serverOnly.
	if auth.OriginFromContext(ctx).IsInternal() {
		return nil
	}
	if !required.complete() {
		return fmt.Errorf(
			"%q declares @requiresCapability(%q, %q), which is half a requirement. "+
				"Refusing the call rather than treating an incomplete grant as no grant, "+
				"which would admit every caller",
			name, required.Verb, required.Resource)
	}
	// THE ACTOR-SHAPED QUESTION: the subject is the verified
	// caller plus their memoised memberships, and CapableFor overlays the
	// actor's group and user grants on the role catalog's answer. A person
	// handed an app their role lacks is admitted here; a person barred from
	// one their role holds is refused here.
	subject, ok := e.subjectFor(ctx)
	if !ok {
		return fmt.Errorf(
			"%q requires the %s capability and this call carries no caller identity",
			name, required)
	}
	// The app before the permission: nobody is sent to ask for one that would not help. The handler
	// of what is open by place asks for it, since not all that it shows is of the app of this right.
	byPlace := subject.GoesByPlace() && isOpenByPlace(builtin, required)
	if !byPlace {
		if err := refuseOffRight(ctx, subject, required, name); err != nil {
			return err
		}
	}
	if auth.CapableFor(ctx, subject, required.Verb, required.Resource) {
		return nil
	}
	// Where places decide, nobody but the Owner has a right to write data that is open to
	// every call. A construct that asks for the one to create it is there for whoever has a
	// place, and leaves the rest to the rule of the row: somebody's own access tokens are
	// everybody's. It lends nothing (insideAction), so it writes no more than that rule lets it.
	if required.Verb == auth.VerbCreate && required.Resource == auth.ResourceData && subject.GoesByPlace() && auth.HasAPlace(ctx, subject) {
		return nil
	}
	// Where places decide, a builtin that is open by place is there for whoever reads data by
	// their standing (RegisterOpenByPlace).
	if byPlace && auth.CapableFor(ctx, subject, auth.VerbRead, auth.ResourceData) {
		return nil
	}
	// The refusal names the requirement and the caller's own role, because the
	// person reading it is usually an operator wondering why a screen is empty.
	// It does NOT name who could do it: that is a directory disclosure on a
	// refusal path, and the rank sibling follows the same rule. Nor does it say
	// which level refused -- a deny is a decision about a person, and naming it
	// on the refusal path would tell them somebody singled them out.
	return fmt.Errorf(
		"%w: %q requires the %s capability; the caller (role %q) does not hold it",
		ErrCapabilityNotHeld, name, required, string(subject.Role))
}

// refusePlanBelowRequiredCapability enforces every requirement a plan
// collected.
//
// BOTH HALVES, NOT ONE. A requirement enforced only on the direct call is
// bypassed by a query that EXPANDS the gated construct, which is the hole
// refusePlanBelowRequiredRank exists to close for ranks. Sorted, so a query
// expanding two gated constructs names the same one in its refusal every time.
func (e *MemQLEngine) refusePlanBelowRequiredCapability(ctx context.Context, plan *QueryPlan) error {
	if plan == nil || len(plan.RequiredCapabilities) == 0 {
		return nil
	}
	names := make([]string, 0, len(plan.RequiredCapabilities))
	for name := range plan.RequiredCapabilities {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := e.refuseWithoutRight(ctx, plan.RequiredCapabilities[name], name, plan.RequiredBuiltins[name]); err != nil {
			return err
		}
	}
	return nil
}

// refuseBuiltinBelowRequiredCapability is the builtin entry point's half of
// refuseBelowRequiredCapability: resolve the construct the call will run and
// enforce what IT declares.
//
// FAILS CLOSED ON A NAME IT CANNOT RESOLVE. The construct judged is the one the
// call resolved to (expr.Construct, its registry key) or, for a call that was
// not resolved through the registry, the one construct its name resolves to
// (exactly, or through a builtin's @alias). A name that resolves to nothing, or
// to more than one construct, is refused: requirements belong to a construct,
// and a gate that cannot say which construct runs cannot say whose
// requirements apply. So is a construct whose executor is not the one the call
// dispatches to -- the requirements judged must be those of what runs. The
// engine's own introspection builtins (`concepts`, `functions`, `help`) are
// registered constructs and resolve like any other.
//
// @serverOnly is judged here too: this is the one seam every builtin execution
// crosses, including a top-level call parsed without the function validator.
//
// It answers the construct that it judged, whose right the call then runs with (insideAction).
func (e *MemQLEngine) refuseBuiltinBelowRequiredCapability(ctx context.Context, expr *BuiltinFunctionExpression) (*Function, error) {
	if expr == nil {
		return nil, fmt.Errorf("builtin call is nil")
	}
	fn, key, err := e.resolveBuiltinConstruct(expr)
	if err != nil {
		return nil, err
	}
	if fn.ServerOnly && !auth.OriginFromContext(ctx).IsInternal() {
		return nil, fmt.Errorf("function %q is server-only and cannot be called by a client", key)
	}
	if err := e.refuseBelowRequiredCapability(ctx, fn, key, expr.Args); err != nil {
		return nil, err
	}
	return fn, nil
}

// resolveBuiltinConstruct answers the one construct a builtin call runs, and
// the registry key it is held under, or the refusal that says why there is no
// one construct.
func (e *MemQLEngine) resolveBuiltinConstruct(expr *BuiltinFunctionExpression) (*Function, string, error) {
	name := strings.TrimSpace(expr.Name)
	if e == nil || e.functions == nil {
		return nil, "", fmt.Errorf("builtin %q cannot be checked: no function registry is loaded, so the construct it runs is unknown", name)
	}
	var fn *Function
	if key := strings.TrimSpace(expr.Construct); key != "" {
		found, ok := e.functions.Lookup(key)
		if !ok || found == nil || BuiltinConstructKey(found) != key {
			return nil, "", fmt.Errorf("builtin %q resolved to %q, which is not a registered construct; refusing a call whose requirements cannot be read", name, key)
		}
		fn = found
	} else {
		if name == "" {
			return nil, "", fmt.Errorf("builtin call names no construct")
		}
		if held := namespacesDeclaring(e.functions, name); len(held) > 1 {
			return nil, "", fmt.Errorf("refusing builtin %q: the name is declared in %d namespaces (%s), so the construct this call runs is not one construct -- name it as <namespace>.%s",
				name, len(held), strings.Join(held, ", "), name)
		}
		found, ok := e.lookupBuiltinFunction(name)
		if !ok || found == nil {
			return nil, "", fmt.Errorf("builtin %q is not a registered construct; refusing a call whose requirements cannot be read", name)
		}
		fn = found
	}
	if !fn.IsBuiltin() {
		return nil, "", fmt.Errorf("%q is not a builtin", BuiltinConstructKey(fn))
	}
	if exec := strings.TrimSpace(expr.Executor); exec != "" && !strings.EqualFold(exec, strings.TrimSpace(fn.Executor)) {
		return nil, "", fmt.Errorf("builtin %q dispatches to executor %q, but the construct it resolved to (%s) binds %q; refusing a call whose requirements are not those of what runs",
			name, exec, BuiltinConstructKey(fn), fn.Executor)
	}
	return fn, BuiltinConstructKey(fn), nil
}

// namespacesDeclaring lists the registry keys holding the bare name, sorted.
func namespacesDeclaring(fns *FunctionRegistry, bare string) []string {
	if fns == nil || strings.Contains(bare, constructKeySeparator) {
		return nil
	}
	var out []string
	for _, key := range fns.Names() {
		if _, name := SplitConstructKey(key); name == bare {
			out = append(out, key)
		}
	}
	return out
}

// validateRequiresCapabilitySlugs is the LOAD-time half: every declared
// requirement must name one of the five verbs and a resource this cluster's
// catalog knows.
//
// THIS IS WHY IT IS AN ANNOTATION rather than a spec conjunct, the same
// argument @requiresRank makes. A misspelled spec name is a missing conjunct
// nothing notices; a misspelled resource here refuses boot, with the list in
// the message so the author does not have to grep the seeds for it.
//
// THE RESOURCE VOCABULARY IS OPEN BY DESIGN, which is why the known set is read
// from the CATALOG when one is readable and from the engine's own constants
// otherwise. v1:rbac:capability documents resourceType as "an open string (not
// a closed enum) so product layers can introduce their own resource kinds
// without an engine change" -- so a bundle that seeds a resource kind of its
// own and gates a construct on it must load, and it does, as soon as its
// seeds are readable. On a FIRST boot, where the catalog is being seeded by the
// very startup this validates, the core constants answer -- which is exactly
// the shape validateRequiresRankSlugs already uses for the base ladder.
func (e *MemQLEngine) validateRequiresCapabilitySlugs(ctx context.Context, fns *FunctionRegistry) []error {
	if fns == nil {
		return nil
	}
	verbs := knownVerbs()
	resources := e.knownResources(ctx)

	var problems []error
	names := make([]string, 0)
	byName := map[string]*Function{}
	fns.Range(func(name string, fn *Function) bool {
		if fn != nil && fn.RequiresCapability.declared() {
			names = append(names, name)
			byName[name] = fn
		}
		return true
	})
	// Sorted so a boot failure names the same construct every time; map order
	// would make one broken declaration look like a flaky build.
	sort.Strings(names)
	for _, name := range names {
		required := byName[name].RequiresCapability
		if !required.complete() {
			problems = append(problems, fmt.Errorf(
				"%s declares @requiresCapability(%q, %q), which is half a requirement. "+
					"It takes exactly two arguments -- a verb and a resource -- and an "+
					"incomplete one would gate on nothing while still reading like a gate. "+
					"Verbs: %s. Resources: %s",
				name, required.Verb, required.Resource,
				strings.Join(verbs, ", "), strings.Join(resources, ", ")))
			continue
		}
		if !vocabularyHas(verbs, strings.TrimSpace(required.Verb)) {
			problems = append(problems, fmt.Errorf(
				"%s declares @requiresCapability(%q, ...), which is not one of the five verbs. "+
					"The verb set is CLOSED and uniform across every resource. Verbs: %s",
				name, required.Verb, strings.Join(verbs, ", ")))
			continue
		}
		if !vocabularyHas(resources, strings.TrimSpace(required.Resource)) {
			problems = append(problems, fmt.Errorf(
				"%s declares @requiresCapability(..., %q), which names no resource any role in "+
					"this cluster holds a grant on. A requirement no role can satisfy refuses "+
					"every caller, so this refuses to load rather than gating a surface into "+
					"silence. Resources: %s",
				name, required.Resource, strings.Join(resources, ", ")))
		}
	}
	return problems
}

// knownVerbs is the closed five, sorted for a stable diagnostic.
func knownVerbs() []string {
	out := []string{
		auth.VerbCreate, auth.VerbDelete, auth.VerbExecute, auth.VerbRead, auth.VerbUpdate,
	}
	sort.Strings(out)
	return out
}

// coreResources is what the engine's own rights are on.
var coreResources = []string{
	auth.ResourceAdmission, auth.ResourceConstruct, auth.ResourceData,
	auth.ResourceDeployment, auth.ResourceGroup, auth.ResourcePrincipal, auth.ResourceRole,
}

// knownResources reads the resource kinds any role holds a grant on.
//
// THREE SOURCES, UNIONED. The seed DECLARATIONS the tree loads (e.seeds, read
// before this check runs at Init); the installed CATALOG, when one is; and
// the engine's core constants. The first is what makes "a part exists by
// being seeded on at least one role" true on a FIRST BOOT: the rows the
// catalog is built from are materialized by the very startup this validates,
// so a check reading only the catalog would refuse every `app:<name>/<part>`
// declaration on a first boot -- constructs skipped, strict boot refused --
// while passing on a cluster that had booted once. The declaration is the
// source of truth and it is readable with no store at all, which is also what
// lets a bundle mounted at MEMQL_DSL_PATH gate on a resource kind its own
// seeds name. The catalog stays in the union for a resource a runtime-authored
// custom role holds that no seed declares.
func (e *MemQLEngine) knownResources(_ context.Context) []string {
	seen := map[string]bool{}
	if e != nil && e.seeds != nil {
		for _, def := range e.seeds.All() {
			if def == nil || def.UseConcept != "capability" {
				continue
			}
			if r := strings.TrimSpace(def.Body.fields["resourceType"].str); r != "" {
				seen[r] = true
			}
		}
	}
	if cat := auth.InstalledCapabilityCatalog(); cat != nil {
		if lister, ok := cat.(interface{ Slugs() []string }); ok {
			for _, slug := range lister.Slugs() {
				for _, vr := range cat.Grants(slug) {
					if r := strings.TrimSpace(vr.Resource); r != "" {
						seen[r] = true
					}
				}
			}
		}
	}
	// The core vocabulary is ALWAYS included, catalog or not. It is what the
	// engine's own constructs name, and a first boot -- where the catalog is
	// being seeded by this very startup -- would otherwise refuse every one of
	// them.
	for _, r := range coreResources {
		seen[r] = true
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// vocabularyHas is a membership test over a sorted diagnostic list.
func vocabularyHas(vocabulary []string, value string) bool {
	for _, s := range vocabulary {
		if s == value {
			return true
		}
	}
	return false
}
