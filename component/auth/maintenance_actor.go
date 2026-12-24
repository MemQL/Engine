package auth

import (
	"sort"
	"strings"
)

// The CLUSTER'S MAINTENANCE PRINCIPAL (memql#4366 / memql#4406).
//
// connector_actor.go says of itself: "This is the characterised internal
// actor memql#4366 asks for, FOR THIS CLASS OF WRITER ONLY." This is its
// sibling, for the other class the issue measured -- the engine's own
// housekeeping READS, which span every owner by definition.
//
// # The problem
//
// component/automations' contextWithSystemActor stamps RoleReader,
// deliberately: "system" is not in AllRoles, and Reader keeps
// actor.isClusterOwner FALSE for an absent caller (memql#2801). That is right
// for an automation acting on one user's data, and it is FATAL for a retention
// sweep.
//
// Once a swept concept declares an owned-tier @rowAuthz, the injected
// predicate compares each row's owner against `system:automation:<name>`,
// matches nothing, and the sweep retires nothing -- with no error, no log line,
// and every gate green. The retention window silently stops meaning anything.
// memql#4406 measured that and refused to declare the tier until this
// principal existed, because the alternative was to discover it in production
// as "why is this table not being pruned".
//
// # The decision: an identity, not an escape hatch
//
// The argument that settles it:
//
//	The alternative would be an escape hatch in the enforcement layer, which
//	is strictly worse -- a bypass is available to every caller that can reach
//	it, whereas an identity is only as powerful as the queries it is used for.
//
// So a listed automation runs as a NAMED synthetic cluster owner, and the
// queries it uses say so in their own filters (`actor.isClusterOwner==true`).
// That is what makes the arrangement legible at the read instead of only here,
// and it makes the failure mode loud: remove the principal and the query
// returns nothing, with the filter explaining why.
//
// # Why the list is compiled in and not a DSL annotation
//
// An `@maintenance` automation annotation was the obvious shape and is the
// wrong one. MEMQL_DSL_PATH mounts product DSL from disk at boot, so a DSL
// annotation conferring cluster-owner authority would let a product bundle
// grant ITSELF the cluster's maintenance principal -- privilege escalation by
// dropping a file into a volume. This list is compiled in, so a mounted bundle
// cannot reach it.
//
// It is also why MaintenanceActor being EXPORTED confers nothing: the authority
// comes from the list, never from the caller, so a name that is not on it gets
// nil however loudly it asks.
//
// # The principal is the ENGINE'S automation's, not a name's
//
// A name is something any author chooses, and the tree the engine loads holds
// more than the engine's own domains: every runtime domain mounted at
// MEMQL_DSL_PATH. So the list is never consulted with a name alone. It is
// asked with the automation's ORIGIN as the loader recorded it (AutomationOrigin,
// from the layer of the tree that served the file -- dsl.SourceOf), and only
// the engine's own tree answers. An automation of any other origin that carries
// a listed name runs as what its origin runs as: the ordinary system actor.
//
// # What keeps it small
//
// Every entry carries its reason, and TestMaintenanceAutomationsAreArgued pins
// the set -- an addition is a visible, argued change rather than a line in a
// map. Two properties an entry must have:
//
//   - The automation is ENGINE-OWNED (it lives in this repo's dsl/ tree). An
//     authored or product automation must never appear, and an automation of
//     any other origin that carries the same name is not granted (below).
//   - Its reads span owners BY NATURE -- a sweep, a cross-owner roll-up --
//     rather than merely finding an owner-scoped read inconvenient. The fix for
//     the latter is ContextWithUserActor at the call site, which borrows
//     exactly ONE owner's authority.

// maintenanceUserIdPrefix is the prefix of the synthetic UserId a maintenance
// principal carries.
//
// Distinct from `system:automation:` on purpose. The two principals differ in
// exactly the way that matters -- one is a cluster owner and one is a reader --
// so a `createdBy` stamp, an audit line and a log field all say which ran.
// Reusing the prefix would make the elevated case indistinguishable from the
// ordinary one in every stored record.
//
// It cannot collide with a real user id: ids are minted by the identity service
// and none carry this prefix.
const maintenanceUserIdPrefix = "system:maintenance:"

// maintenanceAutomations maps each automation that runs under the cluster's
// maintenance principal to WHY it needs one.
var maintenanceAutomations = map[string]string{
	"retireDeclaredConceptVersions": "the engine-owned hourly sweep applies each graph concept's declared retention across every owner, " +
		"verifying required archives before physical deletion. Its native handler requires a cluster owner even for a dry run; " +
		"the ordinary scheduled reader actor is refused before any policy can run",
	"reclaimClosedChunkSpace": "the engine-owned nightly closed-chunk compaction, which gives back the space retention deletes " +
		"leave inside closed MemoryNodes and SecretMemoryNodes chunks by rewriting at most one of them with reorder_chunk. " +
		"It reads no row through the graph -- it aggregates column sizes and rewrites storage as it stands -- so what needs " +
		"the principal is the native handler's own cluster-owner floor (it spends the installation's I/O and WAL, dry runs " +
		"included), which the ordinary scheduled reader actor would be refused by every night, leaving the space deletes " +
		"free in closed chunks never returned",
	"auditEventRetentionSweep": "retention sweep over v1:identity:auditEvent, which declares the clusterOwner " +
		"tier. This sweep is OBSERVATION-ONLY: it publishes a candidate COUNT, so an unauthorized read does not " +
		"fail, it reports zero -- and a retention window nobody enforces is indistinguishable from one with " +
		"nothing to do",
	"seedSelfAccount": "the boot seed for v1:accounts:account:self, whose concept declares the composite " +
		"owner tier. It reads existingSelfAccount to decide whether the owner's own company " +
		"has been created yet, and the row is CLUSTER-OWNED -- ownerUserId empty -- so the owned branch of the " +
		"tier can never match it and only the cluster-owner escape can see it at all. The failure this prevents " +
		"is sharper than a sweep's, and in the opposite direction: a narrowed read here does not skip " +
		"work, it reports the row ABSENT, and absent means CREATE. The seed would therefore re-run on every " +
		"boot forever and overwrite a person's edits to the row, which a seed must never do. " +
		"@createOnly on createClientAccount is the second guard, and it would hold -- but a probe that is " +
		"wrong on every call is not something to leave standing behind a guard",
	"bootstrapCluster": "the first start of a deployment, which writes v1:cluster:cluster:self once. It reads " +
		"existingCluster to decide whether the row is there, and the concept's rows are the deployment's own, read " +
		"from admin up: the ordinary reader actor would be answered none at every start. That reads as the row being " +
		"ABSENT, and absent means CREATE, as for seedSelfAccount: a restart would write the whole row again, with the " +
		"version of the node that happened to start",
	"pruneStaleClusterNodes": "the prune of nodes that left without saying so, every ten minutes. It reads every " +
		"node of the deployment that is not stopped through staleClusterNodes, and v1:cluster:node's rows are the " +
		"deployment's own, read from admin up. The ordinary reader actor would find none, so a node that is gone " +
		"would stay listed as healthy, with nothing said: a prune that finds nothing looks the same",
}

// AutomationOrigin is where an automation's definition came from, as the
// engine recorded it when it loaded the definition. It is never read from the
// automation's source.
//
// The zero value is AutomationOriginOther, so an automation built by any path
// that has not stated its origin is not the engine's.
type AutomationOrigin uint8

const (
	// AutomationOriginOther: anything that is not the engine's own tree -- a
	// runtime domain, an authored or a caller-supplied automation, or an
	// origin nobody recorded.
	AutomationOriginOther AutomationOrigin = iota
	// AutomationOriginEngine: the engine's own compiled-in dsl/ tree, or the
	// engine's own Go acting as one of that tree's automations.
	AutomationOriginEngine
)

// IsMaintenanceAutomation reports whether this automation runs under the
// cluster's maintenance principal: it is the engine's own and it is listed.
func IsMaintenanceAutomation(origin AutomationOrigin, name string) bool {
	if origin != AutomationOriginEngine {
		return false
	}
	_, ok := maintenanceAutomations[strings.TrimSpace(name)]
	return ok
}

// MaintenanceActor builds the AccessContext a listed engine automation runs
// under, or nil for any other origin and for any name that is not listed.
//
// RoleOwner is the whole point: the composite tier's escape is
// IsClusterOwner(), which is RoleOwner alone, and there is no other way past it
// (rowauthz_enforce.go). Returning nil rather than a reader keeps the decision
// here -- a caller cannot half-succeed into a principal that looks elevated and
// is not.
func MaintenanceActor(origin AutomationOrigin, automationName string) *AccessContext {
	name := strings.TrimSpace(automationName)
	if !IsMaintenanceAutomation(origin, name) {
		return nil
	}
	return &AccessContext{
		UserId: maintenanceUserIdPrefix + name,
		Role:   RoleOwner,
		// The mark IsMaintenancePrincipal decides on. Nothing but this
		// constructor can set it.
		minted: mintedAutomation{kind: mintedMaintenance, automation: name},
		// Not a principal, so the rank rules do not govern it (D4, epic
		// memql#4832). RoleOwner above is what buys the cluster-owner
		// escape; it is NOT a claim to rank 400, and without this flag a
		// rank-strict concept would read this actor as an owner writing a
		// PEER owner's row and refuse the sweep.
		Unranked: true,
		// And SYNTHETIC: this is the cluster acting, so it can never be a
		// row's owner. See AccessContext.Synthetic.
		Synthetic: true,
	}
}

// IsMaintenancePrincipal reports whether ac IS the maintenance principal of a
// listed automation -- the actor MaintenanceActor built -- as opposed to any
// actor that merely carries its id: it decides on the mark only MaintenanceActor
// sets, so a system actor named like the principal, or an AccessContext built by
// hand with its UserId, is not it. It answers from the principal a run actually
// holds, which the executor grants by origin, so a decision made from it is made
// from the origin too.
func IsMaintenancePrincipal(ac *AccessContext) bool {
	_, ok := maintenancePrincipalOf(ac)
	return ok
}

// IsMaintenancePrincipalOf reports whether ac is the maintenance principal of
// the named automation, and of no other.
func IsMaintenancePrincipalOf(ac *AccessContext, automationName string) bool {
	name, ok := maintenancePrincipalOf(ac)
	return ok && name == strings.TrimSpace(automationName)
}

// maintenancePrincipalOf answers the automation ac is the maintenance principal
// of.
func maintenancePrincipalOf(ac *AccessContext) (string, bool) {
	if ac == nil || ac.minted.kind != mintedMaintenance || !ac.Synthetic || !ac.IsClusterOwner() {
		return "", false
	}
	name := ac.minted.automation
	if ac.UserId != maintenanceUserIdPrefix+name {
		return "", false
	}
	if _, ok := maintenanceAutomations[name]; !ok {
		return "", false
	}
	return name, true
}

// automationUserIdPrefix is the prefix of an automation's ordinary actor's
// UserId. The prefix makes a log line legible; it is not what any decision
// reads (AccessContext.minted is).
const automationUserIdPrefix = "system:automation:"

// AutomationActor builds the ORDINARY actor an automation runs under when it
// is not granted the maintenance principal: the cluster acting as the
// automation, a reader. For an automation of the engine's own tree (origin
// AutomationOriginEngine) it carries the mark IsEngineAutomationActor decides
// on; for any other origin it carries none, so a handler that admits one of
// the engine's own automations admits no other automation of the same name.
func AutomationActor(origin AutomationOrigin, automationName string) *AccessContext {
	name := strings.TrimSpace(automationName)
	ac := &AccessContext{
		UserId: automationUserIdPrefix + name,
		Role:   RoleReader,
		// D4 (epic memql#4832): an automation's system actor is the cluster
		// acting, not a principal. Its role decides what it may reach; it is
		// not a rung, and the rank rules skip it.
		Unranked: true,
		// And SYNTHETIC: an automation is the cluster acting, so a row it
		// creates is not owned by the automation.
		Synthetic: true,
	}
	if origin == AutomationOriginEngine && name != "" {
		ac.minted = mintedAutomation{kind: mintedEngineAutomation, automation: name}
	}
	return ac
}

// IsEngineAutomationActor reports whether ac is the ordinary actor of the named
// automation of the engine's own tree, as AutomationActor minted it.
func IsEngineAutomationActor(ac *AccessContext, automationName string) bool {
	name := strings.TrimSpace(automationName)
	return ac != nil && name != "" && ac.minted.kind == mintedEngineAutomation &&
		ac.minted.automation == name && ac.UserId == automationUserIdPrefix+name && ac.Synthetic
}

// MaintenanceAutomationNames returns the listed automations, sorted. For gates
// and for an error message that has to state what the list holds.
func MaintenanceAutomationNames() []string {
	out := make([]string, 0, len(maintenanceAutomations))
	for name := range maintenanceAutomations {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// MaintenanceAutomationReason returns why an automation is on the list.
func MaintenanceAutomationReason(name string) string {
	return maintenanceAutomations[strings.TrimSpace(name)]
}
