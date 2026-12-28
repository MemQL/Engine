package auth

// RBAC model: the Go-side mirror of the DSL-defined role + capability model
// (dsl/rbac/, epic memql#2062). E1.5 (memql#2073) migrates the scattered,
// hardcoded role-constant checks in rbac.go to resolve through THIS single
// model -- a role's RANK plus its CAPABILITY set (verb x resourceType grants),
// matching the DSL base-role seeds (dsl/rbac/seeds.memql). The Can* helpers in
// rbac.go are reduced to thin adapters over roleCapability / roleRank here, so
// "what owner/developer/admin/writer/reader may do" has ONE definition that
// agrees with the DSL catalog (the load-tested source of truth).
//
// Legacy-slug reconciliation (the locked E1.5 decision):
//   - developer / admin / owner  -> the DSL base roles of the same slug.
//   - writer  -> the `user` (member) tier: read/write data plane (CanWrite),
//     read on the catalogs. Same capability profile as the base `user` role.
//   - reader  -> the `viewer` tier: read-only. A low-rank capability profile
//     below user; reads the data plane + catalogs, writes nothing.
//
// The capability sets below are byte-for-byte the grants authored as seeds in
// dsl/rbac/seeds.memql for owner/developer/admin/user, plus the viewer profile
// for the reader slug. A conformance test (rbac_model_test.go) pins that every
// legacy Can* result is preserved across all five slugs.

// verbResource is a (verb, resourceType) capability key. Verbs + resource
// types mirror the DSL v1:rbac:capability enum / vocabulary.
type verbResource struct {
	verb     string
	resource string
}

// Base ranks -- mirror dsl/rbac/seeds.memql (HIGHER == more privileged). The
// viewer tier (reader) sits below user; spaced so custom roles can slot in.
const (
	rankOwner     = 400
	rankDeveloper = 300
	rankAdmin     = 200
	rankUser      = 100 // the `user`/member tier (writer maps here)
	rankViewer    = 50  // the read-only tier (reader maps here)
	rankUnknown   = 0
)

// roleRank returns the numeric rank for a role slug, HIGHER == more
// privileged. Unknown slugs get rankUnknown (least privileged) so a gate that
// bounds "strictly below the actor" denies by default.
//
// READS THE CATALOG WHEN ONE IS INSTALLED (epic memql#5166, D1 and D2). The
// switch below is the seed's MIRROR and answers only before the rows are
// readable; with a catalog installed, a slug it does not carry ranks 0 rather
// than falling through -- see capability_catalog.go's header for why that
// fallback would be an escalation rather than a courtesy.
func roleRank(r Role) int {
	rank, _ := roleStanding(r)
	return rank
}

// roleStanding is roleRank together with whether this node knows the role at
// all, both from one catalog: a rank of 0 is a retired role's as well as that of
// one nobody has heard of.
func roleStanding(r Role) (rank int, known bool) {
	if PlacesDecide() {
		return standingByPlace(r)
	}
	return standingByRole(r)
}

// RankByRole is how high a role stands by its own rank, whether places decide or not. It
// is for the checks of what a tree says, which compare the words in it.
func RankByRole(role Role) int {
	rank, _ := standingByRole(role)
	return rank
}

func standingByRole(r Role) (rank int, known bool) {
	if rank, known, answered := catalogRank(string(r)); answered {
		return rank, known
	}
	switch r {
	case RoleOwner:
		return rankOwner, true
	case RoleDeveloper:
		return rankDeveloper, true
	case RoleAdmin:
		return rankAdmin, true
	case RoleWriter, seedSlugUser:
		return rankUser, true // writer -> member tier
	case RoleReader, seedSlugViewer:
		return rankViewer, true // reader -> viewer tier
	default:
		return rankUnknown, false
	}
}

// The seed's own slugs for the two tiers the user row names by alias
// (dsl/rbac/seeds.memql: `user` aliases writer, `viewer` aliases reader).
//
// THE MIRROR ANSWERS FOR EVERY NAME THE SEED GIVES A RUNG, slug and alias
// alike, because it is what a floor is validated against before the catalog is
// readable -- a first boot, and memqllint. Knowing only the aliases, it ranked
// "user" and "viewer" at 0, so @requiresRank("user") refused to load exactly
// until the seed it names had been written (memql#5438): the allowed-roles
// rewrite writes a list's lowest rung as the list spells it, and a list may
// spell it by the catalog's slug. TestEngineRankModelMatchesTheSeeds holds every
// seeded slug and alias to its seeded rank.
//
// They are NOT Role constants on purpose: the user row carries writer and
// reader, IsValidRole's mirror still answers for those five, and these two are
// named here only so a rank is found for them.
const (
	seedSlugUser   Role = "user"
	seedSlugViewer Role = "viewer"
)

// capabilitySets is THE SEED'S MIRROR, not the model (epic memql#5166, D1).
//
// It maps each legacy role slug to its grant set -- the (verb, resource) pairs
// the role holds -- and it mirrors the predefined seed grants in
// dsl/rbac/seeds.memql (owner/developer/admin/user) plus the viewer profile for
// reader. Until memql#5166 it WAS the model: every runtime gate resolved
// through it, so a custom role authored as data held nothing.
//
// It is now consulted only while no CapabilityCatalog is installed, which is a
// narrow and real window rather than a fallback anybody should design against:
// the identity node's gates run before the seed is readable, and a node whose
// database is unreachable still has to rank its five base slugs rather than
// ranking every principal at 0 and refusing the whole cluster its own rows.
var capabilitySets = map[Role]map[verbResource]bool{
	RoleOwner: setOf(
		// principal (user management) -- full.
		vr("read", "principal"), vr("create", "principal"), vr("update", "principal"), vr("delete", "principal"),
		// construct (authoring + inline).
		vr("create", "construct"), vr("update", "construct"), vr("delete", "construct"), vr("execute", "construct"),
		// data plane -- full.
		vr("read", "data"), vr("create", "data"), vr("update", "data"), vr("delete", "data"),
		// deployment, group, role.
		vr("execute", "deployment"),
		// `update` on group is what every group builtin but groupCreate
		// checks (epic memql#5165, D7). Placing somebody into a client's
		// group is an edit OF THE GROUP -- the person's own row is
		// untouched -- so it is not `update` on principal.
		vr("create", "group"), vr("update", "group"),
		vr("read", "role"), vr("create", "role"), vr("update", "role"), vr("delete", "role"),
		vr("create", "admission"),
	),
	RoleDeveloper: setOf(
		// engineering: authoring + inline + data + forward deploy -- and the
		// owner's people-work: every principal verb, groups, roles. An
		// owner stays out of reach through GovernPrincipal, not a missing verb.
		vr("read", "principal"), vr("create", "principal"), vr("update", "principal"), vr("delete", "principal"),
		vr("create", "construct"), vr("update", "construct"), vr("delete", "construct"), vr("execute", "construct"),
		vr("read", "data"), vr("create", "data"), vr("update", "data"), vr("delete", "data"),
		vr("execute", "deployment"),
		vr("create", "group"), vr("update", "group"),
		vr("read", "role"), vr("create", "role"), vr("update", "role"), vr("delete", "role"),
		// ADMISSION: may hand somebody a credential that lets them into this
		// cluster -- a user invitation or an enrolment link. Its own resource
		// rather than `create` on `principal`, so a custom role can invite
		// people without managing them (the resource vocabulary is open by
		// design: v1:rbac:capability documents resourceType as "an open
		// string (not a closed enum)").
		vr("create", "admission"),
	),
	RoleAdmin: setOf(
		// user-management: full principal verbs + group + data + deploy. NO authoring.
		vr("read", "principal"), vr("create", "principal"), vr("update", "principal"), vr("delete", "principal"),
		vr("read", "construct"),
		vr("read", "data"), vr("create", "data"), vr("update", "data"), vr("delete", "data"),
		vr("execute", "deployment"),
		vr("create", "group"), vr("update", "group"),
		vr("read", "role"), vr("create", "role"), vr("update", "role"),
		vr("create", "admission"),
	),
	RoleWriter: setOf(
		// writer -> member tier: read/write data plane + read catalogs. No mgmt/authoring/deploy.
		vr("read", "data"), vr("create", "data"), vr("update", "data"), vr("delete", "data"),
		vr("read", "group"),
	),
	RoleReader: setOf(
		// reader -> viewer tier: shared-data reads.
		vr("read", "data"), vr("read", "group"),
	),
}

func vr(verb, resource string) verbResource { return verbResource{verb: verb, resource: resource} }

func setOf(keys ...verbResource) map[verbResource]bool {
	m := make(map[verbResource]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// roleHasCapability reports whether the role holds the (verb, resource) grant.
// The single membership predicate every migrated Can* adapter calls.
//
// The catalog answers when one is installed; the mirror below answers only
// before the rows are readable (epic memql#5166, D1).
func roleHasCapability(r Role, verb, resource string) bool {
	if PlacesDecide() {
		return roleHoldsByPlace(r, verb, resource)
	}
	return roleHoldsInCatalog(r, verb, resource)
}

// roleHoldsInCatalog is what the catalog gives a role, or the mirror without one. The
// resolver starts from it for whoever does not go by a place.
func roleHoldsInCatalog(r Role, verb, resource string) bool {
	if held, answered := catalogHolds(string(r), verb, resource); answered {
		return held
	}
	set, ok := capabilitySets[r]
	if !ok {
		return false
	}
	return set[verbResource{verb: verb, resource: resource}]
}

// Resource types + verbs -- the canonical RBAC vocabulary, mirroring the DSL
// v1:rbac:capability enum / resourceType values. Exported so the request-path
// enforcement (E1.6, memql#2074) names them without inlining string literals.
const (
	VerbRead    = "read"
	VerbCreate  = "create"
	VerbUpdate  = "update"
	VerbDelete  = "delete"
	VerbExecute = "execute"

	ResourcePrincipal  = "principal"
	ResourceConstruct  = "construct"
	ResourceData       = "data"
	ResourceDeployment = "deployment"
	ResourceAdmission  = "admission"
	ResourceGroup      = "group"
	ResourceRole       = "role"
)

// THERE IS NO ROLE-SHAPED Capable(role, verb, resource) ANY MORE (epic
// memql#5296). The canonical decision is CapableFor(ctx, subject, verb,
// resource) in grant_resolver.go, which starts from roleHasCapability below --
// catalog-first, exactly as the old function was -- and overlays the actor's
// group and user grants. A role-only question is a Subject carrying a role and
// nothing else; nothing on the request path should be asking one.
//
// Consistency across nodes still holds for the role level as before -- every
// replica installs the SAME catalog rows and reloads on the same events -- and
// for the grant levels by construction: grants are read per request, so there
// is no per-node state to diverge.

// GrantsPrincipalAuthorityBeyond reports whether `target` holds any verb on
// the `principal` resource that `actor` does not.
//
// RANK IS NOT AUTHORITY, and this exists because of the pairs where they
// disagree. Until 2026-11-25 the predefined roles carried one: developer
// ranked 300 and admin 200 while admin held create, update and delete on
// `principal` and developer only read. A custom role can still be authored
// that way, so every "must strictly outrank" rule may admit it. A gate that mints a
// credential FOR an account (an enrolment link registers a passkey as that
// person; an invitation creates one at a chosen role) therefore cannot ask
// "do I outrank them". It has to ask this.
//
// Left unasked, the gap is a two-move path to owner: mint a credential for an
// existing admin, sign in as them, then use the uncapped SetUserRole to make
// anybody an owner.
//
// SCOPED TO `principal`, NOT TO EVERY RESOURCE, and that is deliberate. Full
// capability containment refuses developer -> writer, because writer holds
// read-on-group and developer does not. That is nonsense here.
// `principal` is the governance-bearing resource -- the one whose verbs ARE
// user management -- so it is the one that decides whether minting a
// credential hands the minter authority they lack.
//
// It COMPLEMENTS GovernPrincipal rather than replacing it: the owner carve-out
// is still what refuses admin -> owner, since both hold the same four verbs
// and this predicate sees no difference between them.
func GrantsPrincipalAuthorityBeyond(actor, target Role) bool {
	for _, vr := range principalGrantsOf(target) {
		if !roleHasCapability(actor, vr.Verb, vr.Resource) {
			return true
		}
	}
	return false
}

// principalGrantsOf lists a role's grants on the `principal` resource, from
// the catalog when one is installed and from the compiled mirror otherwise.
//
// The two readers are separate because the shapes differ -- the catalog speaks
// the exported VerbResource across a module boundary, the mirror the
// package-private one -- and merging them would mean exporting the mirror's key
// type, which is a detail of this file rather than a contract.
func principalGrantsOf(role Role) []VerbResource {
	if PlacesDecide() {
		var held []VerbResource
		for _, verb := range []string{VerbRead, VerbCreate, VerbUpdate, VerbDelete} {
			if roleHasCapability(role, verb, ResourcePrincipal) {
				held = append(held, VerbResource{Verb: verb, Resource: ResourcePrincipal})
			}
		}
		return held
	}
	if grants, answered := catalogGrants(string(role)); answered {
		out := make([]VerbResource, 0, len(grants))
		for _, vr := range grants {
			if vr.Resource == ResourcePrincipal {
				out = append(out, vr)
			}
		}
		return out
	}
	out := make([]VerbResource, 0, 4)
	for vr := range capabilitySets[role] {
		if vr.resource == ResourcePrincipal {
			out = append(out, VerbResource{Verb: vr.verb, Resource: vr.resource})
		}
	}
	return out
}

// RoleRank exposes a role's numeric rank (HIGHER == more privileged) from the
// consolidated model -- the value the relational governance predicates compare.
// Exported so enforcement call sites can resolve a rank without re-deriving the
// mapping. Unknown slugs return the least-privileged rank.
func RoleRank(role Role) int {
	return roleRank(role)
}
