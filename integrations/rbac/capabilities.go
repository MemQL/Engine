// Package rbac exposes the relational governance decision
// (component/auth/rbac_governance.go) to the MemQL DSL as builtin
// capabilities. The DSL governance logic (dsl/rbac/logic.memql) resolves the
// actor + target ranks from the role catalog and hands them here; this
// integration performs the rank arithmetic the DSL grammar cannot express and
// returns the boolean decision.
//
// Epic 1, E1.3 (memql#2071). Pure + DB-free: the handlers take ranks + ids +
// verb as args, so the integration needs nothing from the engine beyond the
// plugin context.
package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	componentAuth "github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/num"
)

// Integration is the DSL-callable governance and role-authoring surface.
//
// The governance half is PURE -- rank arithmetic over values the DSL resolved
// -- and needed nothing from the plugin context. The role builtins (epic
// memql#5166) write rows and count holders, so the integration now carries the
// engine and the pooled database handle. Both are optional: a node wired
// without them serves the governance builtins and refuses the authoring ones
// with a typed code, which is the honest answer rather than a panic.
type Integration struct {
	engine roleEngine
	bunDB  func() *bun.DB
}

// roleEngine is the ONE method the role builtins use, declared narrowly rather
// than taken as memql.IntegrationEngineAccess.
//
// The engine's interface carries the registration of capabilities as well,
// and a test double for this file would have to stub that too to assert a
// rendered mutation. Narrow here means the guards -- which are the whole
// product of roles.go -- are reachable by a test that fakes one method.
// memql.IntegrationEngineAccess satisfies it, so the plugin factory passes
// PluginContext.Engine straight through.
type roleEngine interface {
	Execute(ctx context.Context, query string) (*memql.ExecuteResult, error)
}

// New constructs the rbac integration. Both arguments may be nil: a node wired
// without them serves the governance builtins and refuses the authoring ones
// with a typed code.
func New(engine roleEngine, bunDB func() *bun.DB) *Integration {
	return &Integration{engine: engine, bunDB: bunDB}
}

// IntegrationName returns the stable identifier.
func (i *Integration) IntegrationName() string { return "rbac" }

// Capabilities returns the governance builtins.
func (i *Integration) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{
		{
			Name:        "governPrincipal",
			Description: "Relational governance decision over (actor, target, verb) for the principal resource. Returns {allowed: bool}.",
			Handler:     i.handleGovernPrincipal,
			ArgsSchema: map[string]string{
				"actorUserId":    "string - actor's user id (for the self-edit check)",
				"actorRank":      "int (required) - actor's role rank (higher == more privileged)",
				"actorIsOwner":   "bool - whether the actor holds the owner rank",
				"targetUserId":   "string - target principal's user id",
				"targetRank":     "int (required) - target principal's role rank",
				"targetRoleSlug": "string - target principal's role slug (an owner, and anybody whose role is not known, is an owner's to manage)",
				"verb":           "string (required) - read | create | update | delete",
			},
		},
		{
			Name: "roleCreate",
			Description: "Create a custom role with its grants, in one internal-origin write, " +
				"under the rank-below-caller, rank-not-taken, slug-not-taken and " +
				"grants-a-subset-of-the-caller's guards. Returns {ok, slug, code, message}.",
			Handler: i.handleRoleCreate,
			ArgsSchema: map[string]string{
				"slug":        "string (required) - stable kebab-case identifier, ^[a-z][a-z0-9-]{1,39}$",
				"name":        "string (required) - display name",
				"rank":        "int (required) - strictly below the caller's rank, and equal to no existing rung",
				"description": "string - what the role is for",
				"accountId":   "string - scope the role to one account; empty for a global role",
				"grants":      "array (required) - [{verb, resource}], every pair one the caller holds",
			},
		},
		{
			Name: "roleUpdate",
			Description: "Edit a custom role's name, description, rank, scope or grants. A rank " +
				"change additionally requires the caller to outrank every current holder. " +
				"Returns {ok, slug, code, message}.",
			Handler: i.handleRoleUpdate,
			ArgsSchema: map[string]string{
				"slug":        "string (required) - the role to edit; never itself editable",
				"name":        "string - new display name; absent leaves it unchanged",
				"description": "string - new description; absent leaves it unchanged",
				"rank":        "int - new rank; absent leaves it unchanged",
				"accountId":   "string - new scope; absent leaves it unchanged, empty clears it",
				"grants":      "array - the grant set AS A WHOLE; absent leaves it unchanged",
			},
		},
		{
			Name: "roleDeactivate",
			Description: "Retire a custom role. Refused while any active user holds it or any " +
				"pending invitation names it, with the count. Returns {ok, slug, code, message}.",
			Handler: i.handleRoleDeactivate,
			ArgsSchema: map[string]string{
				"slug": "string (required) - the role to retire",
			},
		},
		{
			Name: "grantSet",
			Description: "Write one v1:rbac:grant -- a person's or a group's allow or deny over one " +
				"(verb, resourceType) -- under the five governance rules: update on principal, the " +
				"capability held by the caller, the subject ranking no higher, never yourself, and a " +
				"subject of a client account written only by its managers. " +
				"Returns {ok, grantId, code, message}.",
			Handler: i.handleGrantSet,
			ArgsSchema: map[string]string{
				"subjectKind":  "string (required) - user | group",
				"subjectId":    "string (required) - the user's or group's id",
				"verb":         "string (required) - read | create | update | delete | execute",
				"resourceType": "string (required) - the resource, e.g. app:inventory or app:inventory/orders",
				"effect":       "string (required) - allow | deny",
			},
		},
		{
			Name: "grantRevoke",
			Description: "Revoke one v1:rbac:grant by id, writing active:false as a new version under the " +
				"same five rules a set applies. Returns {ok, grantId, code, message}.",
			Handler: i.handleGrantRevoke,
			ArgsSchema: map[string]string{
				"grantId": "string (required) - the grant's derived row id",
			},
		},
		{
			Name: "effectiveCapabilities",
			Description: "The CALLER's resolved capability set with provenance: one entry per (verb, resource) " +
				"the cluster knows, each allow or deny and which level answered (role, group or user). " +
				"Takes no subject; every signed-in person reads their own. Returns {ok, role, userId, entries}.",
			Handler:    i.handleEffectiveCapabilities,
			ArgsSchema: map[string]string{},
		},
		{
			Name: "effectiveAccessForSubject",
			Description: "What a named PERSON can open, and why, resolved by the engine's own resolver for them " +
				"(role, group grants, person grants, an organization role's limits, per-organization decisions); " +
				"or a GROUP's own active grants. Admin floor, and nobody reads a person who outranks them; " +
				"a client account's person or group is read by its managers and the cluster owner only. " +
				"Returns rows {verb, resourceType, held, source, sourceId, accountId}.",
			Handler: i.handleEffectiveAccessForSubject,
			ArgsSchema: map[string]string{
				"subjectKind": "string (required) - user | group",
				"subjectId":   "string (required) - the user's or group's id, in either spelling",
			},
		},
		{
			Name: "personPermissionsSet",
			Description: "Make a person's permissions these and no others, for the Owner or a Manager in a " +
				"session of their own. The Owner alone gives money, also to a Manager. Returns {ok, code, message, about}, and the answer of personPermissions.",
			Handler: i.handlePersonPermissionsSet,
			ArgsSchema: map[string]string{
				"userId":      "string (required) - the person's id, in either spelling",
				"permissions": "array (required) - every permission they are to have, as campaigns/send",
				"revision":    "string (required) - rolesRevision from personPermissionsCheck or personPermissions",
			},
		},
		{
			Name:        "personPermissionsCheck",
			Description: "What making a person's permissions these would do: what they gain and lose. It changes nothing.",
			Handler:     i.handlePersonPermissionsCheck,
			ArgsSchema: map[string]string{
				"userId":      "string (required) - the person's id, in either spelling",
				"permissions": "array (required) - every permission they would have, as campaigns/send",
			},
		},
		{
			Name:        "personPermissions",
			Description: "One person's place and permissions, and which of them the caller may change.",
			Handler:     i.handlePersonPermissions,
			ArgsSchema: map[string]string{
				"userId": "string (required) - the person's id, in either spelling",
			},
		},
		{
			Name:        "permissionsOffered",
			Description: "Every app's permissions in words, and which of them the caller may give.",
			Handler:     i.handlePermissionsOffered,
			ArgsSchema: map[string]string{
				"userId": "string - whom the caller wants to give one to; absent, a member in general",
			},
		},
		{
			Name:        "rolesList",
			Description: "Every role of the team with who has it, for the Owner and Managers.",
			Handler:     i.handleRolesList,
		},
		{
			Name:        "roleCheck",
			Description: "What saving, resetting or deleting a role would do: who gains or loses what, which role is the same, and the revision to do it with.",
			Handler:     i.handleRoleCheck,
			ArgsSchema: map[string]string{
				"change":            "string (required) - save | reset | delete",
				"roleId":            "string - the role; absent, a new one is saved",
				"name":              "string - for save",
				"permissions":       "array - for save, as campaigns/send",
				"drop":              "array - for save, what no app here declares and the role is to lose",
				"replacementRoleId": "string - for delete, the role for whoever has only this one",
			},
		},
		{
			Name:        "roleSave",
			Description: "Make a role or change its name and permissions, for the Owner or a Manager, in a session of their own or with an approval.",
			Handler:     i.handleRoleSave,
			ArgsSchema: map[string]string{
				"roleId":      "string - the role; absent, a new one is made",
				"name":        "string (required) - what people call it",
				"permissions": "array (required) - every permission it gives, as campaigns/send",
				"drop":        "array - what no app here declares and the role is to lose",
				"revision":    "string - from roleCheck; a new role does without it",
			},
		},
		{
			Name:        "roleReset",
			Description: "Put a role that comes with the program back to its original.",
			Handler:     i.handleRoleReset,
			ArgsSchema: map[string]string{
				"roleId":   "string (required) - the role",
				"revision": "string (required) - from roleCheck",
			},
		},
		{
			Name:        "roleDelete",
			Description: "Delete a role that was made here, with a replacement for whoever has only this one.",
			Handler:     i.handleRoleDelete,
			ArgsSchema: map[string]string{
				"roleId":            "string (required) - the role",
				"replacementRoleId": "string - the role for whoever has only this one",
				"revision":          "string (required) - from roleCheck",
			},
		},
		{
			Name:        "personRolesCheck",
			Description: "What giving a member these roles would do: what they gain and lose.",
			Handler:     i.handlePersonRolesCheck,
			ArgsSchema: map[string]string{
				"userId":  "string (required) - the person's id, in either spelling",
				"roleIds": "array (required) - every role they are to have",
			},
		},
		{
			Name:        "personRolesSet",
			Description: "Make a member's roles these and no others. A person has at least one.",
			Handler:     i.handlePersonRolesSet,
			ArgsSchema: map[string]string{
				"userId":   "string (required) - the person's id, in either spelling",
				"roleIds":  "array (required) - every role they are to have",
				"revision": "string (required) - rolesRevision from personRolesCheck or personPermissions",
			},
		},
		{
			Name:        "personRemoveCheck",
			Description: "What taking a person off the team would end, what goes on without them, and whom they brought in. It changes nothing.",
			Handler:     i.handlePersonRemoveCheck,
			ArgsSchema: map[string]string{
				"userId": "string (required) - the person's id, in either spelling",
			},
		},
		{
			Name:        "personRemove",
			Description: "Take a member off the team. All their access ends at once and for good. A Manager is removed with the Owner's passkey, at /auth/manager.",
			Handler:     i.handlePersonRemove,
			ArgsSchema: map[string]string{
				"userId":   "string (required) - the person's id, in either spelling",
				"keep":     "array - of the people whom a Manager brought in, those who stay. Absent: they have seven days",
				"revision": "string (required) - from personRemoveCheck",
			},
		},
		{
			Name:        "peopleKeep",
			Description: "Keep people on the team whose Manager is gone.",
			Handler:     i.handlePeopleKeep,
			ArgsSchema: map[string]string{
				"userIds": "array (required) - who stays",
			},
		},
		{
			Name:        "peopleRemoved",
			Description: "Who was taken off the team and can be brought back, and who is about to go.",
			Handler:     i.handlePeopleRemoved,
		},
		{
			Name:        "erasingGoOn",
			Description: "Let the data of people who were removed be erased again, after it waited for the Owner.",
			Handler:     i.handleErasingGoOn,
			ArgsSchema: map[string]string{
				"since": "string (required) - erasing.since from peopleRemoved",
			},
		},
		{
			Name:        "personBringBack",
			Description: "Bring somebody back who was taken off the team, as a member with these roles.",
			Handler:     i.handlePersonBringBack,
			ArgsSchema: map[string]string{
				"userId":   "string (required) - the person's id, in either spelling",
				"roleIds":  "array (required) - every role they are to have",
				"revision": "string (required) - from peopleRemoved",
			},
		},
		{
			Name:        "canCreatePrincipal",
			Description: "The create != edit split: may an actor at actorRank create a principal at newRank? Returns {allowed: bool}.",
			Handler:     i.handleCanCreatePrincipal,
			ArgsSchema: map[string]string{
				"actorRank":    "int (required) - actor's role rank",
				"actorIsOwner": "bool - whether the actor holds the owner rank",
				"newRank":      "int (required) - rank the new principal would carry",
			},
		},
	}
}

func (i *Integration) handleGovernPrincipal(_ context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	verb := stringArg(args, "verb")
	if verb == "" {
		return nil, fmt.Errorf("rbac.governPrincipal: verb is required")
	}

	actor := componentAuth.Principal{
		UserId:  stringArg(args, "actorUserId"),
		Rank:    intArg(args, "actorRank"),
		IsOwner: boolArg(args, "actorIsOwner"),
	}
	target := componentAuth.Principal{
		UserId:  stringArg(args, "targetUserId"),
		Rank:    intArg(args, "targetRank"),
		IsOwner: ownerFromArgs(args),
		// The rank of a role that has no row arrives as 0.
		RoleUnknown: componentAuth.PrincipalOf("", stringArg(args, "targetRoleSlug")).RoleUnknown,
	}

	allowed := componentAuth.GovernPrincipal(actor, target, componentAuth.GovernVerb(verb))
	return decisionNode("governPrincipal", allowed), nil
}

func (i *Integration) handleCanCreatePrincipal(_ context.Context, args map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	actor := componentAuth.Principal{
		Rank:    intArg(args, "actorRank"),
		IsOwner: boolArg(args, "actorIsOwner"),
	}
	allowed := componentAuth.CanCreatePrincipal(actor, intArg(args, "newRank"))
	return decisionNode("canCreatePrincipal", allowed), nil
}

// ownerFromArgs derives whether the TARGET is an owner: either the explicit
// targetRoleSlug is "owner", or (defensively) the target rank matches the
// owner rank is NOT assumed here -- the slug is authoritative so a custom rank
// named differently is never mistaken for an owner.
func ownerFromArgs(args map[string]any) bool {
	return stringArg(args, "targetRoleSlug") == "owner"
}

// decisionNode wraps a boolean decision in the single-node shape the DSL
// builtin call returns. The DSL reads `.First().payload.allowed`.
func decisionNode(name string, allowed bool) []memorynodes.MemoryNode {
	payload, _ := json.Marshal(map[string]any{"allowed": allowed})
	return []memorynodes.MemoryNode{{
		ID:        fmt.Sprintf("integration:rbac:%s", name),
		Concept:   "integration:rbac:decision",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		Payload:   payload,
	}}
}

// --- arg coercion helpers (source-agnostic: DSL int64, JSON float64) -------

func stringArg(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func boolArg(args map[string]any, key string) bool {
	switch v := args[key].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	default:
		return false
	}
}

// intArg reads a numeric capability arg.
//
// SATURATES out of range (memql#4779). Every value read here is a privilege
// RANK feeding `CanCreatePrincipal`, which is `targetRank < actor.Rank` -- so
// a narrowing that flips the sign flips an authorization decision. This is the
// twin of component/memql's intWithOkFromAny; two packages decode the same
// rank, and they must not disagree about what an absurd one means.
func intArg(args map[string]any, key string) int {
	switch v := args[key].(type) {
	case int:
		return v
	case int64:
		return num.ClampInt64(v)
	case int32:
		return int(v)
	case float64:
		return num.ClampFloat64(v)
	case float32:
		return num.ClampFloat64(float64(v))
	default:
		return 0
	}
}
