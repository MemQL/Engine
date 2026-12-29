// Package identity provides an IntegrationProvider for identity operations:
// changing a user's display name, ending one of a user's sign-in sessions,
// calling off the deletion of an account, inviting a person and calling an
// invitation off, and handing the rows one principal owns to another
// (ownership transfer).
package identity

import (
	"log/slog"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/memql"
)

// IdentityIntegration exposes identity operations as DSL-callable
// capabilities. Auth middleware (identity-issued JWT verification)
// lives in component/identity/verifier/ and component/auth/.
// Per-row authorization is enforced inside DSL queries + mutations;
// see docs/public/operate/auth/per-row-authz-audit.md.
type IdentityIntegration struct {
	// engine and db are nil on a node whose plug-in factory had neither.
	// Every operation needs engine access and refuses without it, which is
	// why the factory does not refuse when it is absent.
	engine memql.IntegrationEngineAccess
	db     func() *bun.DB
	// logger is the audit trail of the two operations on a user, beside the
	// audit event each writes through the engine. Nil on a node whose factory
	// had none.
	logger *slog.Logger
	// admin is the node's own service, which knows what an invitation needs besides the
	// engine (UseAdminService).
	admin *adminops.Service
}

// NewIdentityIntegration creates an identity integration.
func NewIdentityIntegration() *IdentityIntegration {
	return &IdentityIntegration{}
}

// NewIdentityIntegrationWithEngine enables the capabilities, which read and
// write through the engine.
func NewIdentityIntegrationWithEngine(engine memql.IntegrationEngineAccess, db func() *bun.DB, logger *slog.Logger) *IdentityIntegration {
	return &IdentityIntegration{engine: engine, db: db, logger: logger}
}

// UseAdminService hands over the service that the node built for the administrators'
// messages, before the node serves anybody. personInvite needs it: it has the sign-in
// address, the registration policy, the email and the approvals that an invitation goes by.
func (i *IdentityIntegration) UseAdminService(admin *adminops.Service) { i.admin = admin }

// IntegrationName returns the stable identifier.
func (i *IdentityIntegration) IntegrationName() string {
	return "identity"
}

// Capabilities returns the DSL-callable identity operations.
func (i *IdentityIntegration) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{
		{
			Name:        "setUserDisplayName",
			Description: "Change an existing user's display name. For whoever holds `update` on `principal`, and of a person their role may act on. Audited. Preserves roles, sign-in policy, contact details and preferences.",
			Handler:     i.handleSetUserDisplayName,
			ArgsSchema: map[string]string{
				"userId":      "string",
				"displayName": "string",
			},
		},
		{
			Name:        "revokeUserSession",
			Description: "End one sign-in session of a user, by the id the administrators' session list gives. For whoever holds `update` on `principal`, and of a person their role may act on. Audited.",
			Handler:     i.handleRevokeUserSession,
			ArgsSchema: map[string]string{
				"sessionId": "string",
			},
		},
		{
			Name:        "cancelUserDeletion",
			Description: "Call off the pending deletion a user asked for of their own account. For whoever holds `update` on `principal`, and of a person their role may act on. Audited. Nobody asks for somebody else's deletion.",
			Handler:     i.handleCancelUserDeletion,
			ArgsSchema: map[string]string{
				"userId": "string",
			},
		},
		{
			Name:        "personInvite",
			Description: "Invite somebody by email into an account, as the caller, at a role below their own there. The answer says who has the link and never has it. An assistant's person needs the approval that they gave for it. Audited.",
			Handler:     i.handlePersonInvite,
			ArgsSchema: map[string]string{
				"email":     "string",
				"role":      "string?",
				"accountId": "string",
				"groupId":   "string?",
				"roleIds":   "array - of role ids, where places decide",
			},
		},
		{
			Name:        "personInviteCheck",
			Description: "Whether personInvite would invite somebody now, or what it would refuse it for. Writes nothing and needs no approval.",
			Handler:     i.handlePersonInviteCheck,
			ArgsSchema: map[string]string{
				"email":     "string",
				"role":      "string?",
				"accountId": "string",
				"groupId":   "string?",
				"roleIds":   "array - of role ids, where places decide",
			},
		},
		{
			Name:        "personInvitationCallOff",
			Description: "Call off an open invitation, for whoever may withdraw it. Audited.",
			Handler:     i.handlePersonInvitationCallOff,
			ArgsSchema: map[string]string{
				"invitationId": "string",
			},
		},
		{
			Name: "transferRowOwnership",
			Description: "Reassign every row one principal owns to another, optionally narrowed to " +
				"one concept or one row. Cluster-owner only; audited on v1:identity:auditEvent. " +
				"This is what makes rank-strict writes survivable: with peer rows read-only at " +
				"every rung, an offboarded principal's rows are otherwise unwritable forever.",
			Handler: i.handleTransferRowOwnership,
			ArgsSchema: map[string]string{
				"fromUserId": "string",
				"toUserId":   "string",
				"concept":    "string?",
				"rowId":      "string?",
			},
		},
	}
}
