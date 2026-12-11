// Package identity provides an IntegrationProvider for two identity
// operations: changing a user's display name, and handing the rows one
// principal owns to another (ownership transfer).
package identity

import (
	"log/slog"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/memql"
)

// IdentityIntegration exposes identity operations as DSL-callable
// capabilities. Auth middleware (identity-issued JWT verification)
// lives in component/identity/verifier/ and component/auth/.
// Per-row authorization is enforced inside DSL queries + mutations;
// see docs/public/operate/auth/per-row-authz-audit.md.
type IdentityIntegration struct {
	// engine and db are nil on a node whose plug-in factory had neither.
	// User edits and ownership transfer need engine access and refuse
	// without it, which is why the factory does not refuse when it is
	// absent.
	engine memql.IntegrationEngineAccess
	db     func() *bun.DB
	// logger is the user edit's audit trail, beside the audit event it
	// writes through the engine. Nil on a node whose factory had none.
	logger *slog.Logger
}

// NewIdentityIntegration creates an identity integration.
func NewIdentityIntegration() *IdentityIntegration {
	return &IdentityIntegration{}
}

// NewIdentityIntegrationWithEngine enables the capabilities that read and
// write through the engine, including audited user edits and ownership transfer.
func NewIdentityIntegrationWithEngine(engine memql.IntegrationEngineAccess, db func() *bun.DB, logger *slog.Logger) *IdentityIntegration {
	return &IdentityIntegration{engine: engine, db: db, logger: logger}
}

// IntegrationName returns the stable identifier.
func (i *IdentityIntegration) IntegrationName() string {
	return "identity"
}

// Capabilities returns the DSL-callable identity operations.
func (i *IdentityIntegration) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{
		{
			Name:        "setUserDisplayName",
			Description: "Change an existing user's display name. Owner/admin only; audited. Preserves roles, sign-in policy, contact details and preferences.",
			Handler:     i.handleSetUserDisplayName,
			ArgsSchema: map[string]string{
				"userId":      "string",
				"displayName": "string",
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
