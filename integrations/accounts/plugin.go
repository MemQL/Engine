package accounts

// The accounts plug-in: the two reads behind the inventory part of account row
// ownership (inventory.go), the move calls (move_builtins.go), the people in
// no account, whom the cluster's owner places (placement.go), the pass that
// sends the account notices (notices.go) and the preview of an owner change,
// which words them (owner_change_preview.go).
//
// Registered on EVERY node type, for the reason groups is: the builtins are
// reached from whichever node serves a client's stream, and gating the
// registration by build tag would make an answer depend on which replica a
// stream landed on.

import (
	"log/slog"

	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// IntegrationName is the plug-in's registered name, for the code that looks the
// provider up.
const IntegrationName = "accounts"

func init() {
	memql.RegisterPlugin("accounts", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		inv := New(pctx.BunDB, memorynodes.List, pctx.Logger)
		// Whose account a bulk tool may open is the engine's rule
		// (boundary.go). Every half shares inv, so they ask the one hook;
		// with no concrete engine there is no hook, and every account is
		// refused.
		if e, ok := pctx.Engine.(*memql.MemQLEngine); ok && e != nil {
			inv.accountAccess = e.AccountBulkAccess
			// And which accounts a conflict row may name (boundary.go,
			// conflictView); with no engine, none.
			inv.conflictAccounts = e.ConflictAccountsShown
		}
		return &Provider{Integration: inv, Moves: wireMoves(inv, pctx), Notices: wireNotices(pctx), Placement: wirePlacement(pctx)}, nil
	})
}

// New builds the integration. db is resolved on every call because the
// database connects (and reconnects) after plug-ins are built; concepts is the
// concept registry's lister, a parameter so a test can name the concepts that
// declare an account form without loading the whole tree.
func New(db func() *bun.DB, concepts func() []*memorynodes.Concept, logger *slog.Logger) *Integration {
	if logger == nil {
		logger = slog.Default()
	}
	return &Integration{
		db: db, concepts: concepts, logger: logger,
		inventoryDeadline: inventoryDeadline, totalsDeadline: totalsDeadline,
	}
}

// Provider is what the plug-in registers: every half under the one name, so
// every `integration.accounts.<name>` executor reaches its handler.
type Provider struct {
	*Integration
	*Moves // the move calls (move_builtins.go)
	// The pass that sends the account notices (notices.go), and the preview
	// of an owner change, which words them (owner_change_preview.go).
	*Notices
	*Placement // the people in no account, placed by the cluster's owner (placement.go)
}

// Capabilities implements memql.IntegrationProvider: every half's.
func (p *Provider) Capabilities() []memql.IntegrationCapability {
	return append(append(append(append(p.Integration.Capabilities(), p.Moves.moveCapabilities()...), p.Notices.noticeCapabilities()...), p.Notices.ownerChangeCapabilities()...), p.Placement.placementCapabilities()...)
}
