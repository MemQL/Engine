package app

// Blank-import the engine's own plug-in packages so their init() registrations
// run. Each imported package calls memql.RegisterPlugin in its init() and is
// materialized by a.materializePlugins at start-up.
//
// A MemQL app outside the engine registers its plug-in the same way, from its
// own package, and its program blank-imports that package beside this one.
import (
	// Master key: where replacing the instance's master key stands, for an
	// owner. The work itself is the node's own (app/master_key.go).
	_ "github.com/MemQL/Engine/component/masterkey"
	// Retention: the sweep of the version lifetimes concepts declare, and the
	// closed-chunk compaction that gives their space back.
	_ "github.com/MemQL/Engine/component/retention"
	// Accounts: what an account holds, the move of rows between accounts, the
	// people in no account and their placement, and the account notices.
	_ "github.com/MemQL/Engine/integrations/accounts"
	// Auth: the caller's identity, and a check of their role.
	_ "github.com/MemQL/Engine/integrations/auth"
	// Database: the health of the node's database, and its pool's counters.
	_ "github.com/MemQL/Engine/integrations/database"
	// Groups. On every node type: the caller-facing verbs are reached from
	// whichever node serves a client's connection, and gating by build tag
	// would make a verb's availability depend on which replica a stream
	// landed on.
	_ "github.com/MemQL/Engine/integrations/groups"
	// Identity: a user's display name, and the handover of the rows one
	// principal owns to another.
	_ "github.com/MemQL/Engine/integrations/identity"
	// RBAC: governance between people, custom roles, grants, and what a
	// person can open.
	_ "github.com/MemQL/Engine/integrations/rbac"
	// Timeutil: the date in a timezone.
	_ "github.com/MemQL/Engine/integrations/timeutil"
)
