package memql

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"

	"github.com/uptrace/bun"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// PluginContractVersion is the major version of the plug-in surface a
// registrant compiles against: the PluginContext fields, the PluginFactory
// signature and the registration primitives (RegisterPlugin here, and
// dsl.RegisterTree).
//
// Bump it ONLY on a BREAKING change to that surface: a removed or renamed
// PluginContext field, a changed PluginFactory signature, a changed
// registration primitive. An additive change (a new PluginContext field, a new
// optional primitive) keeps it, and every registrant keeps compiling and
// loading unchanged.
//
// A registrant records the version it was built against through
// RegisterPluginForContract, or implicitly, the current one, through
// RegisterPlugin. Start-up refuses a registrant whose version is not this one
// (CheckPluginContractCompat), so a stale one fails loudly instead of binding
// against a surface it was not built for.
//
// It is 1: the first contract of this engine.
const PluginContractVersion = 1

// IntegrationEngineAccess is the engine as a registrant receives it: the
// registration of capabilities, and the execution of MemQL.
type IntegrationEngineAccess interface {
	// RegisterIntegration registers an IntegrationProvider, making its
	// capabilities callable as builtin functions from the MemQL DSL.
	RegisterIntegration(provider IntegrationProvider) error
	// Execute runs a MemQL query or function call and returns the result
	// bundle.
	Execute(ctx context.Context, query string) (*ExecuteResult, error)
}

// PluginContext is the narrow Go surface every registrant receives at start-up
// through RegisterPlugin or RegisterPluginForContract. It is the stable
// extension contract: a registrant finds what it needs here or on Engine.
//
// It is built once by the node's start-up, after the engine and the database
// are ready, and passed to every registered factory. The callbacks are
// evaluated lazily, so a registrant that keeps the context sees live state.
type PluginContext struct {
	Logger *slog.Logger

	// Concepts exposes the live declaration registry.
	Concepts memorynodes.Registry
	// InvalidateConcept evicts cached reads of a concept on every replica.
	InvalidateConcept func(string)

	// Engine runs MemQL and registers capabilities.
	Engine IntegrationEngineAccess

	// BunDB returns the database handle, or nil on a node without a
	// database. A registrant that needs the database returns an error from
	// its factory when it is nil.
	//
	// This is the MAIN, transaction-POOLED endpoint: use it for all bulk
	// queries and mutations.
	BunDB func() *bun.DB

	// DirectBunDB returns the handle for the DIRECT (non-pooled) endpoint,
	// falling back to the main pool when no direct endpoint is configured. A
	// registrant that holds a SESSION across statements -- session-scoped
	// advisory locks, leader election -- resolves its *bun.DB through this
	// getter, because a transaction pooler recycles a server backend between
	// statements and would drop a held session-scoped lock. Bulk traffic must
	// NOT use it.
	DirectBunDB func() *bun.DB

	// GateDB returns the pool WRITE GATES run on (AcquireWriteGate), or nil on
	// a node without a database. It is a pool of its own, used for nothing
	// else, whose sessions may sit idle in a transaction for minutes; a gate
	// is never taken on the pool BunDB hands out. A registrant that takes
	// gates REFUSES a context without it, at construction.
	GateDB func() *sql.DB

	// OpenMaintenanceSession opens ONE dedicated database session for
	// maintenance statements that legitimately run for minutes. It has no
	// server statement_timeout and no client read deadline beyond the
	// caller's context, and opens on the direct endpoint when one is
	// configured. The caller owns it and calls the returned func to close it.
	// nil on a node without a database.
	OpenMaintenanceSession func(ctx context.Context) (*sql.Conn, func(), error)

	// ResolvePartitionFromContext returns the active partition for the given
	// request context; "default" if none is set.
	ResolvePartitionFromContext func(ctx context.Context) string

	// ResolveVariable resolves a named partition-scoped plaintext variable,
	// falling back to the global variable when the partition lookup misses.
	ResolveVariable func(ctx context.Context, name string) (string, error)

	// ResolveSystemVariable resolves a global plaintext variable: the
	// instance-wide configuration.
	ResolveSystemVariable func(ctx context.Context, name string) (string, error)

	// ResolveSecret resolves a partition-scoped encrypted secret, falling
	// back to the global secret. Returns the decrypted plaintext.
	ResolveSecret func(ctx context.Context, name string) (string, error)

	// ResolveSystemSecret resolves a global encrypted secret: the
	// instance-wide credentials.
	ResolveSystemSecret func(ctx context.Context, name string) (string, error)

	// AdmitSourceRow checks a directly fetched row under the current caller's
	// identity. A provider that needs row authorization must require the hook
	// and call it on each selected source row before aggregating the results.
	AdmitSourceRow func(ctx context.Context, node memorynodes.MemoryNode) bool

	// SignInOrigin returns the public origin of the sign-in node's own pages for
	// the instance's own people, such as https://identity.example.com, or "" on
	// a node that does not know it.
	SignInOrigin func(ctx context.Context) string
}

// PluginFactory constructs an IntegrationProvider from a PluginContext.
// Returning an error aborts start-up with a fatal log. Returning (nil, nil)
// opts out: the registrant is compiled in but its dependencies are not met in
// this environment, and the factory logs its own warning if one is worth it.
type PluginFactory func(pctx PluginContext) (IntegrationProvider, error)

// PluginRegistration names one registered factory: one entry in the registry
// RegisterPlugin and RegisterPluginForContract append to.
type PluginRegistration struct {
	Name    string
	Factory PluginFactory

	// RequiresContractVersion is the PluginContractVersion the registrant was
	// built against. RegisterPlugin stamps the current version; a registrant
	// that pins one uses RegisterPluginForContract. Start-up validates it
	// against PluginContractVersion before materializing the registrant
	// (ValidateContract).
	RequiresContractVersion int
}

// ValidateContract checks this registration's declared contract version
// against PluginContractVersion. The error names the registrant.
func (r PluginRegistration) ValidateContract() error {
	if err := CheckPluginContractCompat(r.RequiresContractVersion); err != nil {
		return fmt.Errorf("pack %q: %w", r.Name, err)
	}
	return nil
}

// CheckPluginContractCompat reports whether a registrant declaring
// requiresContractVersion is compatible with PluginContractVersion.
//
// Compatibility is exact-major equality: the surface carries one major
// version, additive changes keep it, and any mismatch is incompatible -- a
// registrant built against an older contract (the surface it relies on may be
// gone) or one that needs a newer engine than this binary (the surface it
// relies on is not here yet).
func CheckPluginContractCompat(requiresContractVersion int) error {
	if requiresContractVersion <= 0 {
		return fmt.Errorf(
			"pack declares no contract version (got %d); register it via RegisterPlugin or RegisterPluginForContract so it is stamped against memql.PluginContractVersion=%d",
			requiresContractVersion, PluginContractVersion)
	}
	if requiresContractVersion != PluginContractVersion {
		return fmt.Errorf(
			"pack contract version mismatch: built against contract v%d, this engine provides v%d -- rebuild the pack against this engine",
			requiresContractVersion, PluginContractVersion)
	}
	return nil
}

var (
	pluginMu       sync.Mutex
	pluginRegistry []PluginRegistration
)

// RegisterPlugin registers a registrant against the CURRENT
// PluginContractVersion. It is called from an init() function in the
// registrant's package, so a program that imports the package carries the
// registrant, and one that does not, does not.
//
// Panics on an empty name, a nil factory or a duplicate name: these are
// programming errors and surface loudly at start-up.
func RegisterPlugin(name string, factory PluginFactory) {
	RegisterPluginForContract(name, PluginContractVersion, factory)
}

// RegisterPluginForContract is RegisterPlugin with an explicit declared
// contract version: the PluginContractVersion the registrant was built
// against. Start-up refuses the registrant if that version is not this
// engine's.
//
// Panics on an empty name, a nil factory or a duplicate name.
func RegisterPluginForContract(name string, requiresContractVersion int, factory PluginFactory) {
	if name == "" {
		panic("memql.RegisterPluginForContract: empty pack name")
	}
	if factory == nil {
		panic("memql.RegisterPluginForContract: nil factory for pack " + name)
	}

	pluginMu.Lock()
	defer pluginMu.Unlock()

	for _, r := range pluginRegistry {
		if r.Name == name {
			panic("memql.RegisterPluginForContract: pack " + name + " already registered")
		}
	}
	pluginRegistry = append(pluginRegistry, PluginRegistration{
		Name:                    name,
		Factory:                 factory,
		RequiresContractVersion: requiresContractVersion,
	})
}

// RegisteredPlugins returns every registration made at init time, in
// registration order. The node's start-up iterates it once the engine and the
// database are ready.
func RegisteredPlugins() []PluginRegistration {
	pluginMu.Lock()
	defer pluginMu.Unlock()

	out := make([]PluginRegistration, len(pluginRegistry))
	copy(out, pluginRegistry)
	return out
}

// IntegrationByName returns the registered IntegrationProvider with the
// supplied name, or nil if none was registered. A node's start-up uses it to
// take a typed handle on a plug-in after the engine has materialized it.
func (e *MemQLEngine) IntegrationByName(name string) IntegrationProvider {
	if e == nil || e.integrations == nil {
		return nil
	}
	return e.integrations.Provider(name)
}

// The engine is what a registrant's context carries as its Engine.
var _ IntegrationEngineAccess = (*MemQLEngine)(nil)
