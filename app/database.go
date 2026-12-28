package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	memoryNodesDatabase "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/server"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// databaseAndConcepts creates the database and loads and validates concepts.
func (a *App) databaseAndConcepts() {
	mnd, err := a.overrides.NewDatabase()
	if err != nil {
		a.fatal("failed to create database", "error", err)
	}
	a.db = mnd
	metrics.RegisterMigrationLockHeldSource(func() time.Duration {
		if a.db == nil {
			return 0
		}
		return a.db.MigrationLockHeldFor()
	})

	// Mount any DSL delivered at runtime via MEMQL_DSL_PATH BEFORE the first
	// tree walk below. No-op when MEMQL_DSL_PATH is unset: a node whose DSL
	// is compiled in, the engine's own and every registered app's
	// (dsl.RegisterTree), reads nothing from disk.
	memqldsl.MountRuntimeDomainsFromEnv(a.Logger)

	// Load concepts from the domain-first tree (dsl/<domain>/concepts.memql)
	// into the global registry. A concept the loader skips REFUSES the start,
	// under the same break-glass as every other construct: a concept is the
	// base of the dependency tree, and one malformed field would otherwise
	// start green and fail every query bound to that concept at runtime.
	loaded, skips, err := memql.LoadUnifiedConceptsWithSkips(a.Logger)
	if err != nil {
		a.fatal("failed to load unified concepts", "error", err)
	}
	if len(skips) > 0 {
		detail := make([]string, 0, len(skips))
		for _, s := range skips {
			detail = append(detail, "  - "+s.File+": "+s.String())
		}
		joined := strings.Join(detail, "\n")
		// The heading names what was found: a domain whose language line the
		// engine refuses is not a malformed concept, and the fix differs.
		heading := memql.ConceptSkipsHeading(skips)
		if !memql.DSLAllowSkips() {
			a.fatal("strict DSL boot refused: "+heading,
				"skipped", len(skips),
				"loaded", loaded,
				"breakGlass", memql.AllowSkipsEnvVar+"=1",
				"detail", "\n"+joined)
		}
		a.Logger.Error(memql.AllowSkipsEnvVar+" set: booting despite "+heading+" (operator break-glass)",
			"skipped", len(skips), "loaded", loaded, "detail", "\n"+joined)
	}

	a.registry = memoryNodesDatabase.DefaultRegistry()
	a.checkWriteGuards()
	a.checkOwnersStampedAtBirth()
	a.checkOrganizationOwned()
	a.checkShownBy()

	server.RegisterConceptsEndpoint(a.mux, a.registry)

	a.Dependencies = append(a.Dependencies, a.db)

	// The readiness probe: GET /readyz asserts that the critical schema is
	// present, so a deploy gate can prove the migrations applied without
	// database credentials. The closure resolves a.db lazily; a database not
	// yet connected reports not ready instead of panicking.
	server.RegisterReadinessCheck("critical-schema", func(ctx context.Context) error {
		if a.db == nil {
			return fmt.Errorf("database not initialized")
		}
		return a.db.AssertCriticalSchema(ctx)
	})
}

// checkOwnersStampedAtBirth refuses the start when an app registered a
// concept as keeping its rows' owner and this node did not load it: the
// registration keeps nothing, and a transfer would move the rows it was
// written to keep. Under the break-glass that boots despite skipped concepts
// it logs instead, as checkWriteGuards does.
func (a *App) checkOwnersStampedAtBirth() {
	err := memql.CheckOwnersStampedAtBirth(a.registry)
	if err == nil {
		return
	}
	if memql.DSLAllowSkips() {
		a.Logger.Error(memql.AllowSkipsEnvVar+" set: booting with a concept that keeps its rows' owner not loaded (operator break-glass)",
			"error", err)
		return
	}
	a.fatal("an app registered a concept that keeps its rows' owner, and this node did not load it", "error", err)
}

// checkWriteGuards refuses the start when an app's write guard names a
// concept this node did not load: that guard would never run, and the writes
// it was written to refuse would be stored. Under the break-glass that boots
// despite skipped concepts it logs instead, because a concept the loader
// skipped takes no writes for its guard to miss.
func (a *App) checkWriteGuards() {
	err := memql.CheckWriteGuards(a.registry)
	if err == nil {
		return
	}
	if memql.DSLAllowSkips() {
		a.Logger.Error(memql.AllowSkipsEnvVar+" set: booting with a write guard whose concept is not loaded (operator break-glass)",
			"error", err)
		return
	}
	a.fatal("an app's write guard names a concept this node did not load", "error", err)
}

// A loaded concept with an incompatible account or row tier would take a
// different authorization path. A node cannot safely serve that registration.
func (a *App) checkOrganizationOwned() {
	if err := memql.CheckOrganizationOwned(a.registry); err != nil {
		a.fatal("invalid organization ownership registration", "error", err)
	}
}

// A kind that names a permission nobody declares would be shown to nobody, and one whose row
// rule does not fit could not be decided about.
func (a *App) checkShownBy() {
	if err := memql.CheckShownBy(a.registry); err != nil {
		a.fatal("invalid registration of who reads a kind", "error", err)
	}
}
