// Package database provides a database management IntegrationProvider.
// The database connection itself remains a core component; this integration
// exposes management operations (health, stats) to the MemQL DSL.
package database

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// DatabaseIntegration exposes database management operations as DSL-callable capabilities.
type DatabaseIntegration struct {
	dbGetter func() *bun.DB
	// Logger is the node's log, and slog.Default() where it is nil.
	Logger *slog.Logger
	// NodeID says which node this is, and is nil where nobody knows.
	NodeID func() string
}

// NewDatabaseIntegration creates a database integration.
// The dbGetter returns the current bun.DB handle (supports reconnection).
func NewDatabaseIntegration(dbGetter func() *bun.DB) *DatabaseIntegration {
	return &DatabaseIntegration{dbGetter: dbGetter}
}

// IntegrationName returns the stable identifier.
func (d *DatabaseIntegration) IntegrationName() string {
	return "database"
}

// Capabilities returns DSL-callable database management operations.
func (d *DatabaseIntegration) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{
		{
			Name:        "healthCheck",
			Description: "Check database connectivity. Returns healthy/unhealthy status and response time.",
			Handler:     d.handleHealthCheck,
			ArgsSchema:  map[string]string{},
		},
		{
			Name:        "stats",
			Description: "Return database connection pool statistics (open, idle, in use, wait count).",
			Handler:     d.handleStats,
			ArgsSchema:  map[string]string{},
		},
	}
}

// handleHealthCheck answers whether the database does. The builtin asks for no right, and the
// text of a failed ping can name the host, the user and the database: it goes to the node's log,
// and the answer has plain words.
func (d *DatabaseIntegration) handleHealthCheck(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	db := d.dbGetter()
	if db == nil {
		return nil, fmt.Errorf("database not available")
	}

	start := time.Now()
	err := db.PingContext(ctx)
	elapsed := time.Since(start)

	status := "healthy"
	errMsg := ""
	if err != nil {
		status = "unhealthy"
		errMsg = "The database did not answer."
		d.logger().WarnContext(ctx, "database health check: the database did not answer", slog.String("error", err.Error()))
	}

	answer := map[string]any{
		"status":     status,
		"responseMs": elapsed.Milliseconds(),
		"error":      errMsg,
		"checkedAt":  time.Now().UTC().Format(time.RFC3339),
	}
	if err == nil {
		if warning := d.nodesDiffer(ctx, db); warning != "" {
			answer["warning"] = warning
		}
	}
	payloadBytes, _ := json.Marshal(answer)

	return []memorynodes.MemoryNode{{
		ID:        fmt.Sprintf("db-health:%d", time.Now().UnixNano()),
		Concept:   "integration:database:health",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		Payload:   payloadBytes,
	}}, nil
}

// nodesDiffer says, to whoever looks after the instance, which nodes decide differently who may
// do what, and to nobody else that there are any.
func (d *DatabaseIntegration) nodesDiffer(ctx context.Context, db *bun.DB) string {
	who, known := auth.SubjectFromContext(ctx)
	if !known || !auth.CapableFor(ctx, who, auth.VerbUpdate, auth.ResourcePrincipal) {
		return ""
	}
	nodes, err := memql.NodesThatDecideDifferently(ctx, db)
	if err != nil {
		d.logger().WarnContext(ctx, "database health check: how the nodes decide could not be read", slog.String("error", err.Error()))
		return ""
	}
	if d.NodeID != nil {
		nodes = slices.DeleteFunc(nodes, func(node string) bool { return node == d.NodeID() })
	}
	if len(nodes) == 0 {
		return ""
	}
	return fmt.Sprintf("Not every node of this instance decides the same way who may do what: %s is another at %s. Set it alike everywhere.", auth.PlacesEnv, strings.Join(nodes, ", "))
}

func (d *DatabaseIntegration) logger() *slog.Logger {
	if d.Logger != nil {
		return d.Logger
	}
	return slog.Default()
}

func (d *DatabaseIntegration) handleStats(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	db := d.dbGetter()
	if db == nil {
		return nil, fmt.Errorf("database not available")
	}

	sqlDB := db.DB
	stats := sqlDB.Stats()

	payloadBytes, _ := json.Marshal(map[string]any{
		"maxOpen":      stats.MaxOpenConnections,
		"open":         stats.OpenConnections,
		"inUse":        stats.InUse,
		"idle":         stats.Idle,
		"waitCount":    stats.WaitCount,
		"waitDuration": stats.WaitDuration.String(),
		"queriedAt":    time.Now().UTC().Format(time.RFC3339),
	})

	return []memorynodes.MemoryNode{{
		ID:        fmt.Sprintf("db-stats:%d", time.Now().UnixNano()),
		Concept:   "integration:database:stats",
		Type:      memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC(),
		Payload:   payloadBytes,
	}}, nil
}
