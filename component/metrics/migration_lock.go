package metrics

import (
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// migrationLockHeldSeconds is how long the migrating node has found the same
// stalled holder of the migration lock in its way. It answers from a source
// the start-up registers (RegisterMigrationLockHeldSource) because
// component/database sits below this module's dependents and carries no
// metrics of its own.
var migrationLockHeldSeconds = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
	Namespace: namespace,
	Subsystem: "database",
	Name:      "migration_lock_held_seconds",
	Help:      "Only a node that migrates (the sign-in node, as deployed) ever moves this series; the rest export a constant 0. How long this node has found the SAME stalled holder of the migration lock in the way of its attempts: another engine's migration session that is connected but running no statement, or a row in bun_migration_locks written by an engine that locks by row. A holder running a statement does not count, because its session releases the lock when the statement ends. Each attempt opens a new session and is bounded by its deadline, so a brief non-zero is a sibling replica migrating. A value past a few attempt deadlines is a stopped migration: no migration or post-migration hook runs on this instance until the holding process ends its session, or, for a row, until an operator verifies its holder has stopped and releases it, while every pod stays Ready and reads run without whatever indexes the blocked migrations were to build.",
}, func() float64 {
	if source := migrationLockHeldSource.Load(); source != nil {
		return (*source)().Seconds()
	}
	return 0
})

func init() {
	registry.MustRegister(migrationLockHeldSeconds)
}

// migrationLockHeldSource answers migrationLockHeldSeconds.
var migrationLockHeldSource atomic.Pointer[func() time.Duration]

// RegisterMigrationLockHeldSource wires the database's reading of how long one
// stalled holder of the migration lock has stood in its way into the /metrics
// scrape. A nil fn unregisters (tests). It is called on every scrape, so it
// must read no database.
func RegisterMigrationLockHeldSource(fn func() time.Duration) {
	if fn == nil {
		migrationLockHeldSource.Store(nil)
		return
	}
	migrationLockHeldSource.Store(&fn)
}

// MigrationLockHeldSecondsValue returns the current reading, for tests.
func MigrationLockHeldSecondsValue() float64 {
	var m dto.Metric
	if err := migrationLockHeldSeconds.Write(&m); err != nil {
		return 0
	}
	return m.GetGauge().GetValue()
}
