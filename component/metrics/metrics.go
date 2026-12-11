// Package metrics exposes the process-wide Prometheus metrics surface of a
// MemQL node.
//
// Everything registers on a package-local registry (not the global
// default) so tests stay isolated and the /metrics endpoint is fully
// explicit. The standard Go + process collectors are registered too so
// the endpoint is a complete scrape target.
package metrics

import (
	"crypto/sha256"
	"net/http"
	"sort"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

const namespace = "memql"

// Auth-reject surface labels. The surface identifies WHICH interceptor
// rejected the call, so an operator can tell a mesh-token storm
// (surface="node") from a browser/user storm (surface="grpc").
const (
	SurfaceGRPC = "grpc" // user-facing MemqlService.Stream interceptor
	SurfaceHTTP = "http" // verifier HTTP middleware
	SurfaceNode = "node" // NodeService.Stream mesh interceptor
)

// Auth-reject reason labels. Keep these low-cardinality + stable so the
// alert query can name them directly.
const (
	ReasonUnknownKID           = "unknown_kid"            // JWKS has no key for the token's kid (the #1523 symptom)
	ReasonInvalidToken         = "invalid_token"          // signature / issuer / audience / expiry / parse failure
	ReasonMissingToken         = "missing_token"          // no / malformed Authorization metadata
	ReasonTokenRevoked         = "token_revoked"          // revocation-epoch advanced past the token claim
	ReasonRevocationCheckError = "revocation_check_error" // the standing check could not be made (rows unreadable, or no checker wired)
	ReasonSessionRevoked       = "session_revoked"        // the token's session row carries revokedAt
	ReasonSessionUnknown       = "session_unknown"        // the token names no session, or no row has its sid
	ReasonPersonInactive       = "person_inactive"        // no active person has the token's sub
	ReasonWrongClass           = "wrong_class"            // valid token, wrong JWT class for this surface
	ReasonMissingBinding       = "missing_binding"        // node-class token missing node_id / node_type
)

// gRPC status code labels (string form of the codes returned to the
// caller). Kept as a label so the alert can separate authn
// (Unauthenticated) from authz (PermissionDenied) storms.
const (
	CodeUnauthenticated  = "Unauthenticated"
	CodePermissionDenied = "PermissionDenied"
	// CodeUnavailable is a check that could not be made, which is the node's
	// fault and not the credential's: a caller retries it rather than
	// discarding its session (component/identity/verifier/standing.go).
	CodeUnavailable = "Unavailable"
	// CodeInternal is a node that was built without the check at all.
	CodeInternal = "Internal"
)

var registry = prometheus.NewRegistry()

// The keys a node signs sessions with (identity) or trusts (every verifier).
var (
	jwksKeysetKeys = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "jwks",
		Name:      "keyset_keys",
		Help:      "Number of signing keys in the JWKS this process currently serves (identity) or trusts (verifier).",
	})

	jwksKeysetFingerprint = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "jwks",
		Name:      "keyset_fingerprint",
		Help:      "Stable numeric fingerprint (top 52 bits of sha256 over the sorted kid set) of the JWKS this process serves/trusts. Cross-replica disagreement (max != min over identity replicas) signals JWKS incoherence.",
	})

	identitySigningKeyCreatedTimestamp = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "identity",
		Name:      "signing_key_created_timestamp_seconds",
		Help:      "IDENTITY NODES ONLY -- select app=\"identity\"; every other node type exports this series at a constant 0 because it holds no signing key. Unix timestamp at which the ACTIVE Ed25519 signing key was created. Key age is time() minus this. Meaningful only while memql_identity_signing_key_age_known is 1; it is 0 otherwise.",
	})

	identitySigningKeyAgeKnown = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "identity",
		Name:      "signing_key_age_known",
		Help:      "IDENTITY NODES ONLY -- select app=\"identity\"; every other node type exports this series at a constant 0 because it holds no signing key, so an unqualified alert fires forever on most of the mesh and buries the one case this measures. 1 when this replica knows when its active signing key was really created, 0 when it does not. An env-provided seed (MEMQL_IDENTITY_SIGNING_KEY_B64) carries no creation date, so without MEMQL_IDENTITY_SIGNING_KEY_CREATED_AT the only date available is process start -- which measures pod uptime, not key age. Alert on 0 WHERE app=\"identity\": key age is UNOBSERVABLE, not zero.",
	})

	identitySigningKeyRotationSupported = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "identity",
		Name:      "signing_key_rotation_supported",
		Help:      "IDENTITY NODES ONLY -- select app=\"identity\"; every other node type exports this series at a constant 0 because it holds no signing key. 1 when this replica can rotate its own signing key (on-disk MEMQL_IDENTITY_KEY_DIR mode, dev), 0 when it cannot (env-seed mode -- staging/prod). At 0 the in-process 90-day rotation scheduler is INERT and rotation is the manual re-seal-and-roll runbook (memql#3381).",
	})
)

// Sign-in's rejects and the activity retention job.
var (
	authRejectsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Subsystem: "auth",
			Name:      "rejects_total",
			Help:      "Total authentication/authorization rejects, labelled by surface (grpc/http/node), reason, and gRPC status code.",
		},
		[]string{"surface", "reason", "code"},
	)

	authActivityPruned = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "auth",
		Name:      "activity_pruned_total",
		Help:      "IDENTITY NODES ONLY -- select app=\"identity\"; every other node type exports this at a constant 0 because only the identity node runs the sweep. Rows hard-deleted from v1:identity:authActivity by the daily retention job, past MEMQL_IDENTITY_AUTH_ACTIVITY_RETENTION_DAYS (default 30). Unlike v1:identity:auditEvent's observe-only sweep, this one really deletes, so the counter measures work done rather than work identified. A steady non-zero rate is NORMAL and is what the job existing looks like. Alert on a FLAT ZERO over more than a day on a cluster that authenticates anyone -- that means the sweep is not running, and the first thing to break is refresh-token REUSE DETECTION, which reaches back exactly as far as this window and degrades silently to \"stale cookie\" when the rows it keys on are neither pruned nor present.",
	})
)

// authEnabled is 1 while authentication is enforced on this node.
var authEnabled = prometheus.NewGauge(prometheus.GaugeOpts{
	Namespace: namespace,
	Subsystem: "auth",
	Name:      "enabled",
	Help:      "1 when authentication is enforced on this node, 0 when disabled via MEMQL_IDENTITY_ENABLED=false (troubleshooting only -- never staging/prod). Alert on any 0.",
})

// The topology reconciler's continuous purge of superseded heartbeat versions.
var statusHistoryVersionsPurged = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "status_history",
		Name:      "versions_purged_total",
		Help:      "BFF NODES ONLY, and of those only the ONE holding the topology-reconciler lease -- every other node and node type exports this at a constant 0. Superseded versions hard-deleted from the heartbeat concepts, labelled by `concept`: v1:cluster:node. A version goes when a newer version of the same id exists and it is more than an hour old; the latest version of an id is never touched. A version count, not a row count. The concept appends a full new version on every heartbeat (a node every 60 s) and nothing used to remove one: heartbeat versions were what once filled a 32Gi database volume. THE HEALTHY SHAPE IS A STEADY, NON-ZERO RATE: every running node restates its own v1:cluster:node row each minute, so there is always something superseded to remove, and the rate settles at what the heartbeats wrote an hour earlier. A burst after an upgrade is the old backlog being cleared, one batch of up to 500 versions per reconciler tick. Alert on the OTHER direction: no BFF node moving this counter for more than an hour on a running cluster means the purge is not running (no leader, or every statement failing -- the Warn line `status history purge failed` names the concept and the error) and the table is growing by the heartbeats again.",
	},
	[]string{"concept"},
)

// The closed-chunk compaction's passes (component/retention/compact.go). Every
// node type exports them; only the node that ran a pass moves them.
var (
	chunkCompactionRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "database",
		Name:      "chunk_compaction_runs_total",
		Help:      "EVERY NODE TYPE exports this series, moved only by the node that ran a closed-chunk compaction pass (the nightly reclaimClosedChunkSpace automation, or an owner calling closedChunkCompaction). One step per pass, by outcome: compacted (one closed MemoryNodes or SecretMemoryNodes chunk was rewritten and gave space back), planned (a pass with dryRun that would have rewritten one), skipped (nothing was rewritten, and the pass's result says why: no chunk over the thresholds, no room, WAL awaiting archiving, the role does not own the chunk, another pass running), failed (a rewrite was attempted and did not finish, e.g. a reader held the chunk past the 1 s lock timeout; the chunk is exactly as it was). Skipped is the normal night once nothing is left to give back. Alert on failed recurring night after night, and on a flat zero over every outcome for more than two days, which means the pass is not running at all.",
	}, []string{"outcome"})

	chunkCompactionReclaimedBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "database",
		Name:      "chunk_compaction_reclaimed_bytes_total",
		Help:      "EVERY NODE TYPE exports this series, moved only by the node that ran a closed-chunk compaction pass. Bytes a rewrite gave back to the data volume: the chunk's total size (heap, TOAST and indexes) before the rewrite less its size after. Space that retention deletes leave inside a CLOSED chunk is reused by nothing else -- inserts only reach the newest chunk -- so this counter is how that space comes back. A flat value while chunk_compaction_runs_total{outcome=\"skipped\"} rises is the normal state once every closed chunk is compact.",
	})
)

func init() {
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		resultCacheInvalidationEvictions,
		resultCacheInvalidationEvents,
		resultCacheQueryReads,
		queryDuration,
		cacheCollector{},
		automationLoopsStopped,
		dslDeprecatedUses,
		dslBelongsToUndeclared,
		accountAssignmentRows,
		accountFollowTasks,
		jwksKeysetKeys,
		jwksKeysetFingerprint,
		identitySigningKeyCreatedTimestamp,
		identitySigningKeyAgeKnown,
		identitySigningKeyRotationSupported,
		authRejectsTotal,
		authActivityPruned,
		subscriptionRowsDenied,
		wsQueryRejected,
		meshEventsTotal,
		meshCopiesTotal,
		statusHistoryVersionsPurged,
		chunkCompactionRuns,
		chunkCompactionReclaimedBytes,
		authEnabled,
	)
	// Explicit zero so the series exists before the first keyset is
	// observed; an alert on a missing series is harder to reason about
	// than one on a stable 0.
	jwksKeysetFingerprint.Set(0)
	jwksKeysetKeys.Set(0)
	// Auth is enforced by default; the start-up pins this to 0 when the
	// master toggle disables auth for troubleshooting.
	authEnabled.Set(1)
	// The signing-key series are written ONLY by the identity binary
	// (identity.EmitKeysetMetric). Every other node exports them at these
	// zeros, which is honest -- it holds no signing key -- so every alert
	// over them must select app="identity". The Help strings say so too,
	// because an operator writing a rule reads the scrape, not this file;
	// TestSigningKeyHelpNamesTheIdentityScope fails if a Help string loses
	// the scope.
	identitySigningKeyCreatedTimestamp.Set(0)
	identitySigningKeyAgeKnown.Set(0)
	identitySigningKeyRotationSupported.Set(0)
	// The status-history series exist at 0 from boot: the Help string tells an
	// operator to alert on a counter that stops moving, and a rule over a
	// series that does not exist yet evaluates to no data rather than to zero
	// -- which is exactly the state of a purge that has never once run.
	for _, concept := range StatusHistoryConcepts() {
		statusHistoryVersionsPurged.WithLabelValues(concept).Add(0)
	}
	// The compaction's outcomes exist at 0 from boot for the same reason: its
	// Help says to alert on failed recurring and on a flat zero.
	chunkCompactionReclaimedBytes.Add(0)
	for _, outcome := range ChunkCompactionOutcomes() {
		chunkCompactionRuns.WithLabelValues(outcome).Add(0)
	}
}

// ChunkCompactionOutcomes is the closed set of chunk_compaction_runs_total's
// outcome label, in the order the Help string names them.
func ChunkCompactionOutcomes() []string {
	return []string{"compacted", "planned", "skipped", "failed"}
}

// ChunkCompactionRun records one closed-chunk compaction pass by its outcome.
// An outcome outside ChunkCompactionOutcomes is counted as failed rather than
// minting a new series.
func ChunkCompactionRun(outcome string) {
	for _, known := range ChunkCompactionOutcomes() {
		if outcome == known {
			chunkCompactionRuns.WithLabelValues(outcome).Inc()
			return
		}
	}
	chunkCompactionRuns.WithLabelValues("failed").Inc()
}

// ChunkCompactionReclaimed records bytes a rewrite gave back to the volume.
func ChunkCompactionReclaimed(n int64) {
	if n <= 0 {
		return
	}
	chunkCompactionReclaimedBytes.Add(float64(n))
}

// SetIdentitySigningKey publishes the age surface for the ACTIVE Ed25519
// signing key (memql#3381). Called by the identity service at startup, on
// every JWKS serve, and after a rotation.
//
// createdAtKnown is the load-bearing argument. In env-seed mode
// (MEMQL_IDENTITY_SIGNING_KEY_B64) the seed is 32 bytes and nothing else --
// it carries no creation date, and the KeyManager fills CreatedAt with
// time.Now() at construction. Publishing THAT as the key's creation date
// would make a five-year-old key report an age of "since the last pod
// restart": a metric that always looks healthy in exactly the environments
// where rotation never happens, which is the same false-signal shape as the
// dormant scheduler this metric exists to compensate for. So when the
// operator has not stamped MEMQL_IDENTITY_SIGNING_KEY_CREATED_AT, age is
// reported as UNKNOWN (age_known=0, timestamp=0) rather than as zero.
func SetIdentitySigningKey(createdAt time.Time, createdAtKnown, rotationSupported bool) {
	if createdAtKnown && !createdAt.IsZero() {
		identitySigningKeyCreatedTimestamp.Set(float64(createdAt.Unix()))
		identitySigningKeyAgeKnown.Set(1)
	} else {
		identitySigningKeyCreatedTimestamp.Set(0)
		identitySigningKeyAgeKnown.Set(0)
	}
	if rotationSupported {
		identitySigningKeyRotationSupported.Set(1)
	} else {
		identitySigningKeyRotationSupported.Set(0)
	}
}

// IdentitySigningKeyValues returns the current
// (createdTimestampSeconds, ageKnown, rotationSupported) gauge values.
// An introspection/testing aid; production code only ever calls
// SetIdentitySigningKey.
func IdentitySigningKeyValues() (createdTimestamp, ageKnown, rotationSupported float64) {
	return gaugeValue(identitySigningKeyCreatedTimestamp),
		gaugeValue(identitySigningKeyAgeKnown),
		gaugeValue(identitySigningKeyRotationSupported)
}

func gaugeValue(g prometheus.Gauge) float64 {
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		return 0
	}
	return m.GetGauge().GetValue()
}

// SetAuthEnabled records whether authentication is enforced on this node.
// Called once at boot: 1 in the normal (verifier) path, 0 when
// MEMQL_IDENTITY_ENABLED=false selects the local-dev no-auth path.
func SetAuthEnabled(enabled bool) {
	if enabled {
		authEnabled.Set(1)
		return
	}
	authEnabled.Set(0)
}

// AuthEnabledValue returns the current value of the auth-enabled gauge. An
// introspection/testing aid; production code only ever calls SetAuthEnabled.
func AuthEnabledValue() float64 { return gaugeValue(authEnabled) }

// Registry returns the process-wide Prometheus registry. Exposed for
// tests and for callers that want to register additional collectors.
func Registry() *prometheus.Registry { return registry }

// Handler returns the http.Handler serving the Prometheus text exposition
// format. Mounted at GET /metrics by the app bootstrap.
func Handler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

// SetJWKSKeyset records the JWKS this process currently serves (identity
// service) or trusts (per-node verifier): the key count plus a stable
// numeric fingerprint over the sorted set of key ids. Idempotent -- call
// it whenever the keyset is (re)loaded, rotated, or refreshed.
func SetJWKSKeyset(kids []string) {
	jwksKeysetKeys.Set(float64(len(kids)))
	jwksKeysetFingerprint.Set(KeysetFingerprint(kids))
}

// KeysetFingerprint computes the stable numeric fingerprint used by the
// jwks keyset_fingerprint gauge. Exported so tests (and any future
// cross-replica coherence check) can compute the same value. The result
// is the top 52 bits of sha256 over the NUL-delimited sorted kid set,
// which is exactly representable as a float64 (Prometheus gauges carry
// float64). The empty set maps to 0.
func KeysetFingerprint(kids []string) float64 {
	if len(kids) == 0 {
		return 0
	}
	sorted := make([]string, len(kids))
	copy(sorted, kids)
	sort.Strings(sorted)

	h := sha256.New()
	for _, k := range sorted {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0}) // delimiter so {"ab","c"} != {"a","bc"}
	}
	sum := h.Sum(nil)

	var v uint64
	for i := 0; i < 8; i++ {
		v = (v << 8) | uint64(sum[i])
	}
	v &= (uint64(1) << 52) - 1 // keep float64-exact
	return float64(v)
}

// AuthReject records one authentication/authorization reject. Safe to
// call on every reject path; the label set is fixed and low-cardinality.
// Use the Surface*, Reason*, and Code* constants for the arguments.
func AuthReject(surface, reason, code string) {
	authRejectsTotal.WithLabelValues(surface, reason, code).Inc()
}

// AuthRejectValue returns the current value of the auth-reject counter
// for the given label set, or 0 when the series has no observations yet.
// An introspection/testing aid -- prod code only ever calls AuthReject.
func AuthRejectValue(surface, reason, code string) float64 {
	c, err := authRejectsTotal.GetMetricWithLabelValues(surface, reason, code)
	if err != nil {
		return 0
	}
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		return 0
	}
	return m.GetCounter().GetValue()
}

// AuthActivityPruned records rows hard-deleted from v1:identity:authActivity
// by the retention job (memql#4330).
//
// Unlabelled, deliberately. The only dimension worth having would be the
// concept, and there is exactly one; a per-run or per-batch label would be
// unbounded cardinality bought for nothing.
func AuthActivityPruned(n int64) {
	if n <= 0 {
		return
	}
	authActivityPruned.Add(float64(n))
}

// AuthActivityPrunedValue returns the current count, for tests.
func AuthActivityPrunedValue() float64 {
	var m dto.Metric
	if err := authActivityPruned.Write(&m); err != nil {
		return 0
	}
	return m.GetCounter().GetValue()
}

// StatusHistoryConcepts is the closed set of values the `concept` label of
// memql_status_history_versions_purged_total takes: the status concepts whose
// superseded versions the topology reconciler purges. component/node holds the
// same list (statusHistoryConcepts in status_history_purge.go) and is tested
// against this one, so a series is never missing at 0 and never an orphan.
func StatusHistoryConcepts() []string {
	return []string{"v1:cluster:node"}
}

// StatusHistoryVersionsPurged records superseded versions hard-deleted from
// one of the status concepts by the topology reconciler's continuous purge
// (component/node/status_history_purge.go).
//
// LABELLED BY CONCEPT, so a heartbeat concept added to the purge is counted
// apart from the others. Closed at StatusHistoryConcepts, so the cardinality
// is fixed. Counted per batch, as each lands, rather than once per sweep: a
// batch that committed is gone from the table whether or not the next one
// fails.
func StatusHistoryVersionsPurged(concept string, n int64) {
	if n <= 0 {
		return
	}
	statusHistoryVersionsPurged.WithLabelValues(concept).Add(float64(n))
}

// StatusHistoryVersionsPurgedValue returns one concept's count, for tests.
func StatusHistoryVersionsPurgedValue(concept string) float64 {
	return counterValue(statusHistoryVersionsPurged.WithLabelValues(concept))
}
