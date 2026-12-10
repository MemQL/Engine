// Package metrics exposes the process-wide Prometheus metrics surface of a
// MemQL node.
//
// Everything registers on a package-local registry (not the global
// default) so tests stay isolated and the /metrics endpoint is fully
// explicit. The standard Go + process collectors are registered too so
// the endpoint is a complete scrape target.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

const namespace = "memql"

var registry = prometheus.NewRegistry()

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
	)
}

func gaugeValue(g prometheus.Gauge) float64 {
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		return 0
	}
	return m.GetGauge().GetValue()
}

// Registry returns the process-wide Prometheus registry. Exposed for
// tests and for callers that want to register additional collectors.
func Registry() *prometheus.Registry { return registry }

// Handler returns the http.Handler serving the Prometheus text exposition
// format. Mounted at GET /metrics by the app bootstrap.
func Handler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}
