package metrics

import "github.com/prometheus/client_golang/prometheus"

var subscriptionRowsDenied = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "subscription",
		Name:      "rows_denied_total",
		Help:      "Graph-subscription events dropped at fan-out because the subscribing stream's actor may not read the row, labelled by concept. A steady non-zero rate is NORMAL and means the gate is working -- it counts rows a stream asked for and was not entitled to. Alert on a SUSTAINED SPIKE against its own baseline, which is a client subscribing far wider than it can read, not on any non-zero value.",
	},
	[]string{"concept"},
)

// SubscriptionRowDenied records one graph-subscription event dropped at
// fan-out because the subscribing stream may not read the row
// (memql#4309).
//
// Labelled by CONCEPT and by nothing else. Concept ids are a closed,
// low-cardinality set, so they are safe to label on; the row id and the
// actor are not, and labelling by either would put the identifier of a row
// somebody could not read into a metrics store that is usually read more
// widely than the data is.
func SubscriptionRowDenied(concept string) {
	subscriptionRowsDenied.WithLabelValues(concept).Inc()
}

// SubscriptionRowsDeniedValue returns the current count for one concept,
// for tests.
func SubscriptionRowsDeniedValue(concept string) float64 {
	return counterValue(subscriptionRowsDenied.WithLabelValues(concept))
}
