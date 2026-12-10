package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerExposesMetrics(t *testing.T) {
	ResultCacheQueryRead("handlerProbe", true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)
	for _, want := range []string{
		"memql_result_cache_query_reads_total",
		"go_goroutines",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("/metrics output missing %q", want)
		}
	}
}

// TestNoAIMetricsAreExported proves the AI work code's metrics stayed out of
// the engine: no series under memql_ai_ is exported, from boot or after any
// cache registers.
func TestNoAIMetricsAreExported(t *testing.T) {
	for _, line := range strings.Split(scrape(t), "\n") {
		if strings.Contains(line, "memql_ai_") {
			t.Errorf("an AI series is exported: %q", line)
		}
	}
}
