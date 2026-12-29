package memql

import (
	"os"
	"strconv"
	"strings"
)

const (
	defaultMaxResults = 500
	defaultMaxWindow  = 5000
	// defaultListCap is the implicit row cap the engine applies to a
	// list-returning query that arrives WITHOUT an explicit window -- no
	// `paginate` and no `sort` directive. It is the runtime backstop for the
	// pagination authoring rule: even if an unmarked list query slips past
	// authoring, it can never pull more than this many rows. A query that
	// paginates or sorts states its own window and is unaffected; a query
	// marked `@unbounded("reason")` is rewritten to an explicit paginate and
	// likewise bypasses the cap. Override via
	// MEMQL_MEMORY_ENGINE_DEFAULT_LIST_CAP. Tunable but always clamped to
	// <= MaxResults (it is a tighter default, never a wider one).
	defaultListCap            = 50
	defaultCacheSize          = int64(1024)
	defaultCacheMaxTTLSeconds = int64(0)

	envMaxResults     = "MEMQL_MEMORY_ENGINE_MAX_RESULTS"
	envMaxWindow      = "MEMQL_MEMORY_ENGINE_MAX_WINDOW"
	envDefaultListCap = "MEMQL_MEMORY_ENGINE_DEFAULT_LIST_CAP"
	envCacheSize      = "MEMQL_MEMORY_ENGINE_CACHE_MAX_ITEMS"
	envCacheMaxTTL    = "MEMQL_CACHE_MAX_TTL"
)

type engineConfig struct {
	MaxResults         int
	MaxWindow          int
	DefaultListCap     int
	CacheSize          int64
	CacheMaxTTLSeconds int64
	// CacheTTLSeconds is defaultResultCacheTTLSeconds where it is 0. No setting changes it, only
	// a test that must not depend on how fast the machine is.
	CacheTTLSeconds int64
}

func loadEngineConfigFromEnv() engineConfig {
	cfg := engineConfig{
		MaxResults:         defaultMaxResults,
		MaxWindow:          defaultMaxWindow,
		DefaultListCap:     defaultListCap,
		CacheSize:          defaultCacheSize,
		CacheMaxTTLSeconds: defaultCacheMaxTTLSeconds,
	}

	if value, ok := os.LookupEnv(envMaxResults); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed > 0 {
			cfg.MaxResults = parsed
		}
	}

	if value, ok := os.LookupEnv(envMaxWindow); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed > cfg.MaxResults {
			cfg.MaxWindow = parsed
		}
	}

	if value, ok := os.LookupEnv(envDefaultListCap); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed > 0 {
			cfg.DefaultListCap = parsed
		}
	}
	// The implicit list cap is a TIGHTER default than MaxResults, never a
	// wider one -- clamp it so a misconfigured override can't quietly
	// widen the backstop above the page-size ceiling.
	if cfg.DefaultListCap <= 0 || cfg.DefaultListCap > cfg.MaxResults {
		cfg.DefaultListCap = cfg.MaxResults
	}

	if value, ok := os.LookupEnv(envCacheSize); ok {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && parsed > 0 {
			cfg.CacheSize = parsed
		}
	}

	if value, ok := os.LookupEnv(envCacheMaxTTL); ok {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && parsed >= 0 {
			cfg.CacheMaxTTLSeconds = parsed
		}
	}

	return cfg
}
