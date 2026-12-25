package app

import (
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/core/buildinfo"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/logger"
)

// Main is a node program's whole body. The engine's own main.go calls it, and
// so does a program built in another repository: one that blank-imports the
// packages of its MemQL apps, so their init() registrations run, and then
// calls Main. The node type comes from the build tag (-tags identity for the
// sign-in node; -tags bff for the API node), or, untagged, from
// MEMQL_NODE_TYPE: identity, an app's node type, or the API node otherwise.
// Run with the arguments `owner-roles separate|undo` or `master-key
// status|check` it is no node (ownerRolesCommand, masterKeyCommand).
func Main() {
	if len(os.Args) > 1 && os.Args[1] == "owner-roles" {
		os.Exit(ownerRolesCommand(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "master-key" {
		os.Exit(masterKeyCommand(os.Args[2:]))
	}
	serviceLogger := mustCreateServiceLogger()

	Run(RunConfig{
		Logger:  serviceLogger,
		Version: buildinfo.Version(),
		Overrides: Overrides{
			FatalWithLogger:   logger.FatalWithLogger,
			LoadServiceEnvOpt: LoadDefaultServiceEnvOptions,
		},
		// The health-dependency surface, so /healthz reports per-component
		// readiness.
		SetHealth: func(deps []common.Dependency) {
			server.SetHealthDependencies(deps)
		},
		// Graceful shutdown: on SIGTERM, flip /healthz and /readyz to 503
		// (BeginDrain) so the orchestrator and the load balancer de-route the
		// node; keep serving for the drain delay (the endpoint-removal
		// window); wait up to GracePeriod for in-flight client streams
		// (ActiveWork) to finish; mark the node Stopped; and then stop. The
		// orchestrator's termination grace period must exceed DrainDelay plus
		// GracePeriod plus the Stop budget.
		BeginDrain:  func() { server.SetDraining(true) },
		DrainDelay:  resolveShutdownDrainDelay(serviceLogger),
		GracePeriod: resolveShutdownGracePeriod(serviceLogger),
		// In-flight accounting for the drain wait: the client-facing
		// MemqlService.Stream session count. Mesh streams ride other services
		// and are infrastructure, not client work.
		ActiveWork: func() int64 { return server.ActiveStreams() },
	})
}

// resolveShutdownDrainDelay reads MEMQL_SHUTDOWN_DRAIN_DELAY (a Go duration
// string, e.g. "5s") and falls back to DefaultShutdownDrainDelay. An
// unparseable value logs a warning and uses the default.
func resolveShutdownDrainDelay(logger *slog.Logger) time.Duration {
	raw := strings.TrimSpace(os.Getenv("MEMQL_SHUTDOWN_DRAIN_DELAY"))
	if raw == "" {
		return DefaultShutdownDrainDelay
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		if logger != nil {
			logger.Warn("invalid MEMQL_SHUTDOWN_DRAIN_DELAY; using default",
				"value", raw, "default", DefaultShutdownDrainDelay.String())
		}
		return DefaultShutdownDrainDelay
	}
	return d
}

// resolveShutdownGracePeriod reads MEMQL_SHUTDOWN_GRACE_PERIOD (a Go duration
// string, e.g. "25s"), the bound on how long the graceful drain waits for
// in-flight client streams after the node is de-routed, and falls back to
// DefaultShutdownGracePeriod. An unparseable value logs a warning and uses the
// default.
func resolveShutdownGracePeriod(logger *slog.Logger) time.Duration {
	raw := strings.TrimSpace(os.Getenv("MEMQL_SHUTDOWN_GRACE_PERIOD"))
	if raw == "" {
		return DefaultShutdownGracePeriod
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		if logger != nil {
			logger.Warn("invalid MEMQL_SHUTDOWN_GRACE_PERIOD; using default",
				"value", raw, "default", DefaultShutdownGracePeriod.String())
		}
		return DefaultShutdownGracePeriod
	}
	return d
}

// mustCreateServiceLogger builds the node's logger: JSON on stdout, through
// core/logger.New so the redaction handler, the ordered JSON writer and the
// component-name field are in place, at the level
// MEMQL_SERVICE_CAPABILITIES_LOGGING_LOG_LEVEL names.
func mustCreateServiceLogger() *slog.Logger {
	serviceOpts, err := LoadDefaultServiceEnvOptions()
	if err != nil {
		logger.Fatal("failed to load service environment options", "error", err)
	}

	level := slog.LevelInfo
	if strings.TrimSpace(serviceOpts.LoggerLevel) != "" {
		var parsedLevel slog.Level
		if err := parsedLevel.UnmarshalText([]byte(strings.ToLower(serviceOpts.LoggerLevel))); err != nil {
			logger.Fatal("invalid service log level", "error", err)
		}
		level = parsedLevel
	}

	return logger.New(common.ComponentName(serviceOpts.Name), os.Stdout, level)
}
