//go:build !identity

package app

import "log/slog"

// Build constructs the API node: with -tags bff, and as the untagged default.
func Build(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	return buildAPINode(serviceLogger, version, overrides)
}
