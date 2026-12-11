//go:build identity

package app

import "log/slog"

// Build constructs the sign-in node (-tags identity).
func Build(serviceLogger *slog.Logger, version string, overrides Overrides) *App {
	return buildSignInNode(serviceLogger, version, overrides)
}
