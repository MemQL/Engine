package config

import (
	"os"
	"strings"
)

// IdentityAuthEnabled reports the master authentication toggle
// (MEMQL_IDENTITY_ENABLED) for the nodes that verify bearers. It defaults
// TRUE: authentication is ENFORCED unless explicitly disabled. Setting it to a
// falsy value turns auth OFF for troubleshooting: the node then runs the
// local-dev no-auth identity (see component/grpc/local_dev_stream_interceptor.go).
// Recognized off values (case-insensitive): false, 0, no, off. Any other
// value, including unset, means enabled (secure default).
//
// This is a MASTER toggle, present in every environment; only its value
// varies. It must NEVER be set false in staging or production.
func IdentityAuthEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MEMQL_IDENTITY_ENABLED"))) {
	case "false", "0", "no", "off":
		return false
	default:
		return true
	}
}
