package dslfs

import (
	"os"
	"strings"
)

// envPathKey names the setting that points at the domains mounted at run time.
const envPathKey = "MEMQL_DSL_PATH"

// PathFromEnv returns the root named by MEMQL_DSL_PATH, whose domain
// directories are mounted beside the embedded tree at boot, or "" when the
// variable is unset or empty. Whitespace is trimmed.
func PathFromEnv() string {
	return strings.TrimSpace(os.Getenv(envPathKey))
}
