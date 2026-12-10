package dsl

// runtime_mount.go mounts domains from disk at boot. It is the run-time
// counterpart to RegisterTree: where a binary carries a domain compiled in, a
// node can also read domains from the directory MEMQL_DSL_PATH names, so the
// same engine image runs DSL it was not built with.

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/MemQL/Engine/core/dslfs"
)

// MountRuntimeDomainsFromEnv registers every domain directory found under
// MEMQL_DSL_PATH into the unified Tree() via os.DirFS -- the same overlay
// RegisterTree builds at compile time, sourced from disk. It MUST
// run before the first Tree() walk (i.e. before the concept/function/shape/…
// loaders in app bootstrap). No-op when MEMQL_DSL_PATH is unset.
//
// Expected layout mirrors the embedded tree: MEMQL_DSL_PATH/<domain>/
// <construct>s.memql, one directory per namespace.
// Directory names beginning with "_" or "." are skipped (soft-disabled /
// hidden, matching the walker convention). A directory whose name collides
// with a core embedded domain is skipped with a warning — the embedded tree
// owns that namespace and RegisterTree would reject the collision.
//
// Returns the domain names mounted (for structured logging + tests).
func MountRuntimeDomainsFromEnv(logger *slog.Logger) []string {
	root := dslfs.PathFromEnv()
	if root == "" {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if logger != nil {
			logger.Warn("MEMQL_DSL_PATH runtime mount: root unreadable; ignoring",
				"component", "dsl.runtimeMount", "root", root, "err", err)
		}
		return nil
	}

	core := make(map[string]struct{})
	for _, d := range coreDomains() {
		core[d] = struct{}{}
	}

	var mounted []string
	for _, e := range entries {
		if !e.IsDir() {
			// A language line at the ROOT is never read: only
			// domain directories are mounted, so each carries its own
			// <domain>/memql.toml. Warned because the author meant something by
			// it, and every domain without its own is refused at boot.
			if e.Name() == dslfs.ManifestFile && logger != nil {
				logger.Warn("MEMQL_DSL_PATH: "+dslfs.ManifestFile+" at the root is never read; declare the language line in each domain directory as <domain>/"+dslfs.ManifestFile,
					"component", "dsl.runtimeMount",
					"path", filepath.Join(root, e.Name()))
			}
			continue
		}
		domain := e.Name()
		if strings.HasPrefix(domain, "_") || strings.HasPrefix(domain, ".") {
			continue
		}
		if _, isCore := core[domain]; isCore {
			if logger != nil {
				logger.Warn("MEMQL_DSL_PATH: ignoring runtime domain that collides with a core embedded domain",
					"component", "dsl.runtimeMount", "domain", domain)
			}
			continue
		}
		// A directory whose name cannot be a domain's is left out, and the
		// node keeps starting: nothing a package ships may stop it.
		if err := ValidateRuntimeDomainName(domain); err != nil {
			if logger != nil {
				logger.Error("MEMQL_DSL_PATH: runtime domain left out: its directory name cannot be a domain's",
					"component", "dsl.runtimeMount", "domain", domain, "error", err.Error())
			}
			continue
		}
		if err := registerRuntimeTree(domain, os.DirFS(filepath.Join(root, domain))); err != nil {
			if logger != nil {
				logger.Error("MEMQL_DSL_PATH: runtime domain left out: it cannot be mounted",
					"component", "dsl.runtimeMount", "domain", domain, "error", err.Error())
			}
			continue
		}
		mounted = append(mounted, domain)
		if logger != nil {
			logger.Info("MEMQL_DSL_PATH: mounted runtime DSL domain",
				"component", "dsl.runtimeMount",
				"domain", domain,
				"path", filepath.Join(root, domain))
		}
	}
	if logger != nil {
		logger.Info("MEMQL_DSL_PATH: runtime DSL mount complete",
			"component", "dsl.runtimeMount", "root", root, "domainsMounted", len(mounted))
	}
	return mounted
}
