package dsl

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded tree's language line must read and declare both keys, every
// directory the embedded tree ships must be recognised as a core domain, and
// nothing else is one.
func TestEmbeddedManifestDeclaresBothKeys(t *testing.T) {
	m, err := EmbeddedManifest()
	if err != nil {
		t.Fatalf("dsl/memql.toml does not read: %v", err)
	}
	if m.Language == "" || m.Edition == "" {
		t.Fatalf("dsl/memql.toml must declare both keys, got %+v", m)
	}
	domains := coreDomains()
	if len(domains) == 0 {
		t.Fatal("no core domain found, so the IsCoreDomain checks below examine nothing")
	}
	for _, d := range domains {
		if !IsCoreDomain(d) {
			t.Errorf("IsCoreDomain(%q) = false for a directory the embedded tree ships", d)
		}
	}
	for _, d := range []string{"", "_reference", "memql.toml", "nosuchdomainhere"} {
		if IsCoreDomain(d) {
			t.Errorf("IsCoreDomain(%q) = true; only the embedded domain directories are core", d)
		}
	}
}

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A memql.toml at the root of MEMQL_DSL_PATH is never read -- the mount reads
// domain directories only -- so an author who put the line there must be told.
func TestRuntimeMountWarnsOfARootManifestNoMountReads(t *testing.T) {
	for _, withRoot := range []bool{true, false} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "rootmanifestprod", "queries.memql"), "// a file\n")
		writeFile(t, filepath.Join(root, "rootmanifestprod", "memql.toml"), "memql = \"1.0\"\nedition = \"2026\"\n")
		if withRoot {
			writeFile(t, filepath.Join(root, "memql.toml"), "memql = \"1.0\"\nedition = \"2026\"\n")
		}
		t.Setenv("MEMQL_DSL_PATH", root)
		logger, buf := captureLogger()
		mounted := MountRuntimeDomainsFromEnv(logger)
		for _, d := range mounted {
			UnregisterTree(d)
		}
		warned := strings.Contains(buf.String(), "is never read")
		if withRoot && !warned {
			t.Errorf("a root-level memql.toml under MEMQL_DSL_PATH must be warned about; log:\n%s", buf.String())
		}
		if !withRoot && warned {
			t.Errorf("no root-level memql.toml, yet the mount warned about one; log:\n%s", buf.String())
		}
	}
}
