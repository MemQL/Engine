// Contract tests for proto-gen.sh. Each rule encodes a failure that happened,
// so each assertion is a regression net rather than style policing.
package scripts

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

const protoGenScript = "proto-gen.sh"

func protoGenSource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(protoGenScript)
	if err != nil {
		t.Fatalf("read %s: %v", protoGenScript, err)
	}
	return string(raw)
}

// TestProtoGen_CheckDoesNotRestoreFromGit is the data-loss net. `--check`
// regenerates into the working tree and then puts it back. Putting it back
// with `git checkout --` restores HEAD, not what was there, so a regeneration
// not yet committed was deleted while the check reported "no drift". The
// restore must come from a backup taken before regenerating.
func TestProtoGen_CheckDoesNotRestoreFromGit(t *testing.T) {
	src := protoGenSource(t)

	restoreFromGit := regexp.MustCompile(`git checkout\s+--\s+"\$\{GEN_PATHS`)
	if restoreFromGit.MatchString(src) {
		t.Error("proto-gen.sh restores the generated tree with `git checkout -- ${GEN_PATHS[@]}`; " +
			"that resets to HEAD and silently discards an uncommitted regeneration. " +
			"Restore from a backup taken before regenerating instead.")
	}
	if !strings.Contains(src, "backup") {
		t.Error("proto-gen.sh --check must back the generated trees up before regenerating " +
			"so it can restore exactly what it found")
	}
}

// TestProtoGen_ProtocIsPinned is the churn net. The generated body is decided
// by the plugin, but the `// protoc vX.Y.Z` header is not, so an unpinned
// protoc rewrites that line in every generated file and a one-message change
// becomes a diff across all of them.
func TestProtoGen_ProtocIsPinned(t *testing.T) {
	src := protoGenSource(t)

	pin := regexp.MustCompile(`readonly PROTOC_VERSION="[0-9]+\.[0-9]+"`)
	if !pin.MatchString(src) {
		t.Error("proto-gen.sh must pin PROTOC_VERSION -- an unpinned protoc rewrites the " +
			"version stamp in every generated file")
	}
	if !strings.Contains(src, "resolve_protoc") {
		t.Error("proto-gen.sh must provision the pinned protoc itself (bin/tools/) rather " +
			"than trusting whatever is on PATH")
	}
}

// TestProtoGen_FallsBackToSystemProtoc pins the availability tradeoff. A
// releases outage must not block a proto change, so the script degrades to a
// system protoc. That is safe for --check because it diffs with the version
// stamp ignored; a plain regenerate may churn the stamp, so the fallback warns.
func TestProtoGen_FallsBackToSystemProtoc(t *testing.T) {
	src := protoGenSource(t)

	if !strings.Contains(src, "command -v protoc") {
		t.Error("proto-gen.sh must fall back to a system protoc when the pinned download " +
			"fails; a releases outage should not block a proto change")
	}
	if !strings.Contains(src, "WARNING") {
		t.Error("the protoc fallback must warn -- silently generating with an unpinned " +
			"protoc reintroduces the stamp churn the pin exists to prevent")
	}
	if !strings.Contains(src, "STAMP_IGNORE") {
		t.Error("the drift diff must keep ignoring the protoc version stamp, or a fallback " +
			"protoc would report false drift")
	}
}

// TestProtoGen_ScriptIsValidBash keeps a syntax error from surfacing as a
// confusing generation error.
func TestProtoGen_ScriptIsValidBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	out, err := exec.Command("bash", "-n", protoGenScript).CombinedOutput()
	if err != nil {
		t.Errorf("bash -n %s failed: %v\n%s", protoGenScript, err, out)
	}
}

// TestProtoGen_PluginToolchainIsPinned is the reproducibility net. The plugin
// version alone does not fix the output: protoc-gen-go formats its result with
// go/format, whose comment rendering changed between Go 1.26 and 1.27, so the
// toolchain that compiles the plugin is a pin of its own. Left unpinned, the
// committed bytes depend on whoever regenerated last, and the drift check fails
// with a diff of comment indentation in files nobody touched.
func TestProtoGen_PluginToolchainIsPinned(t *testing.T) {
	src := protoGenSource(t)

	pin := regexp.MustCompile(`readonly PROTOC_PLUGIN_GOTOOLCHAIN="go[0-9]+\.[0-9]+(\.[0-9]+)?"`)
	if !pin.MatchString(src) {
		t.Error("proto-gen.sh must pin PROTOC_PLUGIN_GOTOOLCHAIN -- the Go toolchain that " +
			"compiles protoc-gen-go decides the comment rendering in every generated .pb.go")
	}

	// Every plugin build must USE the pin.
	for i, line := range strings.Split(src, "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") || !strings.Contains(code, "go install") {
			continue
		}
		if !strings.Contains(code, `GOTOOLCHAIN="${PROTOC_PLUGIN_GOTOOLCHAIN}"`) {
			t.Errorf("proto-gen.sh:%d installs a plugin without the pinned toolchain:\n  %s\n"+
				"Every `go install` here must be prefixed with "+
				"GOTOOLCHAIN=\"${PROTOC_PLUGIN_GOTOOLCHAIN}\".", i+1, code)
		}
	}

	// The cached plugin directory is keyed on the pins, so bumping one lands in
	// a new directory rather than silently reusing binaries built under the old
	// value.
	if !strings.Contains(src, `protoc-plugins-${PROTOC_GEN_GO_VERSION}-${PROTOC_GEN_GO_GRPC_VERSION}-${PROTOC_PLUGIN_GOTOOLCHAIN}`) {
		t.Error("the cached plugin directory must be keyed on PROTOC_PLUGIN_GOTOOLCHAIN as " +
			"well as the two plugin versions, or a bump silently reuses the binaries " +
			"built under the previous pin")
	}
}
