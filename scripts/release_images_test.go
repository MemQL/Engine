package scripts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseImages(t *testing.T) {
	wrapper, err := filepath.Abs("engine-images.sh")
	if err != nil {
		t.Fatal(err)
	}
	repo, bin := t.TempDir(), t.TempDir()
	steps := filepath.Join(bin, "steps")
	pins := filepath.Join(bin, "pins.json")
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	for _, name := range []string{"marker", "deploy/db-image/Dockerfile", "deploy/node-image/Dockerfile"} {
		write(filepath.Join(repo, name), "committed")
	}
	write(filepath.Join(repo, "Makefile"), "test:\n\t@test \"$$(cat marker)\" = committed\n")
	git("add", ".")
	git("-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "sample")
	revision := git("rev-parse", "HEAD")
	write(filepath.Join(repo, "marker"), "dirty")
	write(filepath.Join(repo, "untracked-private"), "private")

	write(filepath.Join(bin, "go"), `#!/bin/bash
set -eu
[[ "$1" = build && "$GOOS/$GOARCH" = linux/arm64 && "$CGO_ENABLED" = 0 ]]
[[ "$(cat marker)" = committed && ! -e untracked-private ]] || exit 41
while [[ "$1" != -o ]]; do shift; done
printf node > "$2"
`)
	write(filepath.Join(bin, "docker"), `#!/bin/bash
set -eu
echo "$*" >> "$STEPS"
id="sha256:$(printf 'a%.0s' {1..64})"
hex=b
case "$*" in *engine-api*) hex=c;; *engine-database*) hex=d;; esac
digest="sha256:$(printf "%0.s$hex" {1..64})"
case "$1" in
  build)
    context="${!#}"
    if [[ " $* " == *" --build-arg NODE_TYPE="* ]]; then
      [[ "$(ls -A "$context")" = node && "$(cat "$context/node")" = node ]] || exit 42
    fi ;;
  image)
    case "$*" in
      *'json .Config.Labels'*)
        ref="${!#}"
        role="${ref#*engine-}"
        role="${role%%@*}"
        printf '{"org.opencontainers.image.revision":"%s","org.opencontainers.image.source":"https://github.com/MemQL/Engine","io.memql.image.role":"%s","io.memql.image.tested":"%s"}\n' "$REVISION" "$role" "$REVISION";;
      *org.opencontainers.image.revision*|*io.memql.image.tested*) echo "$REVISION";;
      *Architecture*) echo linux/arm64;;
      *.Id*)
        if [[ "$*" == *" --platform "* || "$*" == *@sha256:* ]]; then
          printf 'sha256:%064d\n' 1
        else
          echo "$id"
        fi ;;
      *) exit 44;;
    esac ;;
  tag) ;;
  push)
    [[ "${FAULT:-}" != reject || "$*" != *engine-api:* ]] || exit 45
    if [[ "${FAULT:-}" = digest ]]; then digest=sha256:broken; fi
    echo "tag: digest: $digest size: 222" ;;
  pull) ;;
  buildx)
    case "$3" in
      create) [[ "$*" = *" --prefer-index=false "* && "${!#}" = *@sha256:* ]] || exit 69;;
      inspect) echo "$digest";;
      *) exit 70;;
    esac ;;
  *) exit 43;;
esac
`)
	registry := "localhost:5443/team"
	receipt := filepath.Join(bin, "receipt.json")
	run := func(mode, fault string) ([]byte, error) {
		cmd := exec.Command("bash", wrapper, mode)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GO=go", "PATH="+bin+":"+os.Getenv("PATH"),
			"STEPS="+steps, "REVISION="+revision, "IMAGE_PLATFORM=linux/arm64",
			"IMAGE_REGISTRY="+registry, "IMAGE_VERIFICATION="+receipt, "IMAGE_PINS="+pins, "FAULT="+fault)
		return cmd.CombinedOutput()
	}
	if out, err := run("build", ""); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	log, _ := os.ReadFile(steps)
	for _, want := range []string{"--target verified", "--target runtime", "--build-arg NODE_TYPE=identity", "--build-arg NODE_TYPE=bff", revision} {
		if !strings.Contains(string(log), want) {
			t.Errorf("build log missing %q: %s", want, log)
		}
	}
	if strings.Contains(string(log), "push ") {
		t.Fatal("build published an image")
	}
	for _, fault := range []string{"reject", "digest"} {
		write(pins, "previous")
		if out, err := run("publish", fault); err == nil {
			t.Fatalf("%s unexpectedly succeeded: %s", fault, out)
		}
		if data, _ := os.ReadFile(pins); string(data) != "previous" {
			t.Fatalf("%s replaced the previous pins: %s", fault, data)
		}
	}
	if out, err := run("publish", ""); err != nil {
		t.Fatalf("publish: %v: %s", err, out)
	}
	data, err := os.ReadFile(pins)
	if err != nil {
		t.Fatal(err)
	}
	var refs map[string]string
	if err := json.Unmarshal(data, &refs); err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("unexpected pins: %s", data)
	}
	log, _ = os.ReadFile(steps)
	for _, role := range []string{"identity", "api", "database"} {
		want := "localhost:5443/team/engine-" + role + "@sha256:" + strings.Repeat(map[string]string{"identity": "b", "api": "c", "database": "d"}[role], 64)
		if refs[role] != want || !strings.Contains(string(log), want) {
			t.Errorf("unverified %s: %s", role, data)
		}
	}

	// Public release can only copy the exact manifests already exercised together.
	registry = "ghcr.io/example"
	for _, body := range []string{"", `{"engine":{"identity":"localhost:5443/team/engine-identity:latest"}}`,
		`{"engine":{"identity":"` + refs["identity"] + `","api":"` + refs["api"] + `"}}`} {
		write(receipt, body)
		write(steps, "")
		if out, err := run("publish", ""); err == nil {
			t.Fatalf("invalid receipt was accepted: %s", out)
		}
		calls, _ := os.ReadFile(steps)
		if strings.Contains(string(calls), "push ") || strings.Contains(string(calls), "imagetools create") {
			t.Fatalf("invalid receipt reached public registry: %s", calls)
		}
	}
	onlyEngine, _ := json.Marshal(map[string]map[string]string{"engine": refs})
	write(receipt, string(onlyEngine))
	write(steps, "")
	if out, err := run("publish", ""); err == nil {
		t.Fatalf("incomplete cluster receipt was accepted: %s", out)
	}
	if calls, _ := os.ReadFile(steps); strings.Contains(string(calls), "imagetools create") {
		t.Fatalf("partial cluster promoted: %s", calls)
	}
	osRefs := map[string]string{}
	for role, hex := range map[string]string{"identity": "1", "api": "2", "sites": "3", "workbench": "4"} {
		osRefs[role] = "localhost:5443/team/os-" + role + "@sha256:" + strings.Repeat(hex, 64)
	}
	both, _ := json.Marshal(map[string]map[string]string{"engine": refs, "os": osRefs})
	previous := pins
	pins = receipt
	write(receipt, string(both))
	if out, err := run("publish", ""); err == nil {
		t.Fatalf("receipt may be overwritten: %s", out)
	}
	if still, _ := os.ReadFile(receipt); string(still) != string(both) {
		t.Fatal("verification receipt was overwritten")
	}
	pins = previous
	write(receipt, string(both))
	write(steps, "")
	if out, err := run("publish", ""); err != nil {
		t.Fatalf("promotion: %v: %s", err, out)
	}
	calls, _ := os.ReadFile(steps)
	if strings.Contains(string(calls), "\npush ") || strings.Contains(string(calls), "\ntag ") {
		t.Fatalf("promoted a mutable tag: %s", calls)
	}
	outPins, _ := os.ReadFile(pins)
	var public map[string]string
	if err := json.Unmarshal(outPins, &public); err != nil {
		t.Fatal(err)
	}
	for role, pin := range refs {
		dest := strings.Replace(pin, "localhost:5443/team/", registry+"/", 1)
		if public[role] != dest || !strings.Contains(string(calls), " "+pin+"\n") || !strings.Contains(string(calls), "imagetools create") {
			t.Errorf("wrong %s promotion: %s; %s", role, outPins, calls)
		}
	}
}

// A release archive extracted with umask 077 leaves the source script 0700.
// The database checks run as UID 26, so their input must have a mode defined
// by the build, isolated from the runtime image.
func TestDatabaseSmokeScriptIndependentOfArchivePermissions(t *testing.T) {
	dockerfile, err := os.ReadFile("../deploy/db-image/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	before, tail, ok := strings.Cut(string(dockerfile), "FROM operand AS verified\n")
	if !ok {
		t.Fatal("missing non-root database verification stage")
	}
	verified, runtime, ok := strings.Cut(tail, "FROM operand AS runtime\n")
	if !ok || strings.TrimSpace(runtime) != "" {
		t.Fatal("runtime must inherit the unmodified database operand")
	}
	if !strings.Contains(before, "\nUSER 26\n") || strings.Contains(verified, "USER ") {
		t.Fatal("verification must inherit UID 26")
	}
	if !strings.Contains(before, "FROM scratch AS smoke\nCOPY --chmod=0444 smoke-in-container.sh /memql-db-smoke.sh\n") {
		t.Fatal("a 0700 archive script must be staged read-only for UID 26")
	}
	if !strings.Contains(verified, "--mount=type=bind,from=smoke,source=/memql-db-smoke.sh,target=/memql-db-smoke.sh,readonly") {
		t.Fatal("mount the normalized script read-only from the smoke stage")
	}
}
