package scripts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalUpRefusesInvalidPinBeforeStartingCluster(t *testing.T) {
	root := t.TempDir()
	cli := filepath.Join(root, "bin")
	if err := os.Mkdir(cli, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"docker": "case \"$1\" in ps) echo NAMES install;; *) exit 85;; esac",
		"k3d":    "touch \"$LOCAL_STATE/created\"; exit 86",
	} {
		if err := os.WriteFile(filepath.Join(cli, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	pin := "registry.example.test/releases/node@sha256:" + strings.Repeat("a", 64)
	for _, invalid := range []string{"registry.example.test/releases/node:latest", "node@sha256:" + strings.Repeat("b", 64), pin + "\n", ""} {
		state := t.TempDir()
		manifest := filepath.Join(state, "input.json")
		data, _ := json.Marshal(map[string]string{"identity": pin, "api": invalid, "database": pin})
		if err := os.WriteFile(manifest, data, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "local-instance.sh", "up")
		cmd.Env = append(os.Environ(), "PATH="+cli+":"+os.Getenv("PATH"), "LOCAL_INSTANCE=pin-test", "LOCAL_STATE="+state, "LOCAL_IMAGE_PINS="+manifest)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "invalid image pins") {
			t.Fatalf("expected an invalid pin error before cluster creation, got %s (%v)", out, err)
		}
		if _, err := os.Stat(filepath.Join(state, "created")); !os.IsNotExist(err) {
			t.Fatal("started a cluster with invalid pins")
		}
	}
}

func TestLocalUpRendersAndReusesPublishedPins(t *testing.T) {
	for _, profile := range []string{"shared", "dedicated"} {
		t.Run(profile, func(t *testing.T) {
			state, cli := t.TempDir(), t.TempDir()
			for name, body := range map[string]string{
				"docker": "case \"$1\" in ps) echo NAMES install;; port) echo 127.0.0.1:1234;; *) exit 90;; esac",
				"k3d":    "exit 0",
				"kubectl": `case " $* " in
  *' get secret '*) echo '{"items": []}';;
  *' apply -k '*) for dir in "$@"; do :; done; cat "$dir/kustomization.yaml" > "$LOCAL_STATE/rendered";;
  *' apply '*) cat >/dev/null;;
esac`,
			} {
				if err := os.WriteFile(filepath.Join(cli, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			pins := map[string]string{}
			for _, role := range []string{"identity", "api", "database"} {
				pins[role] = "ghcr.io/example/" + role + "@sha256:" + strings.Repeat("a", 64)
			}
			input := filepath.Join(state, "input")
			data, err := json.Marshal(pins)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{input, ""} {
				cmd := exec.Command("bash", "local-instance.sh", "up")
				cmd.Env = append(os.Environ(), "PATH="+cli+":"+os.Getenv("PATH"), "LOCAL_INSTANCE=pin-test", "LOCAL_STATE="+state, "LOCAL_DATABASE_MODE="+profile, "LOCAL_DATABASE_DSN=local-fixture", "LOCAL_IMAGE_PINS="+file)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("up: %v: %s", err, out)
				}
				rendered, err := os.ReadFile(filepath.Join(state, "rendered"))
				if err != nil {
					t.Fatal(err)
				}
				for role, pin := range pins {
					want := role != "database" || profile == "dedicated"
					if strings.Contains(string(rendered), pin) != want {
						t.Errorf("unexpected %s image in %s", role, rendered)
					}
				}
				if file != "" {
					if err := os.Remove(file); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}
