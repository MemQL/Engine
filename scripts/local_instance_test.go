package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalInstanceRefusesUnownedClusterAndUnsafeName(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action string
		marker bool
		want   string
	}{
		{"../other", "up", false, "invalid instance name"},
		{"sample", "down", false, "ownership"},
		{"sample", "down", true, "ownership"},
	} {
		t.Run(tc.action+"-"+filepath.Base(tc.name), func(t *testing.T) {
			state := t.TempDir()
			if tc.marker {
				if err := os.WriteFile(filepath.Join(state, "owner"), []byte("expected"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			bin := t.TempDir()
			// Model an existing container owned by someone else. Any removal is a failure.
			docker := "#!/bin/sh\ncase \"$1\" in ps) printf 'NAMES install\\nk3d-sample-server-0 other\\n';; *) exit 99;; esac\n"
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0700); err != nil {
				t.Fatal(err)
			}
			k3d := "#!/bin/sh\necho invoked >>\"$LOCAL_STATE/k3d-called\"\nexit 99\n"
			if err := os.WriteFile(filepath.Join(bin, "k3d"), []byte(k3d), 0700); err != nil {
				t.Fatal(err)
			}
			c := exec.Command("bash", "local-instance.sh", tc.action)
			c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOCAL_STATE="+state, "LOCAL_INSTANCE="+tc.name)
			out, err := c.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("want %q, got %s (%v)", tc.want, out, err)
			}
			if _, err := os.Stat(filepath.Join(state, "k3d-called")); !os.IsNotExist(err) {
				t.Fatal("invoked k3d for an unowned cluster")
			}
		})
	}
}

func TestRemovingSharedClusterKeepsKeysForItsSurvivingDatabase(t *testing.T) {
	state := t.TempDir()
	for name, value := range map[string]string{"name": "sample", "owner": "match", "profile": "shared", "node.env": "FIXTURE=key", "identity.env": "FIXTURE=key"} {
		if err := os.WriteFile(filepath.Join(state, name), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	// The cluster is asked first which keys it has. This one says that it has none.
	for name, script := range map[string]string{"docker": "[ $1 = port ] && echo 127.0.0.1:1 || printf 'NAMES install\\nk3d-sample-server-0 match\\n'", "k3d": "exit 0", "kubectl": `echo '{"items": []}'`} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "local-instance.sh", "down")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOCAL_STATE="+state, "LOCAL_INSTANCE=sample")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s (%v)", out, err)
	}
	for _, name := range []string{"node.env", "identity.env"} {
		b, err := os.ReadFile(filepath.Join(state, name))
		if err != nil || string(b) != "FIXTURE=key\n" {
			t.Errorf("lost %s", name)
		}
	}
}
