package instance_test

import (
	"errors"
	"io"
	"os"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"
)

type variable struct {
	Name      string
	Value     string
	ValueFrom struct {
		SecretKeyRef struct {
			Name, Key string
			Optional  bool
		} `yaml:"secretKeyRef"`
	} `yaml:"valueFrom"`
}

type container struct {
	Name, Image string
	Env         []variable
	EnvFrom     []struct {
		Config struct{ Name string } `yaml:"configMapRef"`
		Secret struct{ Name string } `yaml:"secretRef"`
	} `yaml:"envFrom"`
	Ports []struct {
		Name string
		Port int `yaml:"containerPort"`
	}
	Readiness struct {
		HTTP struct{ Path string } `yaml:"httpGet"`
	} `yaml:"readinessProbe"`
	Mounts []struct {
		Name string
		Path string `yaml:"mountPath"`
	} `yaml:"volumeMounts"`
}

type resource struct {
	Kind      string
	Metadata  struct{ Name, Namespace string }
	Resources []string
	Spec      struct {
		Access   []string `yaml:"accessModes"`
		Selector map[string]any
		Ports    []struct {
			Name string
			Port int
		}
		ServiceName string `yaml:"serviceName"`
		Template    struct {
			Metadata struct{ Labels map[string]string }
			Spec     struct {
				ToEnd      int `yaml:"terminationGracePeriodSeconds"`
				Containers []container
				Volumes    []struct {
					Name string
					PVC  struct {
						Claim string `yaml:"claimName"`
					} `yaml:"persistentVolumeClaim"`
				}
			}
		}
		Claims []struct{ Metadata struct{ Name string } } `yaml:"volumeClaimTemplates"`
	}
}

func read(t *testing.T, file string) []resource {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	var docs []resource
	for {
		var r resource
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if r.Kind == "" || r.Metadata.Namespace != "" {
			t.Fatalf("%s contains an unnamed kind or a fixed namespace", file)
		}
		docs = append(docs, r)
	}
	return docs
}

func TestOnlyDedicatedProfileAddsPostgres(t *testing.T) {
	base := read(t, "base/kustomization.yaml")[0]
	resources := base.Resources
	slices.Sort(resources)
	if !slices.Equal(resources, []string{"api.yaml", "files.yaml", "identity.yaml"}) {
		t.Fatalf("unexpected bare instance resources: %v", resources)
	}
	volume := read(t, "base/files.yaml")[0]
	if volume.Kind != "PersistentVolumeClaim" || volume.Metadata.Name != "instance-files" || !slices.Equal(volume.Spec.Access, []string{"ReadWriteOnce"}) {
		t.Fatal("missing local file claim")
	}
	if shared := read(t, "shared/kustomization.yaml")[0].Resources; !slices.Equal(shared, []string{"../base"}) {
		t.Fatalf("shared profile adds %v", shared)
	}
	own := read(t, "dedicated/kustomization.yaml")[0].Resources
	if !slices.Contains(own, "../base") || !slices.Contains(own, "postgres.yaml") {
		t.Fatal("dedicated profile lacks base or database")
	}
	docs := read(t, "dedicated/postgres.yaml")
	if len(docs) != 2 {
		t.Fatal("expected service and StatefulSet")
	}
	var found bool
	for _, r := range docs {
		if r.Kind != "StatefulSet" {
			continue
		}
		found = true
		if r.Spec.ServiceName != "postgres" || len(r.Spec.Claims) != 1 || len(r.Spec.Template.Spec.Containers) != 1 {
			t.Fatal("database needs stable service and persistent storage")
		}
		c := r.Spec.Template.Spec.Containers[0]
		if c.Image != "memql-db:16-dev" || len(c.EnvFrom) != 0 || len(c.Env) != 1 || c.Env[0].Name != "POSTGRES_PASSWORD" || c.Env[0].ValueFrom.SecretKeyRef.Name != "instance-secrets" {
			t.Fatal("database credentials are not isolated")
		}
	}
	if !found {
		t.Fatal("no database StatefulSet")
	}
}

// A node that is to end serves for five seconds more, then waits up to 25 for the
// streams of its clients, and only then writes down that it has stopped. The 30 seconds
// that Kubernetes gives it otherwise are over just then. An API node that is killed
// before it has written that counts as a node until half an hour after its last sign of
// life, and up to ten minutes more (pruneStaleClusterNodes, dsl/cluster). Whoever replaces
// the master key waits for it for that half hour. An identity node is missed sooner, by
// the API node (TopologyReconciler, component/node).
func TestANodeHasTheTimeToSayThatItHasStopped(t *testing.T) {
	for _, name := range []string{"identity", "api"} {
		for _, r := range read(t, "base/"+name+".yaml") {
			if r.Kind == "Deployment" && r.Spec.Template.Spec.ToEnd != 60 {
				t.Errorf("the %s node has %d seconds to end, want 60", name, r.Spec.Template.Spec.ToEnd)
			}
		}
	}
}

func TestNodeImagesPortsAndPrivateSettings(t *testing.T) {
	for _, name := range []string{"identity", "api"} {
		docs := read(t, "base/"+name+".yaml")
		if len(docs) != 2 {
			t.Fatal("each node needs a service and a deployment")
		}
		var dep, svc resource
		for _, r := range docs {
			if r.Metadata.Name != name {
				t.Fatal("unstable name")
			}
			switch r.Kind {
			case "Service":
				svc = r
			case "Deployment":
				dep = r
			}
		}
		if len(dep.Spec.Template.Spec.Containers) != 1 || len(svc.Spec.Ports) != 3 {
			t.Fatal("incomplete node")
		}
		pod := dep.Spec.Template.Spec
		c := pod.Containers[0]
		if c.Name != "node" || c.Image != "memql-local-node:e7" || c.Readiness.HTTP.Path != "/readyz" {
			t.Fatal("node program or readiness check missing")
		}
		if v := c.EnvFrom; len(v) != 1 || v[0].Config.Name != "instance-config" || v[0].Secret.Name != "" {
			t.Fatal("node bulk environment must contain only the common nonsecret configuration")
		}
		if len(svc.Spec.Selector) == 0 || len(dep.Spec.Template.Metadata.Labels) == 0 {
			t.Fatal("missing service selector")
		}
		for selector, value := range svc.Spec.Selector {
			if dep.Spec.Template.Metadata.Labels[selector] != value {
				t.Fatal("service does not select the node")
			}
		}
		secrets := map[string]string{}
		for _, v := range c.Env {
			if ref := v.ValueFrom.SecretKeyRef; ref.Name != "" {
				if ref.Key != v.Name {
					t.Fatal("unexpected secret key")
				}
				secrets[v.Name] = ref.Name
				// An instance has a second master key only while the first one is
				// being replaced, and starts without it. It does not start
				// without any other.
				if ref.Optional != (v.Name == "MEMQL_MASTER_KEY_SECOND") {
					t.Errorf("the %s node's %s is optional: %v", name, v.Name, ref.Optional)
				}
			}
		}
		if secrets["MEMQL_MASTER_KEY_SECOND"] != "instance-secrets" {
			t.Errorf("the %s node cannot be given a second master key", name)
		}
		if name == "api" {
			found := slices.ContainsFunc(c.Env, func(v variable) bool { return v.Name == "MEMQL_NODE_ADDRESS" && v.Value == "[$(POD_IP)]:9090" })
			if !found {
				t.Fatal("API mesh does not advertise its own pod address")
			}
		}
		wantSigner := ""
		if name == "identity" {
			wantSigner = "identity-signing"
		}
		if secrets["MEMQL_IDENTITY_SIGNING_KEY_B64"] != wantSigner || secrets["POSTGRES_PASSWORD"] != "" ||
			secrets["MEMQL_DATABASE_DSN"] != "instance-secrets" || secrets["MEMQL_NODE_BOOTSTRAP_TOKEN"] != "instance-secrets" || secrets["MEMQL_MASTER_KEY"] != "instance-secrets" {
			t.Fatal("node secret scope")
		}
		if len(pod.Volumes) != 1 || pod.Volumes[0].PVC.Claim != "instance-files" || len(c.Mounts) != 1 || c.Mounts[0].Path != "/var/lib/memql/files" {
			t.Fatal("node file storage missing")
		}
		ports := map[string]int{}
		for _, p := range c.Ports {
			ports[p.Name] = p.Port
		}
		for _, p := range svc.Spec.Ports {
			if ports[p.Name] != p.Port {
				t.Fatalf("service and node disagree on %s", p.Name)
			}
			if want := map[string]int{"http": 8080, "grpc": 50051, "mesh": 9090}[p.Name]; p.Port != want {
				t.Errorf("wrong %s port %d", p.Name, p.Port)
			}
		}
	}
}
