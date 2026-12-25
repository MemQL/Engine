package scripts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
)

// local_key_test.go -- the commands that replace the master key of a local
// instance, and the one that brings its keys home: what each does, what it
// refuses, and that no key is lost or shown, by `up` neither, wherever it is
// stopped. They run for real, in a state directory of the test's own. Their
// cluster is played (local_key_cluster_test.go).

const instanceOwner = "the-owner-of-this-instance"

// unfinished is where a command keeps in the state directory what it writes.
const unfinished = ".memql-local.tmp"

// everyCommand is all that there are.
var everyCommand = strings.Fields("up key-new key-swap key-drop key-fetch down")

// programs is every program that a command starts here.
var programs = strings.Fields("cat chmod cp date dirname docker jq k3d kubectl mkdir mv openssl perl rm sleep")

// instance is a local instance: its state directory, and the cluster that its
// commands reach.
type instance struct {
	testing.TB
	dir, state string
	// shell is the key of somebody else's instance, which the shell has that the
	// commands are started from.
	shell string
}

func emptyInstance(t testing.TB) *instance {
	t.Helper()
	i := &instance{TB: t, dir: t.TempDir(), shell: newKey()}
	i.state = filepath.Join(i.dir, "the state")
	for _, name := range []string{i.state, filepath.Join(i.dir, "bin"), filepath.Join(i.dir, "cluster")} {
		must(os.MkdirAll(name, 0o700))
	}
	itself, err := os.Executable()
	must(err)
	for _, name := range programs {
		must(os.Symlink(itself, filepath.Join(i.dir, "bin", name)))
	}
	bash, err := exec.LookPath("bash")
	must(err)
	must(os.Symlink(bash, filepath.Join(i.dir, "bin", "bash")))
	must(os.WriteFile(filepath.Join(i.dir, "cluster", "is.json"), []byte(`{"Gone":true}`), 0o600))
	return i
}

// clusterOnly lets the small programs do their work without this one in between,
// where a test is about the cluster: they are most of what a command starts.
func (i *instance) clusterOnly() *instance {
	for _, name := range strings.Fields("cat chmod cp date dirname jq mkdir mv perl") {
		program, err := exec.LookPath(name)
		must(err)
		link := filepath.Join(i.dir, "bin", name)
		must(os.Remove(link))
		must(os.Symlink(program, link))
	}
	return i
}

// newInstance is an instance with one key, as `make local-up` leaves it, or with
// two on every node. A node that needs no key belongs to it, and is in nobody's
// way.
func newInstance(t testing.TB, keys int) *instance {
	t.Helper()
	i, first, second := emptyInstance(t), newKey(), ""
	if keys == 2 {
		second = newKey()
	}
	for name, text := range map[string]string{"owner": instanceOwner, "name": "sample", "namespace": "memql\n", "profile": "dedicated\n", "node.env": nodeEnv(first, second)} {
		i.write(name, text)
	}
	i.change(func(c *cluster) {
		*c = cluster{Owner: instanceOwner, In: "memql", Stays: 1, Secret: i.settings()}
		c.start("identity")
		c.start("api")
		c.Nodes = append(c.Nodes, playedNode{ID: "worker", Deployment: "worker"})
	})
	return i
}

// readyFor is an instance on which a command has something to do.
func readyFor(t testing.TB, action string) *instance {
	t.Helper()
	if action == "key-new" {
		return newInstance(t, 1)
	}
	i := newInstance(t, 2)
	switch action {
	case "key-drop":
		i.change(func(c *cluster) { c.sealAgain(3) })
	case "key-fetch": // the key was replaced since, out of another copy of the directory
		i.write("node.env", nodeEnv(newKey(), ""))
		i.fromAnotherDay()
	}
	return i
}

// shared has the data of an instance stand outside its cluster.
func (i *instance) shared() *instance {
	i.write("profile", "shared\n")
	i.change(func(c *cluster) { c.Outside = true })
	return i
}

// fromAnotherDay has the state directory be older than the cluster, and answers the
// marks of those keys in the cluster that are in no file of it.
func (i *instance) fromAnotherDay() (lacks []string) {
	kept := keptKeys(i.state)
	i.change(func(c *cluster) {
		for _, key := range c.keys() {
			if key != "" && !slices.Contains(kept, key) {
				lacks = append(lacks, mark(key))
			}
		}
		kept = append(kept, c.keys()...)
		needed := slices.Clone(c.Stored)
		for _, n := range c.Nodes {
			needed = append(needed, n.First, n.Second)
		}
		c.AnotherDay, c.OnNodes = true, slices.DeleteFunc(needed, func(key string) bool { return key == "" || slices.Contains(kept, key) })
	})
	return lacks
}

func must1[T any](is T, err error) T {
	must(err)
	return is
}

func newKey() string {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	must(err)
	return hex.EncodeToString(key)
}

func mark(key string) string { return marks(key, "").Seals }

// nodeEnv is node.env with these keys. The rest of it has to stay as it is.
func nodeEnv(first, second string) string {
	keys := "MEMQL_MASTER_KEY=" + first + "\n"
	if second != "" {
		keys += "MEMQL_MASTER_KEY_SECOND=" + second + "\n"
	}
	return "# A line of somebody's own.\nPOSTGRES_PASSWORD=a\\n b=c$d`e`\"f'*  \n\nMEMQL_DATABASE_DSN=postgres://memql:x%20y@postgres:5432/memql?sslmode=disable\n" +
		keys + "  MEMQL_NODE_BOOTSTRAP_TOKEN=\tan end\n"
}

func retiredLine(key string) string {
	return fmt.Sprintf("2026-01-02T03:04:05Z %s %s\n", mark(key), key)
}

func (i *instance) write(name, text string) {
	must(os.WriteFile(filepath.Join(i.state, name), []byte(text), 0o600))
}

func (i *instance) read(name string) string {
	data, err := os.ReadFile(filepath.Join(i.state, name))
	if err != nil {
		i.Helper()
		i.Fatal(err)
	}
	return string(data)
}

func (i *instance) settings() map[string]string {
	settings, err := envFile(filepath.Join(i.state, "node.env"))
	must(err)
	return settings
}

// keys is the two keys in node.env.
func (i *instance) keys() (first, second string) {
	settings := i.settings()
	return settings[secret.EnvMasterKey], settings[secret.EnvSecondMasterKey]
}

func (i *instance) change(how func(*cluster)) { playing(i.dir, how) }

func (i *instance) cluster() (is cluster) {
	i.change(func(c *cluster) { is = *c })
	return is
}

// slept is how long all commands so far would have waited.
func (i *instance) slept() (all time.Duration) {
	for _, c := range callsIn(i.dir) {
		if c.Program == "sleep" {
			seconds, err := time.ParseDuration(c.Args[0] + "s")
			must(err)
			all += seconds
		}
	}
	return all
}

// count is how often a command has asked for something.
func (i *instance) count(does string) (n int) {
	for _, c := range callsIn(i.dir) {
		if c.does() == does {
			n++
		}
	}
	return n
}

// command is a command that has not been started.
func (i *instance) command(action string, settings ...string) *exec.Cmd {
	cmd := exec.Command(filepath.Join(i.dir, "bin", "bash"), "local-instance.sh", action)
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(i.dir, "bin"), realPrograms + "=" + os.Getenv("PATH"), playedIn + "=" + i.dir,
		"HOME=" + i.dir, "LOCAL_INSTANCE=sample", "LOCAL_STATE=" + i.state, secret.EnvMasterKey + "=" + i.shell,
	}, settings...)
	return cmd
}

// run runs a command, and looks for what must never be.
func (i *instance) run(action string, settings ...string) (said string, err error) {
	i.Helper()
	out, err := i.command(action, settings...).CombinedOutput()
	i.nothingIsLostOrShown(string(out))
	return string(out), err
}

// goes runs a command that has to come to its end.
func (i *instance) goes(action string, settings ...string) string {
	i.Helper()
	said, err := i.run(action, settings...)
	if err != nil {
		i.Fatalf("%s: %v\n%s", action, err, i.hidden(said))
	}
	if strings.Contains(said, "before it was done") {
		i.Errorf("%s has come to its end, and says something else:\n%s", action, i.hidden(said))
	}
	return said
}

// refuses runs a command that must not come to its end, and has to say why.
func (i *instance) refuses(why []string, action string, settings ...string) string {
	i.Helper()
	said, err := i.run(action, settings...)
	if err == nil {
		i.Fatalf("%s goes to its end:\n%s", action, i.hidden(said))
	}
	i.says(said, why...)
	return said
}

func (i *instance) says(said string, parts ...string) {
	i.Helper()
	for _, part := range parts {
		if !strings.Contains(said, part) {
			i.Errorf("nothing is said of %q:\n%s", part, i.hidden(said))
		}
	}
}

// everyKey is every key that there is here, one that was made and never used and
// the one of the shell included.
func (i *instance) everyKey() []string {
	keys := append(keptKeys(i.state), i.shell)
	// The other secrets of an instance count as well. Its owner is none.
	made, _ := os.ReadFile(filepath.Join(i.dir, "made"))
	keys = append(keys, regexp.MustCompile(`(?m)^(?:[0-9a-f]{64}|[0-9A-Za-z+/]{43}=)$`).FindAllString(string(made), -1)...)
	c := i.cluster()
	keys = append(append(keys, c.keys()...), c.Stored...)
	for _, settings := range c.Elsewhere {
		keys = append(keys, settings[secret.EnvMasterKey])
	}
	for _, n := range c.Nodes {
		keys = append(keys, n.First, n.Second)
	}
	slices.Sort(keys)
	return slices.DeleteFunc(slices.Compact(keys), func(key string) bool { return key == "" })
}

// hidden is a text without the keys in it: also what a failing test says is read
// by somebody.
func (i *instance) hidden(text string) string {
	for n, key := range i.everyKey() {
		text = strings.ReplaceAll(text, key, fmt.Sprintf("<key %d>", n))
	}
	return text
}

// nothingIsLostOrShown looks at what holds after every command, however it ends.
func (i *instance) nothingIsLostOrShown(said string) {
	i.Helper()
	c, keys := i.cluster(), i.everyKey()
	for _, wrong := range c.Wrong {
		i.Error(wrong)
	}
	shown := func(where string, texts ...string) {
		for _, key := range keys {
			for _, text := range texts {
				if showsPartOf(text, key) {
					i.Errorf("a key is in %s", where)
					return
				}
			}
		}
	}
	shown("the output", said)
	for _, call := range callsIn(i.dir) {
		shown("the command line of "+call.does(), call.Args...)
		shown("the environment of "+call.does(), call.Environment...)
	}
	for _, value := range c.Secret {
		if showsPartOf(value, i.shell) {
			i.Error("the cluster has the key of the shell")
		}
	}
	for name, file := range i.files() {
		if showsPartOf(file.text, i.shell) {
			i.Errorf("%s has the key of the shell", name)
		}
		if _, keeps := keyLines[name]; !keeps && name != "identity.env" {
			shown(name, file.text)
		} else if file.mode != 0o600 {
			i.Errorf("%s is not for its owner alone: %o", name, file.mode)
		}
		if strings.HasPrefix(name, ".") {
			i.Errorf("%s is left", name)
		}
	}
}

type file struct {
	text string
	mode fs.FileMode
}

// files is every file in the state directory.
func (i *instance) files() map[string]file {
	files := map[string]file{}
	must(filepath.WalkDir(i.state, func(name string, d fs.DirEntry, err error) error {
		must(err)
		rel, err := filepath.Rel(i.state, name)
		must(err)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		must(err)
		is := file{mode: info.Mode().Perm()}
		if !d.IsDir() {
			data, err := os.ReadFile(name)
			must(err)
			is.text = string(data)
		}
		files[rel] = is
		return nil
	}))
	return files
}

// holds looks whether these two keys are what the instance has: node.env, the
// cluster, and one node of each kind.
func (i *instance) holds(first, second string) {
	i.Helper()
	if got, want := i.read("node.env"), nodeEnv(first, second); got != want {
		i.Errorf("node.env is\n%s\nand not\n%s", i.hidden(got), i.hidden(want))
	}
	c := i.cluster()
	if c.Secret[secret.EnvMasterKey] != first || c.Secret[secret.EnvSecondMasterKey] != second {
		i.Error("the cluster does not have the keys of node.env")
	}
	kinds := []string{}
	for _, n := range c.Nodes {
		if n.First == "" {
			continue // it needs none
		}
		kinds = append(kinds, n.Deployment)
		if n.First != first || n.Second != second {
			i.Errorf("%s does not hold the keys of node.env", n.ID)
		}
		if n.Starts > 0 {
			i.Errorf("nobody has waited until %s is in service", n.ID)
		}
	}
	if slices.Sort(kinds); !slices.Equal(kinds, []string{"api", "identity"}) {
		i.Errorf("in service are %v", kinds)
	}
}

// asItIs is all that a command could change of an instance.
func (i *instance) asItIs() string {
	files, c := i.files(), i.cluster()
	for name := range files {
		// How the cluster is reached is asked each time.
		if name == "kubeconfig" || strings.HasPrefix(name, unfinished) {
			delete(files, name)
		}
	}
	return fmt.Sprint(files, c.Secret, c.Nodes, c.Stored)
}

// A new key is given to every node beside the old one, and comes first once each
// of them opens with it.
func TestANewKeyComesFirstOnceEveryNodeOpensWithIt(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 1)
	i.change(func(c *cluster) { c.Stays = 4 })
	old, _ := i.keys()
	said := i.goes("key-new")
	first, second := i.keys()
	if first == old || second != old {
		t.Fatal("the new key is not first, or the old one is not second")
	}
	i.holds(first, old)
	i.says(said, mark(first), mark(old), nextIn("ready"))
	if n := i.count("kubectl rollout restart"); n != 2 {
		t.Errorf("the nodes were started again %d times, not twice", n)
	}
}

// The way back before the last step: the two keys change places.
func TestTheTwoKeysChangePlacesAndBack(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 2)
	i.change(func(c *cluster) { c.Slow = 3 }) // for a moment no node says anything
	first, second := i.keys()
	said := i.goes("key-swap")
	i.holds(second, first)
	i.says(said, mark(first), mark(second), nextIn("ready"))
	i.goes("key-swap")
	i.holds(first, second)
}

// The old key goes from the instance into a file, one line a key: when, its mark,
// and the key itself.
func TestTheOldKeyIsTakenAwayAndKept(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-drop")
	first, old := i.keys()
	i.says(i.goes("key-drop"), mark(first), mark(old), nextIn("one_key"), "retired-master-keys")
	i.holds(first, "")
	i.goes("key-new")
	i.change(func(c *cluster) { c.sealAgain(1) })
	i.goes("key-drop")
	last, _ := i.keys()
	i.holds(last, "")

	retired := i.read("retired-master-keys")
	line := `\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ %s %s\n`
	if !regexp.MustCompile("^" + fmt.Sprintf(line, mark(old), old) + fmt.Sprintf(line, mark(first), first) + "$").MatchString(retired) {
		t.Errorf("retired-master-keys is\n%s", i.hidden(retired))
	}
}

// Whatever a command cannot be sure of, it refuses, says why, and has changed
// nothing.
func TestACommandThatRefusesHasChangedNothing(t *testing.T) {
	t.Parallel()
	type is = func(*instance, *cluster)
	each := []string{"key-new", "key-swap", "key-drop"}
	nodeEnvIs := func(how func(first, second string) string) is {
		return func(i *instance, _ *cluster) {
			a, b := i.keys()
			i.write("node.env", how(a, b))
			i.write("retired-master-keys", retiredLine(a)+retiredLine(b)) // or the test itself loses them
		}
	}
	replaced := func(state string, by ...string) is {
		return func(_ *instance, c *cluster) {
			c.sealAgain(3)
			c.Replaced.State, c.Replaced.HeldBy = state, by
		}
	}
	const first, second = "the mark of the first key", "the mark of the second key"
	for why, tc := range map[string]struct {
		keys     int
		commands []string
		is       is
		settings string
		want     []string
	}{
		"the folder does not say whose it is": {2, each, func(i *instance, _ *cluster) { must(os.Remove(filepath.Join(i.state, "owner"))) }, "", []string{"ownership"}},
		"the cluster is somebody else's":      {2, each, func(_ *instance, c *cluster) { c.Foreign = true }, "", []string{"ownership"}},
		"the folder is another instance's":    {2, each, func(i *instance, _ *cluster) { i.write("name", "another") }, "", []string{"different instance"}},
		"it is not running":                   {2, each, func(_ *instance, c *cluster) { c.Gone = true }, "", []string{"make local-up"}},
		"its deployments know one key":        {2, each, func(_ *instance, c *cluster) { c.Older = true }, "", []string{"one key only", "make local-up"}},
		"its program knows one key":           {1, each[:1], func(_ *instance, c *cluster) { c.OldPrograms = []string{"identity", "api"} }, "", []string{"one key only", "make local-up", "deployment/api", "a second time"}},
		"no node answers":                     {1, each[:1], func(_ *instance, c *cluster) { c.Mute = true }, "", []string{"container not found"}},
		"no node answers, with two keys":      {2, each[1:], func(_ *instance, c *cluster) { c.Mute = true }, "", []string{"container not found"}},

		"a key of 63 characters": {2, each, nodeEnvIs(func(a, b string) string { return nodeEnv(a, b[1:]) }), "", []string{"node.env", "MEMQL_MASTER_KEY_SECOND"}},
		"a setting twice":        {2, each, nodeEnvIs(func(a, b string) string { return nodeEnv(a, b) + "MEMQL_MASTER_KEY=" + b + "\n" }), "", []string{"node.env", "MEMQL_MASTER_KEY "}},
		"a line with no setting": {2, each, nodeEnvIs(func(a, b string) string { return nodeEnv(a, "") + b + "\n" }), "", []string{"node.env", "line 7"}},
		"no first key":           {2, each, nodeEnvIs(func(a, b string) string { return "MEMQL_MASTER_KEY_SECOND=" + b + "\n" }), "", []string{"node.env", first, "make local-key-fetch"}},
		"no first key anywhere": {2, each, func(i *instance, c *cluster) {
			nodeEnvIs(func(a, b string) string { return "MEMQL_MASTER_KEY_SECOND=" + b + "\n" })(i, c)
			c.Secret = map[string]string{}
		}, "", []string{"node.env", "MEMQL_MASTER_KEY "}},

		"a directory stands where retired keys go": {2, append(each, "key-fetch"), func(i *instance, c *cluster) {
			c.sealAgain(3)
			must(os.Mkdir(filepath.Join(i.state, "retired-master-keys"), 0o600)) // a key would go into it, and out of sight
		}, "", []string{"retired-master-keys cannot be read"}},

		"new: there is a second key": {2, each[:1], nil, "", []string{"a second key already", first, second}},
		"new: no node has the second key yet": {1, each[:1], func(i *instance, _ *cluster) {
			a, _ := i.keys()
			i.write("node.env", nodeEnv(a, strings.Repeat("ab", 32))) // put there by hand, and nowhere else
		}, "", []string{"a second key already", first}},
		"new: a node holds what node.env has not": {2, each[:1], nodeEnvIs(func(a, b string) string { return nodeEnv(a, "") }), "", []string{"identity-1", "api-2"}},
		"new: another one has not come to its end": {1, each[:1], func(i *instance, c *cluster) {
			a, _ := i.keys() // somebody has taken the other key out by hand
			c.Replaced = masterkey.Status{State: "running", From: "0a1b2c3d4e5f", To: mark(a)}
		}, "", []string{"0a1b2c3d4e5f", nextIn("held"), "MEMQL_MASTER_KEY_SECOND"}},

		"swap: there is one key":                     {1, each[1:2], nil, "", []string{"no second key"}},
		"swap: a node does not open with the second": {2, each[1:2], func(_ *instance, c *cluster) { c.Nodes[0].Second = "" }, "", []string{"identity-1", first, second}},
		"swap: a node does not say what it holds":    {2, each[1:2], func(_ *instance, c *cluster) { c.Nodes[0].Silent = true }, "", []string{"identity-1", "30 minutes"}},
		"swap: the same, and first there is no word": {2, each[1:2], func(_ *instance, c *cluster) { c.Nodes[0].Second = "" }, silentAt + "=kubectl exec status 1", []string{"identity-1", first, second}},

		"drop: there is one key":                   {1, each[2:], nil, "", []string{"no second key"}},
		"drop: nobody has started":                 {2, each[2:], nil, "", []string{nextIn("ready")}},
		"drop: it is under way":                    {2, each[2:], replaced("running"), "", []string{nextIn("running")}},
		"drop: something holds it":                 {2, each[2:], replaced("held", "app_ledger", "api-2"), "", []string{nextIn("held"), "app_ledger", "api-2"}},
		"drop: it opens something":                 {2, each[2:], func(_ *instance, c *cluster) { c.sealAgain(3); c.Stored = append(c.Stored, c.Nodes[0].Second) }, "", []string{"app_notes: 2", second, "An owner has to start again"}},
		"drop: nobody has said what it opens":      {2, each[2:], func(_ *instance, c *cluster) { c.sealAgain(3); c.Cut = "before" }, "", []string{second, "no answer"}},
		"drop: the connection went with the words": {2, each[2:], func(_ *instance, c *cluster) { c.sealAgain(3); c.Cut = "after" }, "", []string{second, "no answer"}},
		"drop: the keys turned round":              {2, each[2:], func(i *instance, c *cluster) { c.sealAgain(3); a, b := i.keys(); i.write("node.env", nodeEnv(b, a)) }, "", []string{"node.env", first, second}},
		"drop: it has sealed nothing":              {2, each[2:], func(_ *instance, c *cluster) { c.sealAgain(0) }, "", []string{first, second, "KEY=" + second, "make local-key-swap"}},
		"drop: KEY is the first key":               {2, each[2:], replaced("done"), "KEY=" + first, []string{first, second}},
		"drop: KEY is no mark":                     {2, each[2:], replaced("done"), "KEY=0123456789abcdef", []string{"KEY"}}, // gitleaks:allow
		"drop: KEY helps nothing":                  {2, each[2:], nil, "KEY=" + second, []string{nextIn("ready")}},
		"drop: it was stopped, and one program knows one key": {1, each[2:], func(i *instance, c *cluster) {
			old := newKey()
			i.write("retired-master-keys", retiredLine(old))
			i.write("master-key-change", "- - key-drop "+mark(old)+"\n")
			c.OldPrograms = []string{"identity"}
		}, "", []string{"one key only", "make local-up", "deployment/identity", "a second time"}},
		"drop: the key to go is the only one": {1, each[2:], func(i *instance, _ *cluster) {
			a, _ := i.keys()
			i.write("master-key-change", "- - key-drop "+mark(a)+"\n") // somebody has written the other one off by hand
		}, "", []string{"no second key", first}},

		"fetch: the cluster has something else for a key": {1, []string{"key-fetch"}, func(_ *instance, c *cluster) {
			c.AnotherDay, c.Secret = true, map[string]string{secret.EnvMasterKey: newKey(), secret.EnvSecondMasterKey: "changeme"}
		}, "", []string{"instance-secrets", "MEMQL_MASTER_KEY_SECOND "}},
		"fetch: the cluster has no first key": {1, []string{"key-fetch"}, func(_ *instance, c *cluster) {
			c.AnotherDay, c.Secret = true, map[string]string{secret.EnvSecondMasterKey: newKey()}
		}, "", []string{"no first one", "by hand"}},
	} {
		for _, command := range tc.commands {
			t.Run(command+", "+why, func(t *testing.T) {
				t.Parallel()
				i := newInstance(t, tc.keys).clusterOnly()
				a, b := i.keys()
				if tc.is != nil {
					i.change(func(c *cluster) { tc.is(i, c) })
				}
				names := strings.NewReplacer(first, mark(a), second, marks(a, b).Opens)
				before := i.asItIs()
				said := i.refuses(strings.Split(names.Replace(strings.Join(tc.want, "\n")), "\n"), command, names.Replace(tc.settings))
				if strings.Contains(said, "0123456789abcdef") {
					t.Error("what stands in KEY is shown")
				}
				if strings.Contains(said, "made last") {
					t.Errorf("nobody knows here which key was made last:\n%s", said)
				}
				if slept := i.slept(); strings.HasPrefix(why, "no node answers") && slept < 50*time.Second {
					t.Errorf("a node has %v to answer, which is no time to start in", slept)
				}
				if i.asItIs() != before || i.count("kubectl apply")+i.count("kubectl rollout restart") > 0 {
					t.Errorf("something is changed:\n%s", i.hidden(said))
				}
			})
		}
	}
}

// stop is an instance as a command leaves it that is stopped.
type stop struct{ at, dir string }

// moments has a command run, and answers what the instance was at each call of it,
// by that call, and at its end.
func (i *instance) moments(run func()) (all []stop) {
	i.Helper()
	dir := filepath.Join(i.dir, "moments")
	must(os.Mkdir(dir, 0o700))
	run()
	last := filepath.Join(dir, "the end")
	copyTree(i.state, filepath.Join(last, "state"))
	copyTree(filepath.Join(i.dir, "cluster"), filepath.Join(last, "cluster"))
	kept := fmt.Sprint(dir, " until call ", len(callsIn(i.dir))) // each command has its own
	must(os.Rename(dir, kept))
	entries, err := os.ReadDir(kept) // counted, so in order
	must(err)
	for _, e := range entries {
		all = append(all, stop{e.Name(), filepath.Join(kept, e.Name())})
	}
	return all
}

// stops runs a command, and answers every state that it went through before its
// end: what a power cut would leave at each call, by the call that would have
// come next.
func (i *instance) stops(command string) []stop {
	i.Helper()
	return i.stopsOf(func() { i.goes(command) })
}

func (i *instance) stopsOf(run func()) (all []stop) {
	i.Helper()
	moments := i.moments(run)
	seen := map[string]bool{i.asItIs(): true}
	add := func(s stop) {
		is := &instance{TB: i.TB, dir: s.dir, state: filepath.Join(s.dir, "state")}
		if as := is.asItIs(); !seen[as] {
			seen[as] = true
			all = append(all, s)
		}
	}
	for _, s := range moments {
		add(s)
		if !strings.Contains(s.at, "kubectl rollout restart") {
			continue
		}
		for _, one := range []string{"identity", "api"} { // one of the two goes first
			half := stop{s.at + " of " + one, s.dir + " of " + one}
			copyTree(s.dir, half.dir)
			(&instance{TB: i.TB, dir: half.dir}).change(func(c *cluster) { c.restart(one) })
			add(half)
		}
	}
	return all
}

// instance is the instance of a stop once more, for a test of its own.
func (s stop) instance(t testing.TB) *instance {
	t.Helper()
	i := emptyInstance(t).clusterOnly()
	copyTree(filepath.Join(s.dir, "state"), i.state)
	copyTree(filepath.Join(s.dir, "cluster"), filepath.Join(i.dir, "cluster"))
	return i
}

// Wherever a command is stopped, the same command goes on from there, and
// key-new does not make a second new key.
func TestAStoppedCommandGoesOnWhereItWas(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"key-new", "key-swap", "key-drop"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			i := readyFor(t, command)
			first, second := i.keys()
			for _, s := range i.stops(command) {
				t.Run(s.at, func(t *testing.T) {
					t.Parallel()
					i := s.instance(t)
					a, b := i.keys()
					if said := i.goes(command); a != first || b != second {
						i.says(said, "Going on")
					}
					now, then := i.keys()
					switch i.holds(now, then); command {
					case "key-new":
						for _, made := range []string{a, b} {
							if made != "" && made != first && made != now {
								t.Error("a second new key was made")
							}
						}
						if now == first || then != first {
							t.Error("the new key is not first, or the old one is not second")
						}
					case "key-swap":
						if now != second || then != first {
							t.Error("the keys have not changed places")
						}
					case "key-drop":
						if now != first || then != "" || strings.Count(i.read("retired-master-keys"), second) != 1 {
							t.Error("the second key is not taken away, or not kept once")
						}
					}
				})
			}
		})
	}
}

// After a stop somebody may run another command first. That goes, or refuses,
// and in no case is a key lost or the way closed.
func TestAnyCommandAfterAStopLosesNothing(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"key-new", "key-swap", "key-drop"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			for _, s := range readyFor(t, command).stops(command) {
				for _, other := range []string{"key-new", "key-swap", "key-drop", "up"} {
					if other == command {
						continue
					}
					t.Run(s.at+", then "+other, func(t *testing.T) {
						t.Parallel()
						i := s.instance(t)
						change, _ := os.ReadFile(filepath.Join(i.state, "master-key-change"))
						if before := i.asItIs(); other == "up" { // nothing is in the cluster alone, so key-fetch has nothing to do
							if i.goes("key-fetch"); i.asItIs() != before {
								t.Error("key-fetch has changed something")
							}
						}
						said, err := i.run(other, publishedImages(t)...)
						if err != nil && strings.Contains(string(change), command) {
							i.says(said, "'make local-"+command+"' was stopped")
						}
						_, _ = i.run(command)
						i.holds(i.keys())
					})
				}
			}
		})
	}
}

// publishedImages has `up` build nothing.
func publishedImages(t testing.TB) []string {
	pins := map[string]string{}
	for _, role := range []string{"identity", "api", "database"} {
		pins[role] = "registry.example.test/" + role + "@sha256:" + strings.Repeat("a", 64)
	}
	data, err := json.Marshal(pins)
	must(err)
	name := filepath.Join(t.TempDir(), "pins.json")
	must(os.WriteFile(name, data, 0o600))
	return []string{"LOCAL_IMAGE_PINS=" + name}
}

// A program that fails ends the command there, which says that nothing is lost.
// Only a node that does not answer is asked again, and so it is when nobody can tell
// whether it has.
func TestAProgramThatFailsEndsTheCommand(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, command := range []string{"key-new", "key-swap", "key-drop"} {
		undisturbed := func(t testing.TB) *instance {
			i := readyFor(t, command)
			i.change(func(c *cluster) { c.Stays = 0 })
			return i
		}
		i := undisturbed(t)
		i.goes(command)
		calls := callsIn(i.dir)
		for n, at := range momentsOf(calls)[:len(calls)-1] { // the last one tidies up
			// The same line of the script says the same again, of other keys.
			line := regexp.MustCompile(`[0-9a-f]{12}`).ReplaceAllString(strings.ReplaceAll(fmt.Sprint(calls[n].Program, calls[n].Args), i.dir, ""), "")
			if seen[line] {
				continue
			}
			seen[line] = true
			for _, deployment := range []string{"identity", "api"} {
				if strings.Contains(line, "rollout status deployment/"+deployment) {
					seen[deployment] = true
				}
			}
			t.Run(command+", "+at, func(t *testing.T) {
				t.Parallel()
				i := undisturbed(t)
				before := i.asItIs()
				said, err := i.run(command, failsAt+"="+at)
				ofAnswer := strings.Contains(line, "[-e .state ") || strings.Contains(line, `perl[-ne exit 75 if /^\{"/; print]`)
				if again := ofAnswer || strings.HasPrefix(at, "kubectl exec status"); again != (err == nil) {
					t.Errorf("it ends with %v:\n%s", err, i.hidden(said))
				}
				if err != nil && i.asItIs() != before {
					i.says(said, "No key is lost", "make local-"+command)
				}
			})
		}
	}
	if !seen["identity"] || !seen["api"] {
		t.Error("a node that does not start ends no command: nobody asks how that goes")
	}
}

// A command that is killed leaves files behind and says nothing. The next one
// removes them, is not kept out, and goes on.
func TestAKilledCommandGoesOn(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"mv 3", "kubectl replace 1", "kubectl apply 1", "kubectl rollout restart 2", "kubectl replace 2", "kubectl exec status 3"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 1)
			old, _ := i.keys()
			cmd := i.command("key-new", endsAt+"="+at)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("it was not killed: %v\n%s", err, i.hidden(string(out)))
			}
			if _, err := os.Stat(filepath.Join(i.state, unfinished)); err != nil {
				t.Errorf("a killed command has left nothing, so this looks at nothing: %v", err)
			}
			i.goes("key-new")
			first, _ := i.keys()
			i.holds(first, old)
		})
	}
}

// Somebody ends a command from outside while it waits for a program. It says that
// nothing is lost. As long as that program works, nobody else begins.
func TestACommandThatIsEndedSaysThatNothingIsLost(t *testing.T) {
	t.Parallel()
	for _, how := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(how.String(), func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 1)
			old, _ := i.keys()
			var said strings.Builder
			heard := make(chan os.Signal, 1)
			signal.Notify(heard, how) // what this program was told to ignore, as nohup does, its programs ignore too
			defer signal.Stop(heard)
			cmd := i.command("key-new", waitsAt+"=kubectl rollout status 1")
			cmd.Stdout, cmd.Stderr = &said, &said
			cmd.WaitDelay = time.Second // the program that it waits for has its output too
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			must(cmd.Start())
			i.waitFor("kubectl rollout status 1")
			if how == syscall.SIGTERM {
				must(cmd.Process.Signal(how)) // the command alone
			} else {
				must(syscall.Kill(-cmd.Process.Pid, how)) // as a terminal does
			}
			if err := cmd.Wait(); err == nil {
				t.Error("it ended as if all was done")
			}
			i.says(said.String(), "No key is lost")
			if how == syscall.SIGTERM {
				i.refuses([]string{"another operation"}, "key-new")
			}
			must(os.WriteFile(filepath.Join(i.dir, "go on"), nil, 0o600))
			for n := 0; n < 100; n++ {
				if _, err := i.run("key-new"); err == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			first, _ := i.keys()
			i.holds(first, old)
		})
	}
}

// waitFor waits until a command that runs has come to a moment.
func (i *instance) waitFor(moment string) {
	i.Helper()
	for n := 0; !slices.Contains(momentsOf(callsIn(i.dir)), moment); n++ {
		if n == 12000 {
			i.Fatalf("nothing comes to %s", moment)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// One command works on an instance at a time.
func TestOneCommandAtATime(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 1)
	old, _ := i.keys()
	cmd := i.command("key-new", waitsAt+"=kubectl rollout restart 1")
	must(cmd.Start())
	i.waitFor("kubectl rollout restart 1")
	for _, other := range everyCommand {
		out, err := i.command(other).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "another operation holds the state directory lock") {
			t.Errorf("%s beside it: %v\n%s", other, err, i.hidden(string(out)))
		}
	}
	must(os.WriteFile(filepath.Join(i.dir, "go on"), nil, 0o600))
	if err := cmd.Wait(); err != nil {
		t.Errorf("the first one was disturbed: %v", err)
	}
	i.nothingIsLostOrShown("")
	first, _ := i.keys()
	i.holds(first, old)
}

// A copy of node.env that a killed command left can hold a key that is not in
// use. Whatever command comes next removes it.
func TestALeftCopyOfTheKeysIsRemoved(t *testing.T) {
	t.Parallel()
	for _, command := range everyCommand {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			i := readyFor(t, command)
			must(os.MkdirAll(filepath.Join(i.state, unfinished, "instance"), 0o700))
			unused := newKey()
			i.write(unfinished+"/node.env", nodeEnv(unused, ""))
			i.write(unfinished+"/instance/half", unused[:40])
			moments := filepath.Join(i.dir, "moments")
			must(os.Mkdir(moments, 0o700))
			i.goes(command, publishedImages(t)...)
			entries, err := os.ReadDir(moments)
			must(err)
			after := slices.IndexFunc(entries, func(e fs.DirEntry) bool { return strings.HasSuffix(e.Name(), "rm 1") }) + 1
			if after == 0 || after > 3 {
				t.Fatalf("it is not removed before anything else: %v", entries)
			}
			states := []*instance{i}
			for _, e := range entries[after:] {
				states = append(states, &instance{TB: t, state: filepath.Join(moments, e.Name(), "state")})
			}
			for _, is := range states {
				for name, file := range is.files() {
					if showsPartOf(file.text, unused) {
						t.Fatalf("the key is still in %s", name)
					}
				}
			}
		})
	}
}

// A disk that is full while a file is written leaves the old file as it was. What
// could not be written, a key among it, does not come out somewhere else.
func TestAFullDiskChangesNoFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command, tooLarge string
		retired           int // so many keys were taken away before: of 11 the last does not fit any more, after 10 the next
	}{
		{"key-new", "node.env", 0}, {"key-swap", "node.env", 0}, {"key-drop", "node.env", 0}, {"key-fetch", "node.env", 0},
		{"key-drop", "retired-master-keys", 10}, {"key-drop", "retired-master-keys", 11},
		{"key-fetch", "retired-master-keys", 10}, {"key-fetch", "retired-master-keys", 11},
	} {
		for how, trap := range map[string]string{"with an error": `trap "" XFSZ`, "with a signal": ":"} {
			t.Run(fmt.Sprint(tc.command, ", ", tc.tooLarge, " ", tc.retired, " ", how), func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, tc.command)
				// The disk is full after one kilobyte, in the middle of a key.
				before := "# " + strings.Repeat("-", 1021-len(nodeEnv("", ""))) + "\n" + i.read("node.env")
				if tc.retired > 0 {
					before = ""
				}
				for range tc.retired {
					before += retiredLine(newKey())
				}
				i.write(tc.tooLarge, before)
				cmd := i.command(tc.command)
				cmd.Args = append([]string{"bash", "-c", "ulimit -S -f 1; " + trap + `; exec "$@"`, "-", cmd.Path}, cmd.Args[1:]...)
				out, err := cmd.CombinedOutput()
				i.nothingIsLostOrShown(string(out))
				if err == nil || i.read(tc.tooLarge) != before {
					t.Fatalf("a file that cannot be written: %v\n%s", err, i.hidden(string(out)))
				}
				i.goes(tc.command)
				if !strings.HasPrefix(i.read(tc.tooLarge), before[:900]) {
					t.Errorf("%s has lost what was in it", tc.tooLarge)
				}
			})
		}
	}
}

// A command says whom it waits for. A node that ended without a word counts for
// up to 30 minutes, and after that long the command gives up. The next time it
// starts no node again that is right already.
func TestACommandSaysWhomItWaitsFor(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 1).clusterOnly()
	old, _ := i.keys()
	i.change(func(c *cluster) { c.Stays, c.Dies = 1000, true })
	for n := range 2 {
		said := i.refuses([]string{"identity-1", "api-2", "30 minutes", "No key is lost"}, "key-new")
		if strings.Count(said, "Waiting") != 1 {
			t.Errorf("it says the same again and again, or nothing:\n%s", i.hidden(said))
		}
		if slept := i.slept() / time.Duration(n+1); slept < 31*time.Minute || slept > 45*time.Minute {
			t.Errorf("it waits for %v, and a dead node counts for 30 minutes", slept)
		}
	}
	if first, second := i.keys(); first != old || second == "" || i.count("kubectl rollout restart") != 1 {
		t.Error("it went on without them, or started the others again")
	}
	i.change(func(c *cluster) {
		c.Stays, c.Dies = 2, false
		for n := range c.Nodes {
			c.Nodes[n].Ends = min(c.Nodes[n].Ends, 3)
		}
	})
	said := i.goes("key-new")
	first, _ := i.keys()
	i.holds(first, old)
	i.says(said, "identity-1", "identity-3", "api-4")
	if n := i.count("kubectl rollout restart"); n != 2 {
		t.Errorf("the nodes were started again %d times, not twice", n)
	}
}

// A node that ended without a word while the old key was taken away holds
// nothing that somebody would miss. Nobody waits for it.
func TestTheLastStepDoesNotWaitForADeadNode(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-drop").clusterOnly()
	i.change(func(c *cluster) { c.Stays, c.Dies = 1000, true })
	i.says(i.goes("key-drop"), nextIn("one_key"))
	if slept := i.slept(); slept > time.Minute {
		t.Errorf("it waits for %v", slept)
	}
}

// When the second key has sealed nothing it can be the new one. The folder knows
// which was made last. Whoever is sure names the key that goes.
func TestAKeyThatMayBeTheNewOneStays(t *testing.T) {
	t.Parallel()
	for why, tc := range map[string]struct {
		back bool // the two have changed places, and the new one is second
	}{"it is the old one": {false}, "it is the new one": {true}} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 1).clusterOnly()
			i.goes("key-new")
			made, _ := i.keys()
			if tc.back {
				i.goes("key-swap")
			}
			i.change(func(c *cluster) { c.sealAgain(0) })
			first, second := i.keys()
			before := i.asItIs()
			said := i.refuses([]string{mark(first), mark(second), "make local-key-swap", "make local-key-drop KEY=" + mark(second)}, "key-drop")
			if !regexp.MustCompile(mark(made) + ` was made last, at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`).MatchString(said) {
				t.Errorf("it does not say which key was made last, and when:\n%s", said)
			}
			i.refuses([]string{mark(second)}, "key-drop", "KEY="+mark(first))
			if i.asItIs() != before {
				t.Error("something is changed")
			}
			i.goes("key-drop", "KEY="+mark(second))
			i.holds(first, "")
		})
	}
}

// After the end somebody lets the keys change places and is stopped. The key that
// everything is sealed with stands second in node.env then, while the instance
// still says that it is done with the other one.
func TestAStoppedSwapTakesNoKeyInUseAway(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-drop")
	inUse, _ := i.keys()
	for _, s := range i.stops("key-swap") {
		t.Run(s.at, func(t *testing.T) {
			t.Parallel()
			i := s.instance(t)
			if first, _ := i.keys(); first != inUse {
				i.refuses([]string{"make local-key-swap"}, "key-drop")
			} else {
				i.goes("key-drop")
			}
			if first, second := i.keys(); first != inUse && second != inUse {
				t.Error("the key in use was taken away")
			}
		})
	}
}

// A key that a node holds, and neither a file nor the cluster has, would be gone
// with that node. No command starts it again, and none says that all is well.
func TestAKeyThatOnlyANodeHoldsIsNotOverwritten(t *testing.T) {
	t.Parallel()
	refuses := func(t *testing.T, i *instance, command string) {
		t.Helper()
		unknown := newKey()
		i.change(func(c *cluster) { c.Nodes[0].First, c.Nodes[1].First = unknown, unknown })
		before := i.cluster().Secret
		out, err := i.command(command).CombinedOutput()
		if err == nil || strings.Count(string(out), mark(unknown)) != 1 || strings.Contains(string(out), "No key is lost") {
			t.Errorf("it goes on, or says that all is well: %v\n%s", err, i.hidden(string(out)))
		}
		if !maps.Equal(i.cluster().Secret, before) || i.count("kubectl rollout restart") > 0 {
			t.Error("the nodes are given other keys")
		}
	}
	for _, command := range []string{"key-new", "key-swap", "key-drop"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			refuses(t, readyFor(t, command), command)
		})
	}
	i := readyFor(t, "key-swap")
	first, _ := i.keys()
	for _, s := range i.stops("key-swap") {
		i := s.instance(t)
		if now, _ := i.keys(); now != first && i.cluster().keys()[0] == first { // the cluster has yet to get node.env
			refuses(t, i, "key-swap")
			return
		}
	}
	t.Error("no command that goes on was looked at")
}

// Somebody can work with a second copy of the directory at the same moment: that has a
// lock of its own. So the cluster is looked at once more right before it is given
// something else.
func TestAKeyThatCameMeanwhileIsNotOverwritten(t *testing.T) {
	t.Parallel()
	for where, tc := range map[string]struct {
		command, at, says string
		how               func(c *cluster)
	}{
		"in the cluster":            {"key-new", "kubectl exec status 2", "make local-key-fetch", func(*cluster) {}},
		"on a node too":             {"key-new", "kubectl exec status 2", "make local-key-fetch", func(c *cluster) { c.Nodes[0].Second = c.keys()[1] }},
		"while it is up":            {"up", "kubectl create 1", "make local-key-fetch", func(*cluster) {}},
		"and the first one is gone": {"key-new", "kubectl exec status 2", "by hand", func(c *cluster) { delete(c.Secret, secret.EnvMasterKey) }},
		"after it was looked at":    {"key-new", "kubectl replace 1", "", func(*cluster) {}},
	} {
		t.Run(where, func(t *testing.T) {
			t.Parallel()
			i, theirs := newInstance(t, 1).clusterOnly(), newKey()
			var said strings.Builder
			cmd := i.command(tc.command, append(publishedImages(t), waitsAt+"="+tc.at)...)
			cmd.Stdout, cmd.Stderr = &said, &said
			must(cmd.Start())
			i.waitFor(tc.at)
			i.change(func(c *cluster) {
				c.Secret[secret.EnvSecondMasterKey], c.AnotherDay = theirs, true
				tc.how(c)
			})
			must(os.WriteFile(filepath.Join(i.dir, "go on"), nil, 0o600))
			err := cmd.Wait()
			i.nothingIsLostOrShown(said.String())
			allIsWell := "No key is lost"
			if tc.says == "" { // that is true as well when the cluster has refused, and where each one is nobody knows yet
				allIsWell = "hold each one that is in use"
			}
			if err == nil || strings.Contains(said.String(), allIsWell) || i.cluster().keys()[1] != theirs {
				t.Errorf("it goes on, or says that all is well: %v\n%s", err, i.hidden(said.String()))
			}
			if tc.says == "" { // the cluster has refused, and says no more
				i.says(said.String(), "has been modified", "Run 'make local-"+tc.command+"' again")
				said.Reset()
				said.WriteString(i.refuses([]string{"make local-key-fetch"}, tc.command))
			}
			i.says(said.String(), mark(theirs), tc.says)
		})
	}
}

// A command that was stopped before it had changed anything begins anew. When it
// refuses then, it does not send anybody to itself.
func TestACommandDoesNotSendToItself(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-swap")
	first, _ := i.keys()
	for _, s := range i.stops("key-swap") {
		i := s.instance(t)
		if now, _ := i.keys(); now != first || i.files()["master-key-change"].text == "" {
			continue
		}
		i.change(func(c *cluster) { c.Nodes[0].Silent = true })
		if said := i.refuses([]string{"identity-1"}, "key-swap"); strings.Contains(said, "was stopped") {
			t.Errorf("it sends to itself:\n%s", said)
		}
		return
	}
	t.Error("nothing was looked at")
}

// A state directory can be from an earlier day than its cluster: somebody has put it
// back, or there is a second copy. The key was replaced since, and the one in use is
// in the cluster alone. Every directory of a life with two replacements is looked at
// here, with every later cluster. No command writes over a key. It names the key, has
// changed nothing, and key-fetch brings it home.
func TestADirectoryOfAnotherDayLosesNoKey(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 1)
	var life []stop
	for range 2 {
		life = append(life, i.moments(func() { i.goes("key-new") })...)
		i.change(func(c *cluster) { c.sealAgain(3) })
		life = append(life, i.moments(func() { i.goes("key-drop") })...)
	}
	// Of the moments that look the same it is the first for a directory, and the last
	// for a cluster: its nodes have the keys of the secret by then.
	directories, clusters, seen := []int{}, []int{}, map[string]bool{}
	for n, s := range life {
		files := (&instance{TB: t, state: filepath.Join(s.dir, "state")}).files()
		if as := fmt.Sprint(files["node.env"], files["retired-master-keys"], files["master-key-change"]); !seen[as] {
			seen[as], directories = true, append(directories, n)
		}
		has := (&instance{TB: t, dir: s.dir}).cluster().Secret
		if n > 0 && maps.Equal(has, (&instance{TB: t, dir: life[n-1].dir}).cluster().Secret) {
			clusters = clusters[:len(clusters)-1]
		}
		clusters = append(clusters, n)
	}
	refused, commands, images := 0, []string{"key-new", "key-swap", "key-drop", "up"}, publishedImages(t)
	for _, of := range directories {
		for _, later := range clusters {
			if later < of {
				continue
			}
			pair := func(t testing.TB) (i *instance, lacks []string) {
				i = life[of].instance(t)
				copyTree(filepath.Join(life[later].dir, "cluster"), filepath.Join(i.dir, "cluster"))
				return i, i.fromAnotherDay()
			}
			name := fmt.Sprintf("the directory of %d %s, the cluster of %d %s", of, life[of].at, later, life[later].at)
			i, lacks := pair(t)
			if len(lacks) == 0 {
				for _, command := range commands {
					t.Run(name+", "+command, func(t *testing.T) {
						t.Parallel()
						i, _ := pair(t)
						if said, err := i.run(command, images...); err != nil && command == "up" {
							t.Errorf("every key is in a file, and it refuses: %v\n%s", err, i.hidden(said))
						}
					})
				}
				continue
			}
			refused++
			ones := commands
			if as := fmt.Sprint(keptKeys(i.state), later); seen[as] {
				ones = commands[3:] // that only the record is another one is nothing to the others
			} else {
				seen[as] = true
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				i.TB = t
				before, had := i.asItIs(), keptKeys(i.state)
				for _, command := range ones {
					i.refuses(append(lacks, "make local-key-fetch"), command, images...)
					if i.asItIs() != before {
						t.Errorf("%s has changed something", command)
					}
				}
				a, b := i.keys()
				said, has := i.goes("key-fetch"), i.cluster().Secret
				first, second := i.keys()
				if first != has[secret.EnvMasterKey] || second != has[secret.EnvSecondMasterKey] {
					t.Error("node.env does not have the keys of the cluster")
				}
				moved := slices.DeleteFunc([]string{a, b}, func(key string) bool { return key == "" || key == first || key == second })
				for _, key := range moved {
					i.says(said, "What it had before is in retired-master-keys", mark(key), "master-key check")
				}
				if len(moved) == 0 && strings.Contains(said, "retired-master-keys") {
					t.Errorf("nothing went there:\n%s", said)
				}
				for _, key := range had {
					if !slices.Contains(keptKeys(i.state), key) {
						t.Error("a key that the directory had is gone")
					}
				}
				i.goes("up", images...)
				if !maps.Equal(i.cluster().Secret, has) {
					t.Error("the cluster is given something else than it had")
				}
			})
		}
	}
	t.Logf("%d directories, %d clusters, %d pairs in which a key is in the cluster alone", len(directories), len(clusters), refused)
	if len(directories) < 15 || len(clusters) != 7 || refused < 30 {
		t.Error("these are too few to be all")
	}
}

// Without a node.env, or a key in it, `up` makes one only for a cluster that has none
// yet. What the cluster has comes home whole.
func TestUpMakesNoKeyBesideTheOneInUse(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{"dedicated", "shared"} {
		text := func(is string) func(string) error {
			return func(name string) error { return os.WriteFile(name, []byte(is), 0o600) }
		}
		for is, how := range map[string]func(string) error{
			"gone":                    os.Remove,
			"empty":                   text(""),
			"a line end":              text("\n"),
			"a remark":                text("# of somebody"), // no end of line
			"other keys and a remark": text("# of somebody\n" + secret.EnvMasterKey + "=" + newKey() + "\n" + secret.EnvSecondMasterKey + "=" + newKey() + "\n"),
			"without a key": func(name string) error {
				rest := regexp.MustCompile(`(?m)^MEMQL_MASTER_KEY.*\n`).ReplaceAllString(string(must1(os.ReadFile(name))), "")
				return text(rest)(name)
			},
			"with nothing behind their names": func(name string) error {
				rest := regexp.MustCompile(`(?m)^(MEMQL_MASTER_KEY.*=).*\n`).ReplaceAllString(string(must1(os.ReadFile(name))), "$1\n")
				return text(rest)(name)
			},
		} {
			t.Run(profile+", "+is, func(t *testing.T) {
				t.Parallel()
				i := newInstance(t, 2).clusterOnly()
				first, second := i.keys()
				i.write("profile", profile+"\n")
				if i.write("retired-master-keys", retiredLine(first)+retiredLine(second)); strings.HasPrefix(is, "other keys") {
					must(os.Remove(filepath.Join(i.state, "retired-master-keys")))
				} // or a new key would be no better beside these
				must(how(filepath.Join(i.state, "node.env")))
				i.fromAnotherDay()
				before, settings := i.asItIs(), append(publishedImages(t), "LOCAL_DATABASE_MODE="+profile)
				i.refuses([]string{mark(first), mark(second), "node.env", "make local-key-fetch"}, "up", settings...)
				if i.asItIs() != before || i.count("openssl") > 0 {
					t.Error("something is changed, or a key was made")
				}
				i.goes("key-fetch")
				if !maps.Equal(i.settings(), i.cluster().Secret) {
					t.Error("node.env is not what the cluster has")
				}
				if strings.HasSuffix(is, "a remark") && !strings.HasPrefix(i.read("node.env"), "# of somebody\n") {
					t.Error("the remark is gone")
				}
				i.goes("up", settings...)
			})
		}
	}

	i, images := emptyInstance(t), publishedImages(t)
	if said, err := i.run("up", append(images, failsAt+"=kubectl create 2")...); err == nil || i.cluster().Secret != nil {
		t.Fatalf("the cluster has a key already: %v\n%s", err, i.hidden(said))
	}
	i.goes("key-fetch")
	must(os.Remove(filepath.Join(i.state, "node.env")))
	i.goes("up", images...)
	if first, _ := i.keys(); first == "" || i.cluster().keys()[0] != first {
		t.Error("the cluster has no key")
	}
}

// Whatever fails while a command looks at the cluster and into the files, that is
// no answer: it does not go on, and does not say what it cannot know.
func TestALookThatFailsIsNoAnswer(t *testing.T) {
	t.Parallel()
	older := func(t testing.TB) *instance {
		i := readyFor(t, "key-fetch")
		i.write("retired-master-keys", retiredLine(newKey()))
		return i
	}
	outside := func(t testing.TB) *instance { return older(t).shared() }
	known := func(t testing.TB) *instance { // each key of the cluster is in a file, one of them taken away
		i := newInstance(t, 2)
		first, second := i.keys()
		i.write("node.env", nodeEnv(first, ""))
		i.write("retired-master-keys", retiredLine(second))
		return i
	}
	keys := func(i *instance) string {
		files, c := i.files(), i.cluster()
		return fmt.Sprint(files["node.env"], files["retired-master-keys"], c.Secret, c.Nodes)
	}
	for _, tc := range []struct {
		name, command string
		is            func(testing.TB) *instance
		fails         string
	}{
		{"up", "up", older, ""},
		{"key-swap", "key-swap", older, ""},
		{"key-fetch", "key-fetch", older, "kubectl get secret "},
		{"down", "down", outside, "kubectl get secret "},
		{"up, and all is known", "up", known, "perl "},
	} {
		i := tc.is(t)
		_, _ = i.run(tc.command, publishedImages(t)...)
		calls := callsIn(i.dir)
		for _, at := range momentsOf(calls)[:len(calls)-1] { // the last one tidies up
			if !strings.HasPrefix(at, tc.fails) {
				continue
			}
			t.Run(tc.name+", "+at, func(t *testing.T) {
				t.Parallel()
				i := tc.is(t)
				before := keys(i)
				said, err := i.run(tc.command, append(publishedImages(t), failsAt+"="+at)...)
				if err == nil || keys(i) != before {
					t.Errorf("it ends with %v, or a key is changed:\n%s", err, i.hidden(said))
				}
				if tc.fails != "" && strings.Contains(said, "make local-key-fetch") {
					t.Errorf("it says that a key is in no file, and has not looked:\n%s", said)
				}
			})
		}
	}
}

// kubectl ends well too when the connection is gone before there is a word. So nothing
// is no answer either: a command asks again, or ends, and takes no node for one that has
// the keys, or is in service.
func TestNoWordIsNoAnswer(t *testing.T) {
	t.Parallel()
	images := publishedImages(t)
	for _, command := range []string{"key-new", "key-swap", "key-drop", "key-fetch", "up"} {
		undisturbed := func(t testing.TB) *instance {
			i := readyFor(t, command)
			i.change(func(c *cluster) { c.Stays, c.Slow = 2, 2 })
			return i
		}
		i := undisturbed(t)
		i.goes(command, images...)
		for _, at := range momentsOf(callsIn(i.dir)) {
			if !regexp.MustCompile(`^(docker|kubectl (get|exec|rollout status))`).MatchString(at) {
				continue // nobody is asked anything
			}
			t.Run(command+", "+at, func(t *testing.T) {
				t.Parallel()
				i := undisturbed(t)
				if said, err := i.run(command, append(images, silentAt+"="+at)...); err != nil {
					if strings.HasPrefix(at, "kubectl exec status") {
						t.Errorf("a node is not asked again: %v\n%s", err, i.hidden(said))
					}
					i.goes(command, images...)
				}
				if command != "up" { // that one gives the nodes no other key, and does not ask them
					i.holds(i.keys())
				}
			})
		}
	}
}

// key-fetch can be stopped as well, or fail. What node.env had is kept before it goes,
// and what is known of those keys is not said of the others.
func TestAStoppedFetchGoesOn(t *testing.T) {
	t.Parallel()
	older := newInstance(t, 2)
	older.change(func(c *cluster) { c.sealAgain(0); c.Secret["OF_SOMEBODY_ELSE"] = "two\nlines" })
	first, second := older.keys()
	had, retired := []string{newKey(), second}, newKey() // the last replacement began with that one
	older.write("node.env", strings.TrimSuffix(nodeEnv(had[0], had[1]), "\n"))
	older.write("retired-master-keys", strings.TrimSuffix(retiredLine(retired), "\n"))
	older.write("master-key-change", "2026-01-02T03:04:05Z "+mark(second)+" - -\n")
	older.fromAnotherDay()
	again := func(t *testing.T, i *instance) {
		t.Helper()
		i.goes("key-fetch")
		if got, want := i.read("node.env"), nodeEnv(first, second); got != want {
			t.Errorf("node.env is\n%s\nand not\n%s", i.hidden(got), i.hidden(want))
		}
		kept := i.read("retired-master-keys")
		if !strings.HasPrefix(kept, retiredLine(retired)) || strings.Count(kept, had[0]) != 1 || strings.Count(kept, "\n") != 2 {
			t.Errorf("retired-master-keys is\n%s", i.hidden(kept))
		}
		if said := i.refuses([]string{"has sealed nothing"}, "key-drop"); strings.Contains(said, "made last") {
			t.Errorf("nobody knows here which key was made last:\n%s", said)
		}
	}
	at := stop{"", t.TempDir()}
	copyTree(older.state, filepath.Join(at.dir, "state"))
	copyTree(filepath.Join(older.dir, "cluster"), filepath.Join(at.dir, "cluster"))
	for _, s := range older.stops("key-fetch") {
		t.Run(s.at, func(t *testing.T) {
			t.Parallel()
			again(t, s.instance(t))
		})
	}
	calls, seen := callsIn(older.dir), map[string]bool{}
	for n, moment := range momentsOf(calls)[:len(calls)-1] {
		if line := fmt.Sprint(calls[n].Program, calls[n].Args); seen[line] {
			continue // the same line of the script says the same again
		} else {
			seen[line] = true
		}
		t.Run(moment+" fails", func(t *testing.T) {
			t.Parallel()
			i := at.instance(t)
			for _, name := range programs {
				must(os.Remove(filepath.Join(i.dir, "bin", name))) // all of them can fail
				must(os.Symlink(must1(os.Executable()), filepath.Join(i.dir, "bin", name)))
			}
			if said, err := i.run("key-fetch", failsAt+"="+moment); err == nil {
				t.Errorf("it comes to its end:\n%s", i.hidden(said))
			}
			again(t, i)
		})
	}
}

// A key has every form that a node takes one in. `up` knows it again, and it can be
// replaced.
func TestAKeyInAnyFormIsKnown(t *testing.T) {
	t.Parallel()
	for name, form := range map[string]func(string) string{
		"capitals": strings.ToUpper, "a blank behind it": func(key string) string { return key + " " },
		"lines as Windows ends them": func(key string) string { return key + "\r" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 1).clusterOnly()
			i.change(func(c *cluster) { c.Secret["OF_SOMEBODY_ELSE"] = "two\nlines" })
			first, _ := i.keys()
			plain := i.read("node.env")
			i.write("node.env", strings.Replace(plain, first, form(first), 1))
			i.goes("up", publishedImages(t)...)
			i.write("node.env", plain) // and the other way round
			i.goes("up", publishedImages(t)...)
			i.write("node.env", strings.Replace(plain, first, form(first), 1))
			i.goes("key-new")
			if made, second := i.keys(); made == "" || strings.ToLower(strings.TrimSpace(second)) != first {
				t.Error("the key is not beside a new one")
			}

			i = newInstance(t, 2).clusterOnly() // so it is with one that was taken away
			first, second := i.keys()
			i.write("node.env", nodeEnv(first, ""))
			i.write("retired-master-keys", strings.Replace(retiredLine(second), second, form(second), 1))
			i.goes("up", publishedImages(t)...)
		})
	}
	for name, form := range map[string]func(string) string{
		"two characters more": func(key string) string { return "ab" + key },
		"one less":            func(key string) string { return key[1:] },
	} {
		t.Run(name+", in retired-master-keys", func(t *testing.T) { // that is no copy of it
			t.Parallel()
			i := newInstance(t, 2).clusterOnly()
			first, second := i.keys()
			i.write("node.env", nodeEnv(first, ""))
			i.write("retired-master-keys", strings.Replace(retiredLine(second), second, form(second), 1))
			lacks := i.fromAnotherDay()
			before := i.asItIs()
			if i.refuses(append(lacks, "make local-key-fetch"), "up", publishedImages(t)...); i.asItIs() != before {
				t.Error("something is changed")
			}
		})
	}
}

// A line for a key that holds something else does not count as none. It can be a key
// that somebody got wrong, or one with a character behind it that nobody sees. No
// command writes over it, or shows it.
func TestALineForAKeyHoldsOne(t *testing.T) {
	t.Parallel()
	const unseen = "a no-break space behind it"
	for is, form := range map[string]func(string) string{
		unseen:                func(key string) string { return key + "\u00a0" },
		"two characters more": func(key string) string { return "ab" + key },
		"one less":            func(key string) string { return key[1:] },
		"a word before it":    func(key string) string { return "key " + key },
		"another behind it":   func(key string) string { return key + " " + key },
		"a word":              func(string) string { return "changeme" },
	} {
		for _, where := range []string{"node.env", "instance-secrets"} {
			for n, name := range []string{secret.EnvMasterKey, secret.EnvSecondMasterKey} {
				t.Run(is+", "+where+", "+name, func(t *testing.T) {
					t.Parallel()
					i, settings := newInstance(t, 2).clusterOnly().shared(), append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")
					keys, plain := i.cluster().keys(), i.read("node.env")
					key := keys[n]
					i.write("retired-master-keys", retiredLine(key)) // also then it is not known what that line is
					i.change(func(c *cluster) {
						if c.AnotherDay, c.OnNodes = true, keys; where == "instance-secrets" {
							c.Secret[name] = form(key)
						}
					})
					if where == "node.env" {
						i.write("node.env", strings.Replace(plain, key, form(key), 1))
					}
					commands := everyCommand
					if is != unseen {
						commands = commands[:1]
					}
					for before := i.asItIs(); len(commands) > 0; commands = commands[1:] {
						if i.refuses([]string{where + ": " + name + " holds something that is no key", "by hand"}, commands[0], settings...); i.asItIs() != before {
							t.Errorf("%s has changed something", commands[0])
						}
					}
					i.write("node.env", plain)
					i.change(func(c *cluster) { c.Secret[name] = key })
					i.goes("up", settings...)
				})
			}
		}
	}
}

// Somebody has changed the secret by hand: it has a second key and no first one. No
// command makes that, or can end it. Each says what to do, and sends nobody to another
// one that cannot either.
func TestASecretWithoutAFirstKeyIsPutRightByHand(t *testing.T) {
	t.Parallel()
	i, theirs := newInstance(t, 1).clusterOnly().shared(), newKey()
	settings := append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")
	i.change(func(c *cluster) {
		delete(c.Secret, secret.EnvMasterKey)
		c.Secret[secret.EnvSecondMasterKey] = theirs
	})
	i.fromAnotherDay()
	before := i.asItIs()
	for _, command := range everyCommand {
		said := i.refuses([]string{mark(theirs), "no first one", "node.env by hand"}, command, settings...)
		if strings.Contains(said, "make local-key-fetch") || i.asItIs() != before {
			t.Errorf("%s sends somebody to key-fetch, or has changed something:\n%s", command, said)
		}
	}
	first, _ := i.keys()
	i.write("node.env", nodeEnv(first, theirs)) // as it says
	i.goes("up", settings...)
	if keys := i.cluster().keys(); keys[0] != first || keys[1] != theirs {
		t.Error("the cluster does not have both keys")
	}
}

// Without a node.env all settings of the cluster come home, and one of them can have a
// form that this file cannot hold. Then a person writes it, and the keys still come by
// themselves.
func TestASettingThatNodeEnvCannotHold(t *testing.T) {
	t.Parallel()
	other := newKey()
	for name, value := range map[string]string{
		"OF_SOMEBODY_ELSE": "-----BEGIN\nabc\n-----END\n",
		"WITH_A_KEY":       "x\nMEMQL_MASTER_KEY_SECOND=" + other,
		"LIKE_A_SETTING":   "x\nA=1",
		"2026-ends":        "x",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 1).clusterOnly()
			first, _ := i.keys()
			by := strings.Replace(i.read("node.env"), "MEMQL_MASTER_KEY="+first+"\n", "", 1)
			must(os.Remove(filepath.Join(i.state, "node.env")))
			i.change(func(c *cluster) { c.Secret[name], c.Secret["WITH_AN_END"] = value, "abc\n" })
			i.fromAnotherDay()
			before := i.asItIs()
			said := i.refuses([]string{name, "node.env by hand"}, "key-fetch")
			if i.asItIs() != before || showsPartOf(said, other) || strings.Contains(said, "WITH_AN_END") {
				t.Errorf("something is changed, or shown, or in the way that is not:\n%s", i.hidden(said))
			}
			i.write("node.env", by) // as it says
			i.goes("key-fetch")
			if a, b := i.keys(); a != first || b != "" || !strings.HasPrefix(i.read("node.env"), by) {
				t.Errorf("node.env is\n%s", i.hidden(i.read("node.env")))
			}
			i.goes("up", publishedImages(t)...)
		})
	}
}

// An instance can have a namespace of its own. Which one is written down when it is
// brought up, and every later command goes by that. Nobody has to say it again, and
// whoever says another one is refused.
func TestEveryCommandGoesByTheNamespace(t *testing.T) {
	t.Parallel()
	images := publishedImages(t)
	for _, profile := range []string{"dedicated", "shared"} {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			i := emptyInstance(t).clusterOnly()
			settings := append(slices.Clone(images), "LOCAL_DATABASE_MODE="+profile, "LOCAL_DATABASE_DSN=postgres://db.example.test/memql")
			i.change(func(c *cluster) { c.Outside = profile == "shared" })
			i.refuses([]string{"invalid namespace"}, "up", append(settings, "LOCAL_NAMESPACE=Of mine")...)
			i.goes("up", append(settings, "LOCAL_NAMESPACE=mine")...)
			before := i.asItIs()
			for _, command := range everyCommand {
				if command == "down" && profile == "dedicated" {
					continue // it needs nothing from there
				}
				i.refuses([]string{"in the namespace mine", "LOCAL_NAMESPACE says memql", "Take LOCAL_NAMESPACE out of the shell", "delete that file"}, command, append(settings, "LOCAL_NAMESPACE=memql")...)
				if i.asItIs() != before {
					t.Errorf("%s has changed something", command)
				}
			}
			i.goes("up", settings...)
			i.goes("key-new", "LOCAL_NAMESPACE=mine")
			i.goes("key-swap")
			i.goes("key-swap")
			i.change(func(c *cluster) { c.sealAgain(3) })
			i.goes("key-drop")
			i.goes("key-fetch")
			if profile == "dedicated" { // the whole cluster goes, wherever in it the instance is
				must(os.Chmod(filepath.Join(i.state, "namespace"), 0))
				i.goes("down", "LOCAL_NAMESPACE=memql")
				if files := i.files(); len(files) > 0 || !i.cluster().Gone {
					t.Errorf("%d files are left, or the cluster", len(files))
				}
				return
			}
			i.goes("down")
			for _, in := range []string{"mine", "another"} { // the next cluster of the same instance, and one that is meant to be somewhere else
				if in == "another" {
					i.refuses([]string{"delete that file"}, "up", append(settings, "LOCAL_NAMESPACE="+in)...)
					must(os.Remove(filepath.Join(i.state, "namespace")))
				}
				if i.goes("up", append(settings, "LOCAL_NAMESPACE="+in)...); i.cluster().In != in {
					t.Errorf("it is in the namespace %s now", i.cluster().In)
				}
				i.goes("down")
			}
		})
	}
	t.Run("and nobody has given one", func(t *testing.T) {
		t.Parallel()
		i := emptyInstance(t).clusterOnly()
		if i.goes("up", images...); i.read("namespace") != "memql\n" || i.cluster().In != "memql" {
			t.Errorf("it is in %q, and %q is written down", i.cluster().In, i.read("namespace"))
		}
	})
}

// A state directory from before the namespace was written down does not say where its
// instance is, and one can be damaged. In the wrong place kubectl finds nothing, and
// says so by saying nothing. A key that is in the cluster alone would be gone then.
func TestAnInstanceIsFoundInItsNamespace(t *testing.T) {
	t.Parallel()
	settings := append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")
	for is, how := range map[string]func(*instance){
		"not written down": func(i *instance) { must(os.Remove(filepath.Join(i.state, "namespace"))) },
		"empty":            func(i *instance) { i.write("namespace", "") },
		"damaged":          func(i *instance) { i.write("namespace", "mem ql\n") },
	} {
		for _, command := range everyCommand {
			t.Run(command+", "+is, func(t *testing.T) {
				t.Parallel()
				older := func(command string) *instance {
					i := readyFor(t, command).clusterOnly().shared()
					i.change(func(c *cluster) { c.In = "mine" })
					how(i)
					return i
				}
				i := older(command)
				before := i.asItIs()
				said := i.refuses([]string{"in the namespace mine", "LOCAL_NAMESPACE says memql", "Take LOCAL_NAMESPACE out of the shell"}, command, append(settings, "LOCAL_NAMESPACE=memql")...)
				if i.asItIs() != before || strings.Contains(said, "elete that file") {
					t.Errorf("something is changed, or a file is named that does not say it:\n%s", said)
				}
				if i.goes(command, settings...); command == "up" && i.read("namespace") != "mine\n" {
					t.Error("it is not written down now")
				}
				if command == "key-fetch" {
					return
				}
				i = older("key-fetch")
				before = i.asItIs()
				i.refuses(append(i.fromAnotherDay(), "make local-key-fetch"), command, settings...)
				if i.asItIs() != before {
					t.Error("something is changed")
				}
			})
		}
	}
}

// What the cluster answers has to fit to what is known here, and no answer is none: it
// does not mean that there is no key.
func TestACommandThatDoesNotFindItsInstance(t *testing.T) {
	t.Parallel()
	settings := append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")
	for why, tc := range map[string]struct {
		is      func(*instance, *cluster)
		setting string
		want    []string
	}{
		"it is somewhere else": {func(_ *instance, c *cluster) { c.In = "mine" }, "", []string{"in the namespace mine", "namespace says memql", "Delete that file"}},
		"there are two": {func(_ *instance, c *cluster) {
			c.Elsewhere = map[string]map[string]string{"theirs": {secret.EnvMasterKey: newKey()}}
		}, "", []string{"memql and theirs", "by hand"}},
		"there are two, and it is not written down which": {func(i *instance, c *cluster) {
			must(os.Remove(filepath.Join(i.state, "namespace")))
			c.Elsewhere = map[string]map[string]string{"theirs": {secret.EnvMasterKey: newKey()}}
		}, "", []string{"memql and theirs", "by hand"}},
		"nobody says a word": {func(*instance, *cluster) {}, silentAt + "=kubectl get secret 1", []string{"does not say"}},
	} {
		for _, command := range everyCommand {
			t.Run(command+", "+why, func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, command).clusterOnly().shared()
				i.change(func(c *cluster) { tc.is(i, c) })
				before := i.asItIs()
				said := i.refuses(tc.want, command, append(settings, tc.setting)...)
				if i.asItIs() != before {
					t.Error("something is changed")
				}
				if strings.Contains(said, "k3d cluster delete") != (command == "down" && tc.setting != "") {
					t.Errorf("it runs and has answered, and is to be deleted by hand, or the other way round:\n%s", said)
				}
				if strings.Contains(said, "Delete that file") { // as it says
					must(os.Remove(filepath.Join(i.state, "namespace")))
					i.goes(command, settings...)
				}
			})
		}
	}
}

// Somebody has changed a key with kubectl edit, or put one beside it, and it is known
// here by now which that is. The setting is theirs too: an apply could not change it, and
// a key that is to go would stay. Another setting that somebody has changed is not
// written over, because nobody has looked at that.
func TestAKeyThatWasChangedByHandCanBeReplaced(t *testing.T) {
	t.Parallel()
	const password = "POSTGRES_PASSWORD"
	for _, command := range []string{"key-new", "key-swap", "key-drop"} {
		for _, name := range []string{secret.EnvMasterKey, secret.EnvSecondMasterKey} {
			if command == "key-new" && name == secret.EnvSecondMasterKey {
				continue // there is none yet
			}
			t.Run(command+", "+name, func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, command).clusterOnly()
				i.change(func(c *cluster) { c.ByHand = []string{name} })
				first, second := i.keys()
				switch i.goes(command); command {
				case "key-new":
					now, _ := i.keys()
					i.holds(now, first)
				case "key-swap":
					i.holds(second, first)
				case "key-drop":
					i.holds(first, "")
				}
			})
		}
	}
	t.Run("another setting", func(t *testing.T) {
		t.Parallel()
		i := newInstance(t, 2).clusterOnly()
		first, second := i.keys()
		i.change(func(c *cluster) { c.ByHand, c.Secret[password] = []string{secret.EnvMasterKey, password}, "theirs" })
		i.refuses([]string{"conflict", "kubectl-edit", "make local-key-swap"}, "key-swap")
		if c := i.cluster(); c.Secret[password] != "theirs" || i.count("kubectl rollout restart") > 0 {
			t.Error("it is written over, or a node starts with it")
		}
		i.change(func(c *cluster) { c.Secret[password] = i.settings()[password] }) // they have looked at it
		i.goes("key-swap")
		i.holds(second, first)
	})
}

// A drop that goes on after a stop looks again before it takes the key from a node:
// rows of a backup can have come back since. Then every node has it again, and
// so it is as if nobody had begun. What the nodes say of themselves is in such a
// backup too, so it can be that none has said for a while what it holds.
func TestADropThatGoesOnLooksAgain(t *testing.T) {
	t.Parallel()
	const silent = 2
	for as, stays := range []int{0, 1, 0} { // so many questions an ending node is there for
		i := readyFor(t, "key-drop").clusterOnly()
		i.change(func(c *cluster) { c.Stays = stays })
		first, old := i.keys()
		for _, s := range i.stops("key-drop") {
			t.Run(fmt.Sprint(as, ", ", s.at), func(t *testing.T) {
				t.Parallel()
				i := s.instance(t)
				i.change(func(c *cluster) {
					c.Stored = append(c.Stored, old)
					for n := range c.Nodes {
						c.Nodes[n].Silent = as == silent && c.Nodes[n].First != ""
					}
				})
				if i.settings()[secret.EnvSecondMasterKey] != "" && as == silent {
					return // it has not begun, and waits until each node says what it holds
				}
				if !slices.ContainsFunc(i.cluster().Nodes, func(n playedNode) bool { return n.Second == old && n.Ends != 1 }) {
					i.change(func(c *cluster) { c.Stored = c.Stored[:len(c.Stored)-1] }) // the nodes start again without it
					i.says(i.goes("key-drop"), "nobody could look", mark(old), "retired-master-keys")
					i.holds(first, "")
					return
				}
				for range 2 {
					said := i.refuses([]string{"app_notes: 2", mark(old) + " stays", "An owner has to start again"}, "key-drop")
					if i.holds(first, old); strings.Count(said, "gets it back") > 1 {
						t.Errorf("it gives the key back again and again:\n%s", said)
					}
				}
				if said, _ := i.run("key-new"); strings.Contains(said, "was stopped") {
					t.Errorf("the key is back, and it counts as stopped:\n%s", said)
				}
				i.change(func(c *cluster) { c.sealAgain(2) })
				if said := i.goes("key-drop"); strings.Contains(said, "nobody could look") {
					t.Errorf("somebody has looked:\n%s", said)
				}
				i.holds(first, "")
			})
		}
	}
}

// One kind of node has the new key alone by then. The other still holds the old one, has
// not said so for a while, and nothing comes back when it is asked. So it is not known
// whether the key opens something, and that is another thing than nobody holding it.
func TestADropThatGoesOnNeedsAnAnswerFromBothKinds(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"identity", "api"} {
		t.Run(kind+" gives no answer", func(t *testing.T) {
			t.Parallel()
			i, old := newInstance(t, 1).clusterOnly(), newKey()
			i.write("retired-master-keys", retiredLine(old))
			i.write("master-key-change", "- - key-drop "+mark(old)+"\n")
			i.change(func(c *cluster) {
				at := slices.IndexFunc(c.Nodes, func(n playedNode) bool { return n.Deployment == kind })
				c.Nodes[at].Second, c.Nodes[at].Silent = old, true
				c.Stored = append(c.Stored, old) // rows of a backup are back
				c.Cut, c.CutTo = "before", kind
			})
			before := i.asItIs()
			said := i.refuses([]string{mark(old) + " stays", "no answer"}, "key-drop")
			if strings.Contains(said, "nobody could look") || i.asItIs() != before || i.count("kubectl rollout restart") > 0 {
				t.Errorf("the nodes start again without a key that is needed:\n%s", said)
			}
			if slept := i.slept(); slept < 3*time.Minute {
				t.Errorf("a node has %v to answer, which is no time to start in", slept)
			}
			i.change(func(c *cluster) { c.Cut = "" })
			i.says(i.refuses([]string{"app_notes: 2"}, "key-drop"), mark(old)+" still opens something", "gets it back")
		})
	}
}

// The node that is asked need not be the one that still holds the key. So it is asked
// again as long as one is named.
func TestADropThatGoesOnAsksWhoeverHoldsTheKey(t *testing.T) {
	t.Parallel()
	i, old := newInstance(t, 1).clusterOnly(), newKey()
	first, _ := i.keys()
	i.write("retired-master-keys", retiredLine(old))
	i.write("master-key-change", "- - key-drop "+mark(old)+"\n")
	i.change(func(c *cluster) {
		c.Nodes[slices.IndexFunc(c.Nodes, func(n playedNode) bool { return n.Deployment == "api" })].Ends = 3
		c.Nodes = append(c.Nodes, playedNode{ID: "api-too", Deployment: "api", First: first, Second: old})
		c.Stored = append(c.Stored, old)
	})
	i.refuses([]string{"It is held by\n  api-too", "app_notes: 2", mark(old) + " stays"}, "key-drop")
	i.holds(first, old)
}

// Giving the key back can be stopped too.
func TestAKeyThatIsGivenBackArrives(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-drop").clusterOnly()
	i.change(func(c *cluster) { c.Stays = 0 })
	first, old := i.keys()
	stops := i.stops("key-drop")
	at := slices.IndexFunc(stops, func(s stop) bool { return strings.HasSuffix(s.at, " of identity") })
	i = stops[at].instance(t)
	i.change(func(c *cluster) { c.Stored = append(c.Stored, old) })

	// Somebody has written the line anew by hand, and its mark is not the key's.
	damaged := stops[at].instance(t)
	damaged.change(func(c *cluster) { c.Stored = append(c.Stored, old) })
	damaged.write("retired-master-keys", "2026-01-02T03:04:05Z 000000000000 "+old+"\n")
	before := damaged.cluster()
	damaged.refuses([]string{mark(old) + " still opens something", "by hand"}, "key-drop")
	if now := damaged.cluster(); !slices.Equal(now.Nodes, before.Nodes) || !maps.Equal(now.Secret, before.Secret) {
		t.Error("the nodes are given other keys")
	}

	why := []string{"app_notes: 2", "An owner has to start again"}
	for _, s := range i.stopsOf(func() { i.refuses(why, "key-drop") }) {
		t.Run(s.at, func(t *testing.T) {
			t.Parallel()
			i := s.instance(t)
			i.refuses(why, "key-drop")
			i.holds(first, old)
			if said, _ := i.run("key-new"); strings.Contains(said, "was stopped") {
				t.Errorf("the key is back, and it counts as stopped:\n%s", said)
			}
		})
	}
}

// Only the words say that a key opens nothing. When the connection is gone before
// they come, kubectl ends well too. So it is also when no node has said for a while
// that it holds the key.
func TestSilenceTakesNoKeyAway(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-drop").clusterOnly()
	first, old := i.keys()
	stops := i.stops("key-drop")
	at := slices.IndexFunc(stops, func(s stop) bool {
		is := &instance{TB: t, dir: s.dir, state: filepath.Join(s.dir, "state")}
		_, second := is.keys()
		return second == "" && is.cluster().Nodes[0].Second == old
	})
	for name, silent := range map[string]bool{"they say what they hold": false, "no node has said it": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			i := stops[at].instance(t)
			i.change(func(c *cluster) {
				c.Cut = "before"
				for n := range c.Nodes {
					c.Nodes[n].Silent = silent && c.Nodes[n].First != ""
				}
			})
			before := i.cluster()
			asked := i.slept()
			said := i.refuses([]string{mark(old) + " stays", "no answer"}, "key-drop")
			if strings.Count(said, "Waiting") != 1 || strings.Contains(said, "identity-1") == silent {
				t.Errorf("it says the same again and again, or nothing, or names who has said nothing:\n%s", said)
			}
			if asked = i.slept() - asked; asked < 3*time.Minute {
				t.Errorf("it asks for %v, and a node that ended without a word counts for three minutes", asked)
			}
			if now := i.cluster(); !slices.Equal(now.Nodes, before.Nodes) || !maps.Equal(now.Secret, before.Secret) {
				t.Error("the nodes are given other keys")
			}
			i.change(func(c *cluster) { c.Cut = "" })
			i.goes("key-drop")
			i.holds(first, "")
		})
	}
}

// A file of keys that cannot be read is not written over. An older bash, the one
// that a Mac has, goes on when it cannot open a file.
func TestAFileThatCannotBeReadStays(t *testing.T) {
	t.Parallel()
	for _, bash := range []string{"/bin/bash", "bash"} {
		for _, tc := range []struct{ command, name string }{
			{"key-drop", "retired-master-keys"}, {"key-fetch", "retired-master-keys"}, {"up", "retired-master-keys"},
			{"key-drop", "node.env"}, {"key-fetch", "node.env"}, {"key-new", "node.env"}, {"up", "node.env"},
		} {
			t.Run(bash+", "+tc.command+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, tc.command)
				program, err := exec.LookPath(bash)
				must(err)
				must(os.Remove(filepath.Join(i.dir, "bin", "bash")))
				must(os.Symlink(program, filepath.Join(i.dir, "bin", "bash")))
				taken := []string{newKey(), newKey()}
				if tc.command == "up" { // the cluster still has the one that was taken away last
					first, second := i.keys()
					i.write("node.env", nodeEnv(first, ""))
					taken = []string{second}
				}
				retired := ""
				for _, key := range taken {
					retired += retiredLine(key)
				}
				i.write("retired-master-keys", retired)
				closed, before := filepath.Join(i.state, tc.name), i.asItIs()
				must(os.Chmod(closed, 0))
				if _, err := os.ReadFile(closed); err == nil {
					t.Skip("whoever runs this can read every file")
				}
				out, err := i.command(tc.command, publishedImages(t)...).CombinedOutput()
				must(os.Chmod(closed, 0o600))
				i.change(func(c *cluster) { c.Wrong = nil }) // the cluster could not read it either
				i.nothingIsLostOrShown(string(out))
				if err == nil || i.asItIs() != before || !strings.Contains(string(out), tc.name+" cannot be read") {
					t.Errorf("it ends with %v, or something is changed:\n%s", err, i.hidden(string(out)))
				}
				i.goes(tc.command, publishedImages(t)...)
				for _, key := range taken {
					if !strings.Contains(i.read("retired-master-keys"), retiredLine(key)) {
						t.Error("a key that was taken away before is gone")
					}
				}
			})
		}
	}
}

// master-key-change can be damaged. It holds no key: a command takes from it what is
// there, or says that it cannot, and does its work.
func TestADamagedRecordKeepsNobody(t *testing.T) {
	t.Parallel()
	for is, text := range map[string]string{"empty": "", "a half": "2026-01-02T03:04:05Z 0123", "something else": "a b c d e\n"} {
		for _, command := range []string{"key-new", "key-swap", "key-drop"} {
			t.Run(command+", "+is, func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, command).clusterOnly()
				i.write("master-key-change", text)
				i.says(i.goes(command), "master-key-change")
			})
		}
	}
	i := newInstance(t, 1).clusterOnly()
	old, _ := i.keys()
	for _, s := range i.stops("key-new") {
		i := s.instance(t)
		if i.cluster().keys()[1] == "" {
			continue // the cluster does not have the new key yet
		}
		i.write("master-key-change", strings.TrimSpace(i.read("master-key-change"))) // no end of line
		if said := i.goes("key-new"); !strings.Contains(said, "Going on") || strings.Contains(said, "master-key-change") {
			t.Errorf("it does not go on:\n%s", said)
		}
		first, _ := i.keys()
		i.holds(first, old)
		return
	}
	t.Error("no command that goes on was looked at")
}

// Only a lock that somebody holds is called one. Whatever else keeps a command from
// taking it has another name.
func TestALockThatCannotBeTaken(t *testing.T) {
	t.Parallel()
	for why, how := range map[string]func(*instance) string{
		"there is no Perl": func(i *instance) string { must(os.Remove(filepath.Join(i.dir, "bin", "perl"))); return "A=1" },
		"the file system knows none": func(i *instance) string {
			must(os.WriteFile(filepath.Join(i.dir, "NoLock.pm"), []byte("package NoLock; use Errno; BEGIN { *CORE::GLOBAL::flock = sub { $! = Errno::ENOTSUP(); 0 } } 1;\n"), 0o600))
			return "PERL5OPT=-I" + i.dir + " -MNoLock"
		},
	} {
		for _, command := range []string{"up", "key-new", "down"} {
			t.Run(command+", "+why, func(t *testing.T) {
				t.Parallel()
				i := newInstance(t, 1).clusterOnly()
				setting, before := how(i), i.asItIs()
				if said := i.refuses([]string{"cannot lock", "Perl"}, command, setting); strings.Contains(said, "another operation") {
					t.Errorf("it speaks of somebody who is not there:\n%s", said)
				}
				if i.asItIs() != before {
					t.Error("something is changed")
				}
			})
		}
	}
}

// What somebody keeps in a directory that `up` has never used is not its own.
func TestUpRemovesNothingOfSomebodyElse(t *testing.T) {
	t.Parallel()
	i := emptyInstance(t).clusterOnly()
	for _, name := range []string{".tmp", "tmp"} {
		must(os.Mkdir(filepath.Join(i.state, name), 0o700))
		i.write(name+"/a letter", "Dear")
	}
	if out, err := i.command("up", publishedImages(t)...).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, i.hidden(string(out)))
	}
	for _, name := range []string{".tmp", "tmp"} {
		if got, err := os.ReadFile(filepath.Join(i.state, name, "a letter")); err != nil || string(got) != "Dear" {
			t.Errorf("%s is gone: %v", name, err)
		}
	}
}

// What somebody has written into node.env by hand stays, in the forms that a
// node takes too.
func TestNodeEnvWrittenByHand(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 2)
	first, second := i.keys()
	const rest = "A=1\n#MEMQL_MASTER_KEY_SECOND=an old remark\n"
	i.write("node.env", "MEMQL_MASTER_KEY_SECOND="+strings.ToUpper(second)+"\n"+rest+"\t MEMQL_MASTER_KEY="+first) // no end of line
	i.goes("key-swap")
	a, b := i.keys()
	if a != strings.ToUpper(second) || b != first || !strings.Contains(i.read("node.env"), rest) {
		t.Errorf("node.env is\n%s", i.hidden(i.read("node.env")))
	}

	i = newInstance(t, 1)
	first, _ = i.keys()
	i.write("node.env", nodeEnv(first, "")+"MEMQL_MASTER_KEY_SECOND=\nB=2") // no second key, and no end again
	i.goes("key-new")
	made, _ := i.keys()
	if got, want := i.read("node.env"), nodeEnv(made, first)+"B=2\n"; got != want {
		t.Errorf("node.env is\n%s\nand not\n%s", i.hidden(got), i.hidden(want))
	}
}

// An instance that is removed takes its retired keys with it. When its data stay
// elsewhere, every key stays.
func TestRemovingAnInstanceRemovesItsRetiredKeys(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{"dedicated", "shared"} {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			i := readyFor(t, "key-drop").clusterOnly()
			if profile == "shared" {
				i.shared()
			}
			i.goes("key-drop")
			i.goes("key-new")
			before := i.files()
			i.goes("down")
			files := i.files()
			if profile == "dedicated" && len(files) > 0 {
				t.Errorf("%d files are left", len(files))
			}
			for _, name := range []string{"node.env", "retired-master-keys"} {
				if profile == "shared" && files[name] != before[name] {
					t.Errorf("%s is not as it was", name)
				}
			}
			for _, c := range callsIn(i.dir) {
				if owner := filepath.Join(i.state, "owner"); slices.Contains(c.Args, owner) && c.Program == "rm" && c.Args[len(c.Args)-1] != owner {
					t.Error("the owner is not removed last: without it nobody can remove the rest")
				}
			}
		})
	}
}

// When its data stay elsewhere, a key that they need can be in the cluster alone. So
// that is looked at before it goes, and stays when it does not answer.
func TestAClusterTakesNoKeyInUseAlong(t *testing.T) {
	t.Parallel()
	i := readyFor(t, "key-fetch").clusterOnly().shared()
	before := i.asItIs()
	if said := i.refuses(append(i.fromAnotherDay(), "make local-key-fetch"), "down"); strings.Contains(said, "k3d cluster delete") {
		t.Errorf("a key is in the cluster alone, and somebody is told to delete it by hand:\n%s", said)
	}
	i.refuses([]string{"The shared database stays", "has to be running"}, "down", failsAt+"=kubectl get secret 2")
	if i.asItIs() != before {
		t.Error("something is changed")
	}
	i.goes("key-fetch")
	i.goes("down")
	if !i.cluster().Gone {
		t.Error("the cluster is still there")
	}

	i = readyFor(t, "key-fetch").clusterOnly() // with its data gone no key is needed
	i.goes("down", failsAt+"=kubectl get secret 1")
}

// A cluster that has to be asked first, and does not run, can still go. Whoever cannot
// start it is told how, which keys are in a file here, and what is lost with the others.
func TestASharedClusterThatDoesNotRunCanGo(t *testing.T) {
	t.Parallel()
	for _, fails := range []string{"k3d 1", "docker 2", "kubectl config 1", "kubectl get secret 1"} {
		t.Run(fails, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 2).clusterOnly().shared()
			first, second := i.keys()
			taken := []string{newKey(), newKey()}
			i.write("retired-master-keys", retiredLine(taken[0])+retiredLine(taken[1]))
			before := i.asItIs()
			said := i.refuses([]string{
				"k3d cluster start sample", "k3d cluster delete sample", "make local-down", "is lost",
				"node.env has " + mark(first) + " and " + mark(second), "retired-master-keys has " + mark(taken[0]) + " and " + mark(taken[1]),
			}, "down", failsAt+"="+fails)
			if i.asItIs() != before || strings.Contains(said, "No key is lost") {
				t.Errorf("something is changed, or it says what it cannot know:\n%s", said)
			}
			i.change((*cluster).delete) // as it says
			i.goes("down")
			i.goes("up", append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")...)
			i.holds(first, second)
		})
	}
	i := newInstance(t, 1).clusterOnly().shared()
	must(os.Remove(filepath.Join(i.state, "node.env")))
	i.fromAnotherDay()
	i.refuses([]string{"node.env has no key", "retired-master-keys has none"}, "down", failsAt+"=docker 2")
}

// Docker that does not say whether there is such a cluster has not said that there is
// none. It would run on, and the keys and the owner of its own database would be gone.
func TestAClusterThatNobodySeesIsNotGone(t *testing.T) {
	t.Parallel()
	for _, command := range everyCommand {
		for why, setting := range map[string]string{"it fails": failsAt, "it says nothing": silentAt} {
			t.Run(command+", "+why, func(t *testing.T) {
				t.Parallel()
				i := readyFor(t, command).clusterOnly()
				before := i.asItIs()
				i.refuses([]string{"Docker"}, command, append(publishedImages(t), setting+"=docker 1")...)
				if i.asItIs() != before || i.count("k3d") > 0 {
					t.Error("something is changed")
				}
				if i.goes(command, publishedImages(t)...); i.cluster().Gone != (command == "down") {
					t.Error("the cluster is gone, or has stayed")
				}
			})
		}
	}
}

// The keys go with a cluster only when the database in it was the instance's own. The file
// that says so can be damaged, or gone. Then nobody knows it here, and they stay.
func TestKeysGoOnlyWithAnOwnDatabase(t *testing.T) {
	t.Parallel()
	for is, how := range map[string]func(string) error{
		"gone":                       os.Remove,
		"empty":                      func(name string) error { return os.Truncate(name, 0) },
		"a half":                     func(name string) error { return os.Truncate(name, 3) },
		"a line as Windows ends one": func(name string) error { return os.WriteFile(name, []byte("shared\r\n"), 0o600) },
		"for nobody to read":         func(name string) error { return os.Chmod(name, 0) },
	} {
		t.Run(is, func(t *testing.T) {
			t.Parallel()
			damaged := func() (*instance, func()) {
				i := readyFor(t, "key-fetch").clusterOnly().shared()
				profile := filepath.Join(i.state, "profile")
				must(how(profile))
				return i, func() { _ = os.Chmod(profile, 0o600) } // or this test cannot read it either
			}
			i, open := damaged()
			out, err := i.command("down").CombinedOutput()
			if open(); err == nil || i.cluster().Gone {
				t.Errorf("a key goes with the cluster that is nowhere else:\n%s", i.hidden(string(out)))
			}
			i.says(string(out), "make local-key-fetch")
			i.nothingIsLostOrShown(string(out))

			i.goes("key-fetch")
			i.shared()
			must(how(filepath.Join(i.state, "profile")))
			out, err = i.command("down").CombinedOutput()
			if open(); err != nil || !i.cluster().Gone {
				t.Errorf("the cluster is still there: %v\n%s", err, i.hidden(string(out)))
			}
			i.says(string(out), "profile in "+i.state+" does not say")
			i.nothingIsLostOrShown(string(out)) // every key that something needs is still in a file

			if i.files()["profile"].text == "shared\n" {
				return // it can be read again
			}
			// The next cluster does not make it the instance's own database, without a word.
			i.refuses([]string{"LOCAL_DATABASE_MODE", "dedicated", "shared"}, "up", publishedImages(t)...)
			i.goes("up", append(publishedImages(t), "LOCAL_DATABASE_MODE=shared")...)
			if got := i.read("profile"); got != "shared\n" {
				t.Errorf("profile is %q", got)
			}
			i.refuses([]string{"database mode differs"}, "up", append(publishedImages(t), "LOCAL_DATABASE_MODE=dedicated")...)
		})
	}
}

// The commands are make's, and KEY reaches the one that takes it.
func TestMakeReachesTheKeyCommands(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]string{
		"local-key-new":                    "There is a second key",
		"local-key-swap":                   "Every node gets",
		"local-key-drop KEY=0123456789ab ": "0123456789ab is not the second key", // gitleaks:allow
		"local-key-fetch":                  "in a file here",
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			i := newInstance(t, 2)
			cmd := i.command("")
			program, err := exec.LookPath("make")
			must(err)
			cmd.Path, cmd.Args = program, append([]string{"make", "-C", ".."}, strings.Fields(target)...)
			out, _ := cmd.CombinedOutput()
			i.nothingIsLostOrShown(string(out))
			i.says(string(out), want)
		})
	}
}

// What the shell exports has no say over an instance, from its first day to its
// last: no trace of every step, and no name that the script itself uses for a key,
// or for anything, which would hand it on to every program.
func TestWhatTheShellExportsShowsNoKey(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("local-instance.sh")
	must(err)
	names := map[string]bool{}
	for _, found := range regexp.MustCompile(`\b([a-z_]+)=|(?:local|read -r|for)((?: [a-z_]+)+)`).FindAllStringSubmatch(string(script), -1) {
		for _, name := range append(strings.Fields(found[2]), found[1]) {
			names[name] = true
		}
	}
	settings := append(publishedImages(t), "SHELLOPTS=allexport:keyword:noclobber:verbose:xtrace", "PS4=+ ")
	for name := range names {
		if name != "" {
			settings = append(settings, name+"=x")
		}
	}
	if len(settings) < 40 {
		t.Fatalf("too few names to be all: %v", settings)
	}
	i := emptyInstance(t)
	i.goes("up", settings...)
	first, _ := i.keys()
	i.goes("key-new", settings...)
	i.goes("key-swap", settings...)
	if now, second := i.keys(); now != first || second == "" {
		t.Error("the way back does not lead back")
	}
	i.goes("key-swap", settings...)
	i.change(func(c *cluster) { c.sealAgain(2) })
	// Somebody has written a key down here by hand, without anything beside it.
	alone := newKey()
	appendTo(filepath.Join(i.dir, "made"), []byte(alone+"\n"))
	i.write("retired-master-keys", alone+"\n")
	i.goes("key-drop", settings...)
	if now, second := i.keys(); now == first || second != "" || !strings.Contains(i.read("retired-master-keys"), first) {
		t.Error("the first key is not taken away and kept")
	}
	i.goes("up", settings...)
	i.write("node.env", nodeEnv(newKey(), "")) // of another day
	i.fromAnotherDay()
	i.goes("key-fetch", settings...)
	i.write("node.env", i.read("node.env")+alone+"\n") // in the wrong file
	for _, command := range []string{"up", "key-swap"} {
		i.refuses([]string{"is no setting"}, command, settings...)
	}
	i.goes("down", settings...)
	if files := i.files(); len(files) > 0 {
		t.Errorf("%d files are left", len(files))
	}
}

// Without openssl there is no secret, and no file says then that it has one: a node would
// start with an empty key, and each `up` after that would keep it.
func TestNoEmptySecretIsWritten(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"up", "up shared", "key-new"} {
		action, profile, _ := strings.Cut(command, " ")
		settings := append(publishedImages(t), "LOCAL_DATABASE_MODE="+profile, "LOCAL_DATABASE_DSN=postgres://db.example.test/memql")
		before := func(t testing.TB) *instance {
			if action == "key-new" {
				return readyFor(t, action).clusterOnly()
			}
			i := emptyInstance(t).clusterOnly()
			i.change(func(c *cluster) { c.Outside = profile == "shared" })
			return i
		}
		i := before(t)
		i.goes(action, settings...)
		for n := range i.count("openssl") {
			for why, setting := range map[string]string{"fails": failsAt, "says nothing": silentAt} {
				t.Run(fmt.Sprint(command, ", openssl ", n+1, " ", why), func(t *testing.T) {
					t.Parallel()
					i := before(t)
					was, files := i.cluster(), i.files()
					i.refuses([]string{"openssl"}, action, append(settings, setting+"="+fmt.Sprint("openssl ", n+1))...)
					if !reflect.DeepEqual(i.cluster(), was) {
						t.Error("the cluster is another one")
					}
					if action == "key-new" && i.read("node.env") != files["node.env"].text {
						t.Error("node.env is another one")
					}
					for name, file := range i.files() {
						if action == "up" && regexp.MustCompile(`(?m)^(\w+=)?$`).MatchString(strings.TrimSuffix(file.text, "\n")) {
							t.Errorf("%s has something empty:\n%s", name, i.hidden(file.text))
						}
					}
					i.goes(action, settings...)
				})
			}
		}
	}
}

// `up` shows nothing of the secrets either: not what could not be written to a
// full disk, and not a line of node.env that somebody got wrong.
func TestUpShowsNoSecret(t *testing.T) {
	t.Parallel()
	// The disk is full after one kilobyte: in the password of the address, or in
	// the key that comes behind it.
	const before, after = "MEMQL_DATABASE_DSN=", "\nMEMQL_MASTER_KEY="
	address := "postgres://memql:a-made-up-password@postgres:5432/memql?application_name="
	for where, name := range map[string]int{"the address": 1024, "the key": 1024 - 32 - len(before+address+after)} {
		t.Run(where, func(t *testing.T) {
			t.Parallel()
			i := emptyInstance(t)
			dsn := address + strings.Repeat("a", name)
			if where == "the address" {
				dsn = strings.Replace(dsn, ":a-made-up-password", "", 1) + "&password=a-made-up-password"
			}
			cmd := i.command("up", append(publishedImages(t), "LOCAL_DATABASE_MODE=shared", "LOCAL_DATABASE_DSN="+dsn)...)
			cmd.Args = append([]string{"bash", "-c", `ulimit -S -f 1; trap "" XFSZ; exec "$@"`, "-", cmd.Path}, cmd.Args[1:]...)
			out, err := cmd.CombinedOutput()
			if err == nil || strings.Contains(string(out), "a-made-up") {
				t.Errorf("the disk is full, and it ends with %v:\n%s", err, i.hidden(string(out)))
			}
			i.nothingIsLostOrShown(string(out))
			if _, half := i.files()["node.env"]; half {
				t.Error("half a node.env is kept")
			}
		})
	}

	for _, gone := range []bool{false, true} { // also when there is no cluster yet that it could look at
		i := newInstance(t, 1)
		first, _ := i.keys()
		i.write("node.env", nodeEnv(first, "")+strings.Repeat("a", 64)+"\n")
		if gone {
			i.change(func(c *cluster) { c.Gone, c.Secret, c.Nodes = true, nil, nil })
		}
		if said := i.refuses([]string{"node.env", "line 7"}, "up", publishedImages(t)...); strings.Contains(said, "aaaaaaaaaaaa") {
			t.Errorf("the line is shown:\n%s", said)
		}
	}
}

// A finished file is on the disk before it takes the place of the one in use. A Mac
// leaves it in the drive's own cache, unless that is asked as well.
func TestAFileIsWholeBeforeItIsUsed(t *testing.T) {
	t.Parallel()
	i := newInstance(t, 1)
	i.goes("key-new")
	i.change(func(c *cluster) { c.sealAgain(2) })
	// The file that is in use is not written into: this is another name for it.
	must(os.Link(filepath.Join(i.state, "node.env"), filepath.Join(i.dir, "as it was")))
	before := i.read("node.env")
	i.goes("key-drop")
	if data, err := os.ReadFile(filepath.Join(i.dir, "as it was")); err != nil || string(data) != before {
		t.Errorf("node.env was written into: %v", err)
	}
	calls, n := callsIn(i.dir), 0
	for at, c := range calls {
		if c.Program != "mv" {
			continue
		}
		from, to := c.Args[len(c.Args)-2], c.Args[len(c.Args)-1]
		if _, keeps := keyLines[filepath.Base(to)]; !keeps {
			continue
		}
		n++
		if before := calls[at-1]; before.Program != "perl" || before.Args[len(before.Args)-1] != from || !regexp.MustCompile(`fcntl.*\bsync\b`).MatchString(strings.Join(before.Args, " ")) {
			t.Errorf("nothing has made sure of %s before it became %s", filepath.Base(from), filepath.Base(to))
		}
	}
	if n != 4 { // node.env three times, retired-master-keys once
		t.Errorf("%d files took the place of another one, not 4", n)
	}
}
