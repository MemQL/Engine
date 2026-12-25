package scripts

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
)

// local_key_cluster_test.go -- the cluster that local_key_test.go works on.
//
// It is not there. This test program stands in for every program that a command
// starts, under that program's name (TestMain). It plays docker, k3d, kubectl
// and sleep, and lets all others do their own work. What it plays is the part of
// an instance that a key can be lost in: a secret, nodes that read it when they
// start, and what is stored under their keys. A mark, and the form of an answer
// about the keys, are the Engine's own.
//
// AT EVERY CALL it looks whether each key that something still needs is in a
// file of the state directory, and at every start of a node whether each one
// opens what the others seal.

// playedIn makes this test program a stand-in: the directory of its cluster.
const playedIn = "LOCAL_KEY_PLAYED_IN"

// What a test wants of one call, by its moment: it fails, it ends well and has done and
// said nothing, everything ends with it, or it waits for a file "go on".
const (
	failsAt  = "LOCAL_KEY_FAILS_AT"
	silentAt = "LOCAL_KEY_SILENT_AT"
	endsAt   = "LOCAL_KEY_ENDS_AT"
	waitsAt  = "LOCAL_KEY_WAITS_AT"
)

// realPrograms is where the programs are that are not played.
const realPrograms = "LOCAL_KEY_REAL_PATH"

func TestMain(m *testing.M) {
	if dir := os.Getenv(playedIn); dir != "" {
		os.Exit(standIn(dir))
	}
	os.Exit(m.Run())
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// call is a program that a command has started.
type call struct {
	Program           string
	Args, Environment []string
}

// does is what a call is for: its program, and what kubectl is asked for.
func (c call) does() string {
	if c.Program != "kubectl" {
		return c.Program
	}
	args := c.Args
	for len(args) > 2 && strings.HasPrefix(args[0], "--") {
		args = args[2:]
	}
	switch args[0] {
	case "rollout":
		return "kubectl rollout " + args[1]
	case "exec":
		return "kubectl exec " + args[len(args)-1]
	case "get":
		return "kubectl get " + args[1]
	}
	return "kubectl " + args[0]
}

// callsIn is every call so far, in order.
func callsIn(dir string) (calls []call) {
	data, err := os.ReadFile(filepath.Join(dir, "calls"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	must(err)
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var c call
		must(json.Unmarshal(lines.Bytes(), &c))
		calls = append(calls, c)
	}
	return calls
}

// momentsOf names each call by what it does, counted: "kubectl apply 2" is the
// second one. No two that do the same run at once.
func momentsOf(calls []call) (moments []string) {
	n := map[string]int{}
	for _, c := range calls {
		n[c.does()]++
		moments = append(moments, fmt.Sprint(c.does(), " ", n[c.does()]))
	}
	return moments
}

// standIn is this program in the place of another one.
func standIn(dir string) int {
	// How large a file may grow is a limit of the command's, and not of its cluster.
	var limit syscall.Rlimit
	must(syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit))
	must(syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit.Max, Max: limit.Max}))

	is := call{filepath.Base(os.Args[0]), os.Args[1:], os.Environ()}
	line, err := json.Marshal(is)
	must(err)
	appendTo(filepath.Join(dir, "calls"), append(line, '\n'))
	calls, now := callsIn(dir), ""
	for _, moment := range momentsOf(calls) {
		if strings.HasPrefix(moment, is.does()+" ") {
			now = moment
		}
	}
	playing(dir, func(c *cluster) {
		if _, err := os.Stat(filepath.Join(dir, "moments")); err == nil {
			at := filepath.Join(dir, "moments", fmt.Sprintf("%03d %s", len(calls), now))
			copyTree(os.Getenv("LOCAL_STATE"), filepath.Join(at, "state"))
			copyTree(filepath.Join(dir, "cluster"), filepath.Join(at, "cluster"))
		}
		c.watch("before " + now)
	})
	switch now {
	case os.Getenv(failsAt):
		if slices.Contains(is.Args, "--all-namespaces") {
			listOf(nil) // kubectl does this too, and only its exit status says that nobody has answered
		}
		return refused("%s fails", now)
	case os.Getenv(silentAt):
		return 0
	case os.Getenv(endsAt):
		must(syscall.Kill(0, syscall.SIGKILL))
		time.Sleep(time.Minute) // another thread can be the one that ends first, and this one would go on
	case os.Getenv(waitsAt):
		for _, err = os.Stat(filepath.Join(dir, "go on")); err != nil; _, err = os.Stat(filepath.Join(dir, "go on")) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	var given []byte
	if at := slices.Index(is.Args, "-f"); at >= 0 && is.Program == "kubectl" { // before it is its turn: whoever prints this needs one too
		from := os.Stdin
		if is.Args[at+1] != "-" {
			from, err = os.Open(is.Args[at+1])
			must(err)
		}
		given, err = io.ReadAll(from)
		must(err)
	}
	code := 0
	playing(dir, func(c *cluster) { code = c.play(is, given) })
	if code == runsOn {
		for range 2000 { // kubectl ends too, at the first word that nobody takes from it
			fmt.Println(`{"level":"INFO","msg":"a node starts, and one of its ports is in use"}`)
			time.Sleep(10 * time.Millisecond)
		}
		playing(dir, func(c *cluster) { c.wrong("a command waits for an older program, and that never ends") })
		return 1
	}
	if code != doesItsOwnWork {
		return code
	}
	must(os.Setenv("PATH", os.Getenv(realPrograms)))
	program, err := exec.LookPath(is.Program)
	must(err)
	if is.Program == "jq" {
		cmd := exec.Command(program, is.Args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err = cmd.Run(); cmd.ProcessState.ExitCode() == 4 { // it was given nothing, and an older release ends well then
			return 0
		}
		return cmd.ProcessState.ExitCode()
	}
	if is.Program == "openssl" {
		made, err := exec.Command(program, is.Args...).Output()
		must(err)
		appendTo(filepath.Join(dir, "made"), made)
		_, err = os.Stdout.Write(made)
		must(err)
		return 0
	}
	must(syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit))
	must(syscall.Exec(program, os.Args, os.Environ()))
	return 0
}

// appendTo writes to the end of a file, in one piece.
func appendTo(name string, text []byte) {
	file, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	must(err)
	_, err = file.Write(text)
	must(err)
	must(file.Close())
}

// copyTree copies files, with who may read them. What is gone meanwhile is left.
func copyTree(from, to string) {
	must(filepath.WalkDir(from, func(name string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		must(err)
		rel, err := filepath.Rel(from, name)
		must(err)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		must(err)
		data, err := os.ReadFile(name)
		must(err)
		must(os.WriteFile(filepath.Join(to, rel), data, 0o600))
		return os.Chmod(filepath.Join(to, rel), info.Mode().Perm())
	}))
}

// cluster is what docker and kubectl reach.
type cluster struct {
	// Secret is what the cluster was given of node.env.
	Secret map[string]string
	// ByHand is every setting of it that somebody has changed with kubectl edit. It is
	// theirs too from then on: an apply cannot change it, and one that is only left out
	// stays.
	ByHand []string
	// Nodes is every node in service, and those that are ending.
	Nodes   []playedNode
	Started int
	// Stored is every key that something in the instance is sealed with.
	Stored []string
	// Outside: all that stands in a database outside the cluster, and stays when
	// that goes.
	Outside bool
	// Replaced is what the last replacement has come to. Its state is "" when
	// there was none.
	Replaced masterkey.Status

	// In is the namespace that the instance is in, and Elsewhere the secret of the same
	// name in another one.
	In        string
	Elsewhere map[string]map[string]string

	// Owner is what the cluster was given for one when it was made.
	Owner string

	// Stays is how many questions a node that ends is still there for, the last one
	// no longer in service, and Slow how many come before a new one is. Dies: a node
	// ends without a word.
	Stays, Slow int
	Dies        bool
	// Older: its deployments know of one key. Mute: no node answers. Foreign: it is
	// somebody else's. Gone: it is not running.
	Older, Mute, Foreign, Gone bool
	// OldPrograms are those of these deployments. Such a one knows of one key too, and
	// starts as one more node whatever it is asked, which goes on until its pod ends.
	OldPrograms []string
	// Cut is when the connection goes while a node looks what its second key opens:
	// "before" there is a word, and kubectl ends well, or "after" that. CutTo is the
	// deployment that this happens with, "" for each.
	Cut, CutTo string

	// AnotherDay: the state directory is from an earlier day than the cluster. A key
	// can be in the secret alone then, and OnNodes are those that not even the secret
	// had when the day began.
	AnotherDay bool
	OnNodes    []string

	// Wrong is every moment at which a secret could have been lost.
	Wrong []string
}

// playedNode is a node, with the keys that the secret had when it started.
type playedNode struct {
	ID, Deployment string
	First, Second  string // none: it needs no key
	Silent         bool   // it does not say which keys it holds
	Starts         int    // it is in service after so many questions
	Ends           int    // it is gone after so many questions; 0: it stays
}

// playing has do play the cluster in dir, one call at a time.
func playing(dir string, do func(*cluster)) {
	turn, err := os.Open(filepath.Join(dir, "cluster"))
	must(err)
	defer turn.Close()
	must(syscall.Flock(int(turn.Fd()), syscall.LOCK_EX))
	name := filepath.Join(dir, "cluster", "is.json")
	data, err := os.ReadFile(name)
	must(err)
	var c cluster
	must(json.Unmarshal(data, &c))
	do(&c)
	data, err = json.Marshal(c)
	must(err)
	must(os.WriteFile(name+".new", data, 0o600)) // whoever is killed here leaves no half of it
	must(os.Rename(name+".new", name))
}

func (c *cluster) wrong(format string, args ...any) {
	if what := fmt.Sprintf(format, args...); !slices.Contains(c.Wrong, what) {
		c.Wrong = append(c.Wrong, what)
	}
}

// watch looks whether every key that something needs is kept.
func (c *cluster) watch(when string) {
	kept := keptKeys(os.Getenv("LOCAL_STATE"))
	if c.AnotherDay {
		kept = append(append(kept, c.keys()...), c.OnNodes...)
	}
	needs := func(who string, keys ...string) {
		for _, key := range keys {
			if key != "" && !slices.Contains(kept, strings.ToLower(key)) {
				c.wrong("%s: a key of %s is in no file, or not for its owner alone", when, who)
			}
		}
	}
	needs("the cluster", c.keys()...)
	needs("what is stored", c.Stored...)
	for _, n := range c.Nodes {
		needs(n.ID, n.First, n.Second)
	}
}

// keys is the first and the second key in the secret, as a node takes them, or ""
// for one that is not there.
func (c cluster) keys() []string {
	key := func(name string) string { return strings.ToLower(strings.TrimSpace(c.Secret[name])) }
	return []string{key(secret.EnvMasterKey), key(secret.EnvSecondMasterKey)}
}

// keyLines is how a key stands in each of the two files that keep keys.
var keyLines = map[string]*regexp.Regexp{
	"node.env":            regexp.MustCompile(`(?m)^[ \t]*MEMQL_MASTER_KEY(?:_SECOND)?=([0-9A-Fa-f]{64})[ \r]*$`),
	"retired-master-keys": regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ [0-9a-f]{12} ([0-9A-Fa-f]{64})[ \r]*$`),
}

// keptKeys is every key that stands whole in one of these files, if nobody but
// its owner can read that.
func keptKeys(state string) (keys []string) {
	for name, line := range keyLines {
		name = filepath.Join(state, name)
		if info, err := os.Stat(name); err != nil || info.Mode() != 0o600 { // a directory has more in its mode
			continue
		}
		data, err := os.ReadFile(name)
		must(err)
		for _, found := range line.FindAllStringSubmatch(string(data), -1) {
			keys = append(keys, strings.ToLower(found[1]))
		}
	}
	return keys
}

// start starts a node with the keys that the secret has now.
func (c *cluster) start(deployment string) {
	c.Started++
	keys := c.keys()
	n := playedNode{ID: fmt.Sprintf("%s-%d", deployment, c.Started), Deployment: deployment, Starts: c.Slow, First: keys[0], Second: keys[1]}
	c.Nodes = append(c.Nodes, n)
	for _, key := range c.Stored {
		if key != n.First && key != n.Second && !c.AnotherDay {
			c.wrong("%s cannot open something that is stored", n.ID)
		}
	}
	for _, one := range c.Nodes {
		for _, other := range c.Nodes {
			if one.First != "" && other.First != "" && one.First != other.First && one.First != other.Second && !c.AnotherDay {
				c.wrong("%s cannot open what %s seals", other.ID, one.ID)
			}
		}
	}
	if !slices.Contains(c.Stored, n.First) {
		c.Stored = append(c.Stored, n.First)
	}
}

// restart starts a new node of a deployment. The old one is in service for a
// while yet.
func (c *cluster) restart(deployment string) {
	for i, n := range c.Nodes {
		if n.Deployment == deployment && n.Ends == 0 {
			c.Nodes[i].Ends, c.Nodes[i].Silent = c.Stays, c.Dies
		}
	}
	c.Nodes = slices.DeleteFunc(c.Nodes, func(n playedNode) bool { return n.Deployment == deployment && n.Ends == 0 })
	c.start(deployment)
}

// sealAgain is what a start leads to: whatever is stored is sealed with the key
// that comes first, and this many values were sealed with the second.
func (c *cluster) sealAgain(values int64) {
	held, at := marks(c.Secret[secret.EnvMasterKey], c.Secret[secret.EnvSecondMasterKey]), time.Unix(1_900_000_000, 0).UTC()
	c.Stored = []string{c.Secret[secret.EnvMasterKey]}
	c.Replaced = masterkey.Status{State: "done", From: held.Opens, To: held.Seals, SealedAgain: values, StartedAt: &at, FinishedAt: &at}
}

// What answers a call in the place of an exit status: the program is not played, or it is
// a node of an older release, which logs and does not end.
const (
	doesItsOwnWork = -1
	runsOn         = -2
)

// play does what a call asks for, and answers its exit status.
func (c *cluster) play(is call, given []byte) int {
	if is.Program == "kubectl" {
		if _, err := os.Stat(is.Args[1]); is.Args[0] != "--kubeconfig" || err != nil {
			return refused("kubectl is not told which cluster: %v", is.Args)
		}
		ofDeployments := []string{"kubectl get deployment", "kubectl rollout restart", "kubectl rollout status", "kubectl exec status", "kubectl exec check"}
		if in := namespaceOf(is.Args); in != c.In && slices.Contains(ofDeployments, is.does()) {
			return refused("Error from server (NotFound): there are no such deployments in the namespace %s", in)
		}
	}
	switch is.does() {
	case "docker":
		return c.docker(is.Args)
	case "k3d":
		if is.Args[1] == "create" && !c.Gone {
			return refused("a cluster with that name already exists")
		}
		for _, arg := range is.Args {
			if label, made := strings.CutPrefix(arg, "io.memql.local.install="); made {
				c.Owner, c.Gone = strings.TrimSuffix(label, "@server:0"), false
			}
		}
		if is.Args[1] == "delete" {
			c.delete()
		}
		fmt.Println("k3d has done it")
	case "sleep", "kubectl config", "kubectl rollout status":
	case "kubectl get deployment":
		if !c.Older {
			fmt.Printf("%[1]s %[1]s", secret.EnvSecondMasterKey)
		}
	case "kubectl get secret":
		return c.show(is.Args)
	case "kubectl create":
		return create(is.Args)
	case "kubectl apply":
		return c.apply(is.Args, given)
	case "kubectl replace":
		return c.replace(is.Args, given)
	case "kubectl rollout restart":
		for _, arg := range is.Args[slices.Index(is.Args, "restart")+1:] {
			c.restart(strings.TrimPrefix(arg, "deployment/"))
			fmt.Println(arg, "restarted")
		}
	case "kubectl exec status", "kubectl exec check":
		return c.exec(is.Args[slices.Index(is.Args, "exec")+1:])
	default:
		if is.Program == "kubectl" {
			return refused("kubectl is asked for something that is not played: %v", is.Args)
		}
		return doesItsOwnWork
	}
	return 0
}

// delete is the end of the cluster. What is stored goes with it, unless it stands
// outside.
func (c *cluster) delete() {
	if c.Gone, c.In, c.Secret, c.Nodes = true, "", nil, nil; !c.Outside {
		c.Stored = nil
	}
}

func namespaceOf(args []string) string {
	if at := slices.Index(args, "--namespace"); at >= 0 {
		return args[at+1]
	}
	return "default"
}

func refused(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	return 1
}

func (c *cluster) docker(args []string) int {
	switch {
	case slices.Equal(args, []string{"ps", "--all", "--filter", "name=^k3d-sample-server-0$", "--format", `table {{.Names}} {{.Label "io.memql.local.install"}}`}):
		if fmt.Println("NAMES install"); c.Foreign {
			fmt.Println("k3d-sample-server-0 somebody-else")
		} else if !c.Gone {
			fmt.Println("k3d-sample-server-0", c.Owner)
		}
	case c.Gone:
		return refused("Error: no such container")
	case args[0] == "port":
		fmt.Println("127.0.0.1:16443")
	default:
		return refused("docker is asked for something that is not played: %v", args)
	}
	return 0
}

// envFile reads the settings in a file as kubectl does: a name alone takes its
// value from the environment, and one that comes twice is refused.
func envFile(name string) (map[string]string, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	settings := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSuffix(strings.TrimLeft(line, " \t"), "\r"); line == "" || line[0] == '#' {
			continue
		}
		name, value, is := strings.Cut(line, "=")
		if !is {
			value = os.Getenv(name)
		}
		if _, twice := settings[name]; twice {
			return nil, fmt.Errorf("cannot add key %s, another key by that name already exists", name)
		}
		settings[name] = value
	}
	return settings, nil
}

// object is as much of a Kubernetes object as is needed here.
type object struct {
	Metadata struct {
		Name    string `json:"name"`
		In      string `json:"namespace,omitempty"`
		Version string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Data map[string][]byte `json:"data"`
}

// settings is what an object says, once kubectl has read it.
func (of object) settings() map[string]string {
	settings := map[string]string{}
	for name, value := range of.Data {
		settings[name] = string(value)
	}
	return settings
}

// version is another one after each change of the secret, whoever made it.
func (c *cluster) version() string {
	is := fnv.New64a()
	fmt.Fprint(is, c.Secret)
	return fmt.Sprint(is.Sum64())
}

// create prints the object it is asked for, and changes nothing.
func create(args []string) int {
	if !slices.Contains(args, "--dry-run=client") {
		return refused("something is created whatever is there already")
	}
	of := object{Data: map[string][]byte{}}
	if slices.Contains(args, "instance-secrets") {
		of.Metadata.Name = "instance-secrets"
	}
	for _, arg := range args {
		file, is := strings.CutPrefix(arg, "--from-env-file=")
		if !is {
			continue
		}
		settings, err := envFile(file)
		if err != nil {
			return refused("error: %v", err)
		}
		for name, value := range settings {
			of.Data[name] = []byte(value)
		}
	}
	must(json.NewEncoder(os.Stdout).Encode(of))
	return 0
}

// show answers what the cluster has of node.env now: the secret of one namespace, or a
// list of those that there are.
func (c *cluster) show(args []string) int {
	secrets := map[string]any{}
	add := func(in string, settings map[string]string) {
		data := map[string][]byte{}
		for name, value := range settings {
			data[name] = []byte(value)
		}
		secrets[in] = map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "instance-secrets", "namespace": in, "resourceVersion": c.version()}, "data": data}
	}
	if c.Secret != nil {
		add(c.In, c.Secret)
	}
	for in, settings := range c.Elsewhere {
		add(in, settings)
	}
	one, all := slices.Contains(args, "instance-secrets"), slices.Contains(args, "--all-namespaces") && slices.Contains(args, "metadata.name=instance-secrets")
	switch is := secrets[namespaceOf(args)]; {
	case one == all || !slices.Equal(args[len(args)-2:], []string{"-o", "json"}):
		return refused("a secret is asked for in a way that is not played: %v", args)
	case all:
		listOf(secrets)
	case is != nil:
		must(json.NewEncoder(os.Stdout).Encode(is))
	case !slices.Contains(args, "--ignore-not-found"):
		return refused(`Error from server (NotFound): secrets "instance-secrets" not found`)
	}
	return 0
}

func listOf(secrets map[string]any) {
	items := []any{}
	for _, in := range slices.Sorted(maps.Keys(secrets)) {
		items = append(items, secrets[in])
	}
	must(json.NewEncoder(os.Stdout).Encode(map[string]any{"apiVersion": "v1", "kind": "List", "items": items}))
}

func (c *cluster) apply(args []string, given []byte) int {
	is := func(in string) {
		if c.In == "" {
			c.In = in
		}
		if c.In != in {
			c.wrong("a second instance is made, in the namespace %s", in)
		}
	}
	if slices.Contains(args, "-k") {
		is(namespaceOf(args))
		if len(c.Nodes) == 0 {
			c.start("identity")
			c.start("api")
		}
		return 0
	}
	var of object
	if err := json.Unmarshal(given, &of); err != nil {
		return refused("error: no objects passed to apply")
	}
	if of.Metadata.Name != "instance-secrets" {
		return 0
	}
	is(namespaceOf(args))
	if !slices.Contains(args, "--server-side") {
		c.wrong("a copy of the secret is kept beside it")
	}
	settings, theirs := of.settings(), []string{}
	if says, err := envFile(filepath.Join(os.Getenv("LOCAL_STATE"), "node.env")); err != nil || !maps.Equal(settings, says) {
		c.wrong("the cluster was given something else than node.env says")
	}
	for _, name := range c.ByHand {
		if value, is := settings[name]; is && value != c.Secret[name] {
			return refused(`error: Apply failed with 1 conflict: conflict with "kubectl-edit" using v1: .data.%s`, name)
		}
		settings[name], theirs = c.Secret[name], append(theirs, name)
	}
	c.Secret, c.ByHand = settings, theirs
	c.watch("with the new secret")
	fmt.Println("secret/instance-secrets serverside-applied")
	return 0
}

// replace writes the whole secret, over what is somebody else's too, if it is still the
// one that was looked at. It is there for the two keys, and leaves every other setting.
func (c *cluster) replace(args []string, given []byte) int {
	var of object
	if err := json.Unmarshal(given, &of); err != nil {
		return refused("error: no objects passed to replace")
	}
	if in := namespaceOf(args); of.Metadata.Name != "instance-secrets" || of.Metadata.In != in || in != c.In {
		return refused("something is replaced that is not played: %v", of.Metadata)
	}
	if of.Metadata.Version != "" && of.Metadata.Version != c.version() { // without one, it is written over whatever is there
		return refused(`Error from server (Conflict): Operation cannot be fulfilled on secrets "instance-secrets": the object has been modified; please apply your changes to the latest version and try again`)
	}
	settings := of.settings()
	wants, err := envFile(filepath.Join(os.Getenv("LOCAL_STATE"), "node.env"))
	must(err)
	for name, value := range c.Secret {
		if name != secret.EnvMasterKey && name != secret.EnvSecondMasterKey {
			wants[name] = value
		}
	}
	for name, value := range settings {
		if value != wants[name] {
			c.wrong("%s in the cluster is written over, and node.env does not say so, or nobody has looked at it", name)
		}
	}
	c.ByHand = slices.DeleteFunc(c.ByHand, func(name string) bool {
		value, is := settings[name]
		return !is || value != c.Secret[name]
	})
	c.Secret = settings
	c.watch("with the new keys")
	fmt.Println("secret/instance-secrets replaced")
	return 0
}

// exec runs the node's own program once more, beside a node of a deployment: the
// one that has been there longest, also when it is ending. A dead one is not there.
func (c *cluster) exec(args []string) int {
	last := len(args) - 1
	at := slices.IndexFunc(c.Nodes, func(n playedNode) bool { return "deployment/"+n.Deployment == args[0] && !(n.Silent && n.Ends > 0) })
	if at < 0 || !slices.Equal(args[1:last], []string{"-c", "node", "--", "/proc/1/exe", "master-key"}) {
		return refused("there is no such node or program: %v", args)
	}
	if c.Older {
		c.wrong("a program that does not know the command was asked, and starts as a second node there")
	}
	if slices.Contains(c.OldPrograms, c.Nodes[at].Deployment) {
		if c.Started++; c.Started > len(c.Nodes)+1 {
			c.wrong("an older program was started as a node again and again")
		}
		return runsOn
	}
	if c.Mute {
		return refused("error: unable to upgrade connection: container not found")
	}
	if args[last] == "check" {
		return c.check(c.Nodes[at])
	}
	text, err := json.MarshalIndent(c.status(c.Nodes[at]), "", "  ")
	must(err)
	fmt.Println(string(text))
	// Those that are starting or ending are a question nearer to it.
	c.Nodes = slices.DeleteFunc(c.Nodes, func(n playedNode) bool { return n.Ends == 1 })
	for i, n := range c.Nodes {
		c.Nodes[i].Starts, c.Nodes[i].Ends = max(0, n.Starts-1), max(0, n.Ends-1)
	}
	return 0
}

// marks is what the Engine calls two keys. It reads them where a node does.
func marks(first, second string) secret.Marks {
	oneAtATime.Lock()
	defer oneAtATime.Unlock()
	must(os.Setenv(secret.EnvMasterKey, first))
	must(os.Setenv(secret.EnvSecondMasterKey, second))
	held, err := secret.HeldKeys()
	must(err)
	return held
}

var oneAtATime sync.Mutex

// status is where replacing the key stands, as component/masterkey judges it.
func (c *cluster) status(asked playedNode) masterkey.Status {
	last := c.Replaced
	is := masterkey.Status{Nodes: []masterkey.NodeKeys{}, SealedAgain: last.SealedAgain, StartedAt: last.StartedAt, FinishedAt: last.FinishedAt}
	held := marks(asked.First, asked.Second)
	open := last.State == "running" || last.State == "held"
	if open && held.Opens == last.To && held.Seals == last.From {
		open = false // the two are turned round
	}
	if is.From, is.To = held.Opens, held.Seals; open {
		is.From, is.To = last.From, last.To
	}
	for _, n := range c.Nodes {
		if n.Starts > 0 || n.Ends == 1 {
			continue // it has said nothing yet, or that it ends
		}
		held, kind := marks(n.First, n.Second), n.Deployment
		if kind == "api" {
			kind = "bff"
		}
		is.Nodes = append(is.Nodes, masterkey.NodeKeys{ID: n.ID, Type: kind, Seals: held.Seals, Opens: held.Opens, Says: !n.Silent})
		if is.From == "" && !n.Silent && held.Opens != "" {
			is.From, is.To = held.Opens, held.Seals
		}
	}
	allSeal, alike, holders, others := true, true, []string{}, []string{}
	for _, n := range is.Nodes {
		if n.Says && n.Seals == "" && n.Opens == "" {
			continue // it holds no key
		}
		holders = append(holders, n.ID)
		if !n.Says || n.Seals != is.To || n.Opens != is.From {
			others = append(others, n.ID)
		}
		allSeal = allSeal && n.Says && n.Seals == is.To
		alike = alike && (!n.Says || n.Seals == held.Seals)
	}
	switch {
	case is.From == "" && alike:
		is.State, is.From, is.To = "one_key", last.From, last.To
	case is.From == "":
		is.State, is.From, is.To, is.HeldBy = "not_ready", last.From, last.To, holders
	case open:
		if is.State, is.HeldBy = last.State, append(last.HeldBy, others...); len(is.HeldBy) > 0 {
			is.State = "held"
		}
	case last.State == "done" && last.From == is.From && last.To == is.To && allSeal:
		is.State, is.HeldBy = "done", others
	case len(others) > 0:
		is.State, is.HeldBy = "not_ready", others
	default:
		is.State = "ready"
	}
	is.Next = nextIn(is.State)
	return is
}

// nextIn is what a person is told to do in a state, by this cluster.
func nextIn(state string) string { return "This is what a person does when it is " + state + "." }

// check is whether the second key of a node opens anything.
func (c *cluster) check(asked playedNode) int {
	cut := c.Cut
	if c.CutTo != "" && c.CutTo != asked.Deployment {
		cut = ""
	}
	switch {
	case cut == "before":
		return 0
	case asked.Second == "":
		fmt.Fprintf(os.Stderr, "master-key check: %v\n", secret.ErrNoSecondKey)
	case slices.Contains(c.Stored, asked.Second):
		fmt.Println("The second key still opens something here:\n  app_notes: 2")
	default:
		fmt.Println("The second key opens nothing here.")
		if cut == "" {
			return 0
		}
	}
	return refused("command terminated with exit code 1")
}

// showsPartOf is whether a text holds twelve characters in a row of a key, as it
// is or in the form in which a secret keeps it.
func showsPartOf(text, key string) bool {
	text = strings.ToLower(text)
	for _, form := range []string{key, base64.StdEncoding.EncodeToString([]byte(key))} {
		form = strings.ToLower(form)
		for at := 0; at+12 <= len(form); at++ {
			if strings.Contains(text, form[at:at+12]) {
				return true
			}
		}
	}
	return false
}
