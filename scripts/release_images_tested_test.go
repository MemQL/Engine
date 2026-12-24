package scripts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// suite is the Makefile of a repository whose images are built. Its tests write
// down what they ran on and which settings of a node they were given, by name,
// change it, and fail where BROKEN is set.
const suite = `GO ?= another
PKGS := all
test:
	@echo "suite go=$(GO) flags=$$GOFLAGS pkgs=$(PKGS) node=$$(env | grep -o '^MEMQL_[A-Z_]*' | xargs) work=$${GOWORK##*/} marker=$$(cat marker)$$(ls private 2>/dev/null)" >> "$$STEPS"
	@echo changed > marker && touch left-behind
	@test -z "$$BROKEN"
`

// standInDocker keeps each image as a file with the labels it was built with,
// and names it by them. A node's program is kept beside it.
const standInDocker = `#!/bin/bash
set -eu
echo "docker $*" >> "$STEPS"
kept() { printf '%s/%s' "$IMAGES" "$(printf '%s' "$1" | tr -c 'a-z0-9' _)"; }
last="${!#}"
case "$1" in
  build)
    labels="" tag=""
    while [[ $# -gt 0 ]]; do
      case "$1" in --label) labels+="$2"$'\n'; shift;; --tag) tag=$2; shift;; esac
      shift
    done
    [[ -n $tag ]] || exit 0
    id="sha256:$(printf '%s' "$labels" | shasum -a 256 | cut -c1-64)"
    printf '%s' "$labels" > "$(kept "$id")"
    echo "$id" > "$(kept "$tag")"
    [[ ! -e "$last/node" ]] || cp "$last/node" "$(kept "$tag").node" ;;
  image)
    case "$last" in
      *sha256:*) id="sha256:${last##*sha256:}" ;;
      *) id=$(cat "$(kept "$last")" 2>/dev/null) || { echo "No such image: $last" >&2; exit 1; } ;;
    esac
    labels=$(kept "$id")
    case "$*" in
      *'json .Config.Labels'*) awk -F= '{printf "%s\"%s\":\"%s\"", (NR > 1 ? "," : "{"), $1, $2} END {print "}"}' "$labels" ;;
      *'index .Config.Labels '*)
        name="$*" name="${name#*index .Config.Labels \"}"
        awk -F= -v name="${name%%\"*}" '$1 == name {value = $2} END {print value}' "$labels" ;;
      *Architecture*) echo linux/arm64 ;;
      *.Id*) echo "$id" ;;
      *) exit 44 ;;
    esac ;;
  tag) echo "$2" > "$(kept "$3")" ;;
  push) echo "tag: digest: $(cat "$(kept "$last")") size: 1" ;;
  pull) ;;
  buildx) case "$3" in create) ;; inspect) echo "sha256:${4##*-}" ;; *) exit 70 ;; esac ;;
  *) exit 43 ;;
esac
`

// imageRepository is a repository whose images are built, with a change that
// is not committed.
type imageRepository struct {
	dir, bin, steps, revision string
}

// newImageRepository commits files, and leaves behind what a person has not
// committed yet.
func newImageRepository(t *testing.T, files map[string]string) imageRepository {
	t.Helper()
	r := imageRepository{dir: t.TempDir(), bin: t.TempDir()}
	r.steps = filepath.Join(r.bin, "steps")
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	writeFile(t, filepath.Join(r.dir, "marker"), "committed")
	for name, body := range files {
		writeFile(t, filepath.Join(r.dir, name), body)
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "sample")
	r.revision = git("rev-parse", "HEAD")
	writeFile(t, filepath.Join(r.dir, "marker"), "dirty")
	writeFile(t, filepath.Join(r.dir, "private"), "")

	writeFile(t, filepath.Join(r.bin, "docker"), standInDocker)
	writeFile(t, filepath.Join(r.bin, "go"), `#!/bin/bash
set -eu
echo "go $1" >> "$STEPS"
[[ "$1" = build && "$(cat marker)" = committed && ! -e private && ! -e left-behind ]] || exit 41
while [[ "$1" != -o ]]; do shift; done
printf node > "$2"
`)
	return r
}

// engineFiles are the files the engine's own images are built from.
func engineFiles(makefile string) map[string]string {
	files := map[string]string{"deploy/db-image/Dockerfile": "", "deploy/node-image/Dockerfile": ""}
	if makefile != "" {
		files["Makefile"] = makefile
	}
	return files
}

// run runs a command in the repository, for a registry on this machine unless
// env says otherwise, and returns what it printed.
func (r imageRepository) run(t *testing.T, env []string, command ...string) (string, error) {
	t.Helper()
	return inSample(t, r.dir, append([]string{
		"PATH=" + r.bin + ":" + os.Getenv("PATH"), "STEPS=" + r.steps, "IMAGES=" + r.bin, "BROKEN=",
		"IMAGE_REGISTRY=localhost:5443/team", "IMAGE_PLATFORM=linux/arm64", "IMAGE_VERIFICATION=",
		"IMAGE_PINS=" + filepath.Join(r.bin, "pins.json"),
	}, env...), command...)
}

// taken returns the steps of a run and forgets them.
func (r imageRepository) taken(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(r.steps)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.RemoveAll(r.steps); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// image is the file the stand-in for docker keeps under the name of an image.
func (r imageRepository) image(name string) string {
	return filepath.Join(r.bin, strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '_'
	}, name))
}

func engineImages(t *testing.T) string {
	t.Helper()
	wrapper, err := filepath.Abs("engine-images.sh")
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func anyStep(steps []string, prefix string) bool {
	return slices.ContainsFunc(steps, func(step string) bool { return strings.HasPrefix(step, prefix) })
}

// The images are built from the commit, so the commit is what the tests run
// on, in its own workspace and with the go it is built with. No setting of a
// node reaches them: one starts a node on a broken tree, another names the
// database they would run on. They run before the first program is built, and
// what they change is not in it. Nor is what has been committed since they
// began.
func TestTheTestsRunOnTheCommitBeforeItsImagesAreBuilt(t *testing.T) {
	t.Parallel()
	for name, work := range map[string]string{"one module": "off", "a workspace": "go.work"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := engineFiles(suite + "\t@git -C \"$$REPOSITORY\" -c user.name=Test -c user.email=test@example.test -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qam later\n")
			if work != "off" {
				files["go.work"] = "go 1.26\n"
			}
			r := newImageRepository(t, files)
			out, err := r.run(t, []string{
				"REPOSITORY=" + r.dir, "GOWORK=/elsewhere/other.work",
				"MEMQL_DSL_ALLOW_SKIPS=1", "MEMQL_DATABASE_DSN=postgres://nobody@127.0.0.1:1/none", "MEMQL_ANYTHING_ELSE=a b",
			}, "bash", engineImages(t), "build")
			if err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			steps := r.taken(t)
			if want := "suite go=go flags=-count=1 pkgs=all node= work=" + work + " marker=committed"; steps[0] != want {
				t.Errorf("first step %q, want %q", steps[0], want)
			}
			if anyStep(steps[1:], "suite") || !anyStep(steps, "go build") || !anyStep(steps, "docker build") {
				t.Errorf("want one run of the tests and then the builds: %q", steps)
			}
			for _, step := range steps {
				_, rest, named := strings.Cut(step, " --tag ")
				if name, _, _ := strings.Cut(rest, " "); named && !strings.Contains(name, r.revision) {
					t.Errorf("an image is not named after the commit its tests ran on: %s", name)
				}
			}
		})
	}
}

// Where the tests do not pass, or there are none to run, no program is built
// and no image gets a name.
func TestNoImageIsBuiltWithoutAPassingTestRun(t *testing.T) {
	t.Parallel()
	const none, prints = "build:\n\t@echo build >> \"$$STEPS\"\n", "$(info the Makefile of a sample)\n"
	elsewhere := filepath.Join(t.TempDir(), "Makefile")
	writeFile(t, elsewhere, "test:\n\t@true\n")
	for _, tc := range []struct {
		name, makefile, beside, want string
		env                          []string
	}{
		{name: "they fail", makefile: suite, env: []string{"BROKEN=1"}, want: "make test failed"},
		{name: "they fail, and make is set to ignore it", makefile: suite, env: []string{"BROKEN=1", "MAKEFLAGS=i", "GNUMAKEFLAGS=-i"}, want: "make test failed"},
		{name: "no Makefile", want: "no make test"},
		{name: "no such target", makefile: none, want: "no make test"},
		{name: "a target that runs nothing", makefile: ".PHONY: test\ntest:\n", want: "no make test"},
		{name: "a target that runs nothing, in a Makefile that prints", makefile: prints + ".PHONY: test\ntest:\n", want: "no make test"},
		{name: "a target of another Makefile", want: "no make test", env: []string{"MAKEFILES=" + elsewhere}},
		// make takes a folder for a target that is made, and makes a program of
		// a script by a rule of its own.
		{name: "a folder of that name", makefile: none, beside: "test/kept", want: "no make test"},
		{name: "a folder of that name, and no Makefile", beside: "test/kept", want: "no make test"},
		{name: "a folder of that name, and a Makefile that prints", makefile: prints + none, beside: "test/kept", want: "no make test"},
		{name: "a script of that name", makefile: none, beside: "test.sh", want: "no make test"},
		{name: "a script of that name, and no Makefile", beside: "test.sh", want: "no make test"},
		{name: "a script of that name, and a Makefile that prints", makefile: prints + none, beside: "test.sh", want: "no make test"},
		// Such a rule answers for test as it does for a name nobody has thought of.
		{name: "a rule for every name", makefile: none + "%:\n\t@:\n", want: "no make test"},
		{name: "a rule for every name that says which", makefile: none + "%:\n\t@echo nothing to do for $@\n", want: "no make test"},
		{name: "a default for every name", makefile: none + ".DEFAULT:\n\t@echo nothing to do for $@\n", want: "no make test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := engineFiles(tc.makefile)
			if tc.beside != "" {
				files[tc.beside] = "exit 0\n"
			}
			r := newImageRepository(t, files)
			out, err := r.run(t, tc.env, "bash", engineImages(t), "build")
			if err == nil || !strings.Contains(out, tc.want) {
				t.Errorf("want a failure that says %q, got %v\n%s", tc.want, err, out)
			}
			if steps := r.taken(t); anyStep(steps, "go ") || anyStep(steps, "docker ") {
				t.Errorf("built all the same: %q\n%s", steps, out)
			}
		})
	}
}

// A repository runs its tests in its own way: by a recipe that is a target's or
// that make finds behind it, whatever it prints, and whatever else at its root
// has the name.
func TestARepositoryRunsItsTestsInItsOwnWay(t *testing.T) {
	t.Parallel()
	const phony, runs = ".PHONY: test unit\n", "\n\t@echo suite >> \"$$STEPS\"\n"
	for name, tc := range map[string]struct {
		makefile string
		beside   []string
		quiet    bool
	}{
		"a target":                  {makefile: "test:" + runs},
		"a target next to a script": {makefile: "test:" + runs, beside: []string{"test.sh"}},
		"a phony target":            {makefile: phony + "test:" + runs},
		"a phony target next to a script and a folder": {makefile: phony + "test:" + runs, beside: []string{"test.sh", "test/kept"}},
		"what a target waits for":                      {makefile: phony + "test: unit\nunit:" + runs},
		"another make":                                 {makefile: phony + "test:\n\t@$(MAKE) unit\nunit:" + runs},
		"a recipe that always passes":                  {makefile: phony + "test:\n\t@true\n", quiet: true},
		"a target next to a rule for every name":       {makefile: "test:" + runs + "%:\n\t@:\n"},
		"what a target waits for, next to a default":   {makefile: phony + "test: unit\nunit:" + runs + ".DEFAULT:\n\t@:\n"},
		"a rule for every name that asks another make": {makefile: "ifdef OWN\ntest:" + runs + "else\n%:\n\t@$(MAKE) OWN=1 $@\nendif\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := engineFiles(tc.makefile)
			for _, beside := range tc.beside {
				files[beside] = "exit 1\n"
			}
			r := newImageRepository(t, files)
			out, err := r.run(t, nil, "bash", engineImages(t), "build")
			steps := r.taken(t)
			if err != nil || !anyStep(steps, "docker build") {
				t.Errorf("want its images, got %v: %q\n%s", err, steps, out)
			}
			if !tc.quiet && steps[0] != "suite" {
				t.Errorf("want its tests first: %q", steps)
			}
		})
	}
}

// Five of shellSettings can have the tests of another checkout run, end them
// early as if they had passed, or lose that they failed. Without them, the tests
// that decide are those of the commit, run to their end, and the recipe finds
// its own files beside it.
func TestShellSettingsDoNotDecideAboutAnImage(t *testing.T) {
	t.Parallel()
	recipe, err := os.ReadFile("release-images.sh")
	if err != nil {
		t.Fatal(err)
	}
	flags, err := os.ReadFile("go-flags.sh")
	if err != nil {
		t.Fatal(err)
	}
	repository := func(verdict string) map[string]string {
		return map[string]string{
			"scripts/release-images.sh":    string(recipe),
			"scripts/go-flags.sh":          string(flags),
			"deploy/node-image/Dockerfile": "",
			"images.sh":                    "source scripts/release-images.sh\nimage_release_init Sample \"$1\"\nrelease_node door . - door\nimage_release_finish\n",
			"Makefile":                     "test:\n\t@GO=$(GO) bash scripts/test.sh\n",
			"verdict":                      verdict + "\n",
			// A script as many are: it goes to its own root, cleans up and
			// reads from a process.
			"scripts/test.sh": `set -euo pipefail
trap true EXIT
env | sed -nE 's/^(BASH_ENV|BASH_FUNC_[^=]*|CDPATH|POSIXLY_CORRECT|SHELLOPTS)=.*/set: \1/p' >> "$STEPS"
cd "$(dirname "$0")/.."
grep -qx passed <(cat verdict)
`,
		}
	}
	for _, name := range []string{"BASH_ENV", "CDPATH", "POSIXLY_CORRECT", "SHELLOPTS", losingFailures} {
		for _, verdict := range []string{"passed", "failed"} {
			t.Run(name+", "+verdict, func(t *testing.T) {
				t.Parallel()
				r := newImageRepository(t, repository(verdict))
				other := map[string]string{"passed": "failed", "failed": "passed"}[verdict]
				checkout := newImageRepository(t, repository(other)).dir
				command := []string{"bash", "images.sh", "build"}
				if name == "BASH_ENV" {
					// Else this shell leaves the recipe itself before it began.
					command = []string{"bash", "-p", "images.sh", "build"}
				}
				out, err := r.run(t, nil, withSetting(t, name, checkout, command...)...)
				steps := r.taken(t)
				if anyStep(steps, "set: ") {
					t.Errorf("a setting reached the tests: %q", steps)
				}
				if verdict == "failed" {
					if err == nil || !strings.Contains(out, "make test failed") || anyStep(steps, "go build") {
						t.Errorf("want the failing tests and nothing else, got %v: %q\n%s", err, steps, out)
					}
					return
				}
				root, linkErr := filepath.EvalSymlinks(r.dir)
				if linkErr != nil {
					t.Fatal(linkErr)
				}
				dockerfile := " -f " + filepath.Join(root, "deploy/node-image/Dockerfile") + " "
				if err != nil || !slices.ContainsFunc(steps, func(step string) bool {
					return strings.HasPrefix(step, "docker build ") && strings.Contains(step, dockerfile)
				}) {
					t.Errorf("want an image from%s, got %v: %q\n%s", dockerfile, err, steps, out)
				}
			})
		}
	}
}

// A program is built with the flags of the go commands its tests ran and in the
// workspace of its commit, so it is the program they were about. A file that a
// tag or an overlay would put in place of another gets into neither, whether the
// role has tags or not, and whether the flag is set or go has stored it.
func TestAProgramIsBuiltWithTheFlagsOfItsTests(t *testing.T) {
	t.Parallel()
	command, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := filepath.Abs("release-images.sh")
	if err != nil {
		t.Fatal(err)
	}
	const tested = "the file its tests ran on"
	says := func(constraint, words string) string {
		return fmt.Sprintf("//go:build %s\n\npackage main\n\nconst says = %q\n", constraint, words)
	}
	replaced := filepath.Join(t.TempDir(), "says.go")
	writeFile(t, replaced, says("!quick", "a file from elsewhere"))
	overlay := filepath.Join(filepath.Dir(replaced), "overlay.json")
	writeFile(t, overlay, fmt.Sprintf(`{"Replace": {"says.go": %q}}`, replaced))
	stored, workspace := filepath.Join(filepath.Dir(replaced), "go.env"), filepath.Join(filepath.Dir(replaced), "go.work")
	writeFile(t, stored, "GOFLAGS=-overlay="+overlay+"\n")
	writeFile(t, workspace, "go 1.26\n")
	for name, setting := range map[string]string{
		"a tag": "GOFLAGS=-tags=quick", "an overlay": "GOFLAGS=-overlay=" + overlay, "an overlay go has stored": "GOENV=" + stored,
		"another workspace": "GOWORK=" + workspace, "two flags in one word": "GOFLAGS=-p=2\r-overlay=" + overlay,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newImageRepository(t, map[string]string{
				"go.mod":        "module example.test/sample\n\ngo 1.26\n",
				"main.go":       "package main\n\nfunc main() { println(says) }\n",
				"main_test.go":  fmt.Sprintf("package main\n\nimport \"testing\"\n\nfunc TestSays(t *testing.T) {\n\tif says != %q {\n\t\tt.Error(says)\n\t}\n}\n", tested),
				"says.go":       says("!quick", tested),
				"says_quick.go": says("quick", "the file of a tag"),
				"Makefile":      "test:\n\t@$(GO) test ./...\n",
				"images.sh": fmt.Sprintf("source %q\nimage_release_init Sample \"$1\"\nrelease_node door . - door\nrelease_node desk . desk desk\nimage_release_finish\n",
					recipe),
			})
			out, err := r.run(t, []string{"GO=" + command, setting}, "bash", "images.sh", "build")
			if err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			for _, role := range []string{"door", "desk"} {
				program, err := os.ReadFile(r.image("localhost:5443/team/sample-"+role+":"+r.revision+"-arm64") + ".node")
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(program, []byte(tested)) {
					t.Errorf("%s: the program is not built from %s", role, tested)
				}
			}
		})
	}
}

// Tests can leave folders behind that cannot be written, as Go does with the
// modules it downloads, or not even read. The copy they ran in is removed all
// the same, and a file that is only linked into it stays as it was.
func TestTheCopyTheTestsRanInIsRemoved(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]string{"they pass": "", "they fail": "1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newImageRepository(t, engineFiles("test:\n\t@pwd > \"$$IMAGES/ran-in\"\n\t@mkdir -p modules/one closed && touch modules/one/file closed/file && ln \"$$IMAGES/linked\" modules\n\t@chmod -R a-w modules && chmod 0 closed\n\t@test -z \"$$BROKEN\"\n"))
			linked := filepath.Join(r.bin, "linked")
			writeFile(t, linked, "")
			if err := os.Chmod(linked, 0o400); err != nil {
				t.Fatal(err)
			}
			out, err := r.run(t, []string{"BROKEN=" + broken}, "bash", engineImages(t), "build")
			if (err == nil) != (broken == "") {
				t.Errorf("build: %v\n%s", err, out)
			}
			ran, err := os.ReadFile(filepath.Join(r.bin, "ran-in"))
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(linked)
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0o400 {
				t.Errorf("a file linked into the copy has the mode %o, want 400", mode)
			}
			tmp := filepath.Dir(strings.TrimSpace(string(ran)))
			if _, err := os.Stat(tmp); !os.IsNotExist(err) {
				t.Errorf("%s is still there: %v\n%s", tmp, err, out)
				if out, err := exec.Command("chmod", "-R", "u+rwX", tmp).CombinedOutput(); err != nil {
					t.Fatalf("chmod: %v: %s", err, out)
				}
				os.RemoveAll(tmp)
			}
		})
	}
}

// The tests run as they would by themselves: with make images told to ignore
// errors, given a variable the Makefile sets, or run where the go command is
// told to pick some tests, they are all run and they decide. How much runs at
// once is still the person's to say.
func TestTheTestsDoNotFollowTheMakeThatBuildsTheImages(t *testing.T) {
	t.Parallel()
	r := newImageRepository(t, engineFiles(suite))
	outer := filepath.Join(t.TempDir(), "Makefile")
	writeFile(t, outer, "images:\n\t@bash "+engineImages(t)+" build\n")
	out, _ := r.run(t, []string{"BROKEN=1", "GOFLAGS=-run=none -p=3 -short"}, "make", "-i", "-f", outer, "images", "PKGS=one")
	steps := r.taken(t)
	if want := []string{"suite go=go flags=-count=1 -p=3 pkgs=all node= work=off marker=committed"}; !slices.Equal(steps, want) {
		t.Errorf("steps %q, want %q\n%s", steps, want, out)
	}
}

// An image carries the commit its tests passed at. One that does not, or that
// has it from the image it was built on, is not published, and its person is
// told how to get one that is.
func TestOnlyAnImageOfATestedCommitIsPublished(t *testing.T) {
	t.Parallel()
	const registry = "localhost:5443/team"
	r := newImageRepository(t, engineFiles(suite))
	pins := filepath.Join(r.bin, "pins.json")
	stage := func(role string) string {
		if role == "database" {
			return registry + "/engine-database:16-" + r.revision + "-arm64"
		}
		return registry + "/engine-" + role + ":" + r.revision + "-arm64"
	}
	build := func() {
		t.Helper()
		if out, err := r.run(t, nil, "bash", engineImages(t), "build"); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
	}
	// byHand gives a role an image that says all the recipe's image says about
	// where it is from, except for what proof says about the tests.
	byHand := func(role string, proof ...string) {
		t.Helper()
		command := []string{filepath.Join(r.bin, "docker"), "build",
			"--label", "org.opencontainers.image.source=https://github.com/MemQL/Engine",
			"--label", "org.opencontainers.image.revision=" + r.revision,
			"--label", "io.memql.image.role=" + role}
		if out, err := r.run(t, nil, append(append(command, proof...), "--tag", stage(role), ".")...); err != nil {
			t.Fatalf("build by hand: %v\n%s", err, out)
		}
	}
	refused := func(what, role string, env ...string) {
		t.Helper()
		writeFile(t, pins, "previous")
		r.taken(t)
		out, err := r.run(t, env, "bash", engineImages(t), "publish")
		if err == nil || !strings.Contains(out, "make images") {
			t.Errorf("%s, %s: want a failure that says to run make images, got %v\n%s", role, what, err, out)
		}
		for _, step := range r.taken(t) {
			if strings.HasPrefix(step, "docker buildx imagetools create") ||
				strings.Contains(step, "engine-"+role) && (strings.HasPrefix(step, "docker tag") || strings.HasPrefix(step, "docker push")) {
				t.Errorf("%s, %s: published all the same: %s", role, what, step)
			}
		}
		if data, _ := os.ReadFile(pins); string(data) != "previous" {
			t.Errorf("%s, %s: replaced the pins of the last release: %s", role, what, data)
		}
	}

	refused("not built", "identity")
	build()
	for _, role := range []string{"identity", "api", "database"} {
		byHand(role)
		refused("built by hand", role)
		byHand(role, "--label", "io.memql.image.tested="+strings.Repeat("0", 40))
		refused("built on an image of another commit", role)
		build()
	}

	// The images the recipe built are staged, and promoted from a receipt.
	published := func(env ...string) map[string]string {
		t.Helper()
		out, err := r.run(t, env, "bash", engineImages(t), "publish")
		if err != nil {
			t.Fatalf("publish: %v\n%s", err, out)
		}
		data, _ := os.ReadFile(pins)
		refs := map[string]string{}
		if err := json.Unmarshal(data, &refs); err != nil || len(refs) != 3 {
			t.Fatalf("pins: %v: %s", err, data)
		}
		return refs
	}
	receipt := func(refs map[string]string) []string {
		t.Helper()
		others := map[string]string{}
		for i, role := range []string{"identity", "api", "sites", "workbench"} {
			others[role] = registry + "/os-" + role + "@sha256:" + strings.Repeat(string(rune('1'+i)), 64)
		}
		data, err := json.Marshal(map[string]map[string]string{"engine": refs, "os": others})
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(r.bin, "receipt.json")
		writeFile(t, name, string(data))
		return []string{"IMAGE_REGISTRY=ghcr.io/example", "IMAGE_VERIFICATION=" + name}
	}
	staged := published()
	published(receipt(staged)...)

	byHand("api")
	id, err := os.ReadFile(r.image(stage("api")))
	if err != nil {
		t.Fatal(err)
	}
	staged["api"] = registry + "/engine-api@" + strings.TrimSpace(string(id))
	refused("staged by hand", "api", receipt(staged)...)
}

// Another repository takes the recipe from the engine it pins, out of a folder
// that cannot be written. Its own tests decide about its images.
func TestTheRecipeOfAPinnedEngineRunsTheTestsOfTheRepositoryThatPinsIt(t *testing.T) {
	t.Parallel()
	pinned := t.TempDir()
	for _, name := range []string{"scripts/release-images.sh", "scripts/go-flags.sh", "deploy/node-image/Dockerfile"} {
		data, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(pinned, name), string(data))
	}
	mode := func(mode string) {
		t.Helper()
		if out, err := exec.Command("chmod", "-R", mode, pinned).CombinedOutput(); err != nil {
			t.Fatalf("chmod: %v: %s", err, out)
		}
	}
	mode("a-w")
	t.Cleanup(func() { mode("u+w") })
	r := newImageRepository(t, map[string]string{"Makefile": suite, "images.sh": fmt.Sprintf(`source %q
image_release_init Sample "$1"
release_node door ./node - door
image_release_finish
`, filepath.Join(pinned, "scripts/release-images.sh"))})
	images := filepath.Join(r.dir, "images.sh")

	out, err := r.run(t, []string{"BROKEN=1"}, "bash", images, "build")
	if steps := r.taken(t); err == nil || !strings.HasPrefix(steps[0], "suite ") || len(steps) != 1 {
		t.Errorf("want the failing tests and nothing else, got %v %q\n%s", err, steps, out)
	}
	for _, mode := range []string{"build", "publish"} {
		if out, err := r.run(t, nil, "bash", images, mode); err != nil {
			t.Errorf("%s: %v\n%s", mode, err, out)
		}
	}
	if steps := r.taken(t); !strings.HasPrefix(steps[0], "suite ") || !anyStep(steps, "docker push") {
		t.Errorf("want the tests, the build and the publication: %q", steps)
	}
}
