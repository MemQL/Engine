# AGENTS.md

How to work in this repository. Read it before you change anything.

## What this is

The engine of MemQL: the runtime that loads DSL and runs it, with sign-in, its
servers and its nodes. It knows nothing of any app, client or screen.

## Map

| Path | What it holds |
|---|---|
| `go.work` | The workspace: every module of the repository is listed here. |
| `go.mod` | The root module, `github.com/MemQL/Engine`. |
| `main.go`, `app` | The node program, its start-up, and the seam a MemQL app joins a node through; the build tag, or `MEMQL_NODE_TYPE` untagged, picks the node. |
| `component/database/dbtest` | Gives the database tests of each test process a new database of their own. |
| `component/memql/RECORD_RULES.md` | Who reads and who writes a record: what a kind, a query and a builtin have to say, what is refused, and which list to extend. |
| `tests/repo` | Checks of this repository's own rules: the commands AGENTS.md teaches, and what sits at the root. |
| `scripts/test.sh` | What `make test` runs. |
| `scripts/check-rules.sh` | What `make check-rules` runs, and how it finds its checks. |
| `scripts/go-flags.sh` | The flags of `go` that the checks, the tests of an image and every build of a program have. |
| `scripts/release-images.sh` | How images are built and published, here and in the repositories that build on the engine. |
| `deploy/db-image` | The database image: PostgreSQL 16, TimescaleDB Community, pgvector. |
| `VERSION` | The version of the next release. |

## Commands

| Command | What it does |
|---|---|
| `make test` | Runs every test of every module against a database. |
| `make build` | Compiles every package of every module, and keeps no program. |
| `make check-rules` | Checks the rules of this repository in seconds, without a database. |
| `make nodes` | Checks the rules, then builds the sign-in node and the API node into `bin/`. |
| `make local-up` | Checks the rules, then starts or reopens a private, single-node k3d instance. |
| `make local-down` | Deletes that local instance and its persistent volumes. |
| `make local-key-new` | Gives every node of a local instance a new master key, and keeps the old one beside it. |
| `make local-key-swap` | Lets the two master keys change places: the way back while the old one is still there. |
| `make local-key-drop` | Takes the old master key away once it opens nothing any more. |
| `make local-key-fetch` | Brings the master keys that a local instance uses into its state directory, when that is from an earlier day. |
| `make test-local` | Claims an owner and queries the bare nodes on a fresh k3d installation, then removes it. |
| `make db-image` | Builds the database image, once its checks pass. |
| `make images` | Runs `make test` on the current commit, then builds the identity, API and database release images from it. |
| `make publish-images` | Stages images in a loopback registry or promotes the digests verified on a fresh cluster. Takes only images whose commit passed `make test`. |

`make test` is the way to run the tests, and it never skips a database test: it
sets `MEMQL_REQUIRE_DB=1`, so a missing database fails the run. It uses the
database `MEMQL_DATABASE_DSN` names; when that is unset, it starts a throwaway
database from the database image on a free local port and removes it at the
end. That needs Docker and the image (`make db-image`).

`make check-rules` runs every test in `tests/repo` and every test in a file named
`gate_test.go`, `gates_test.go`, `*_gate_test.go` or `*_gates_test.go`, in any
package. `make nodes` and `make local-up` build nothing until each has passed,
and build with what the checks ran with: this repository's `go.work`, and of your
`GOFLAGS` only `-p`. A new check of a rule is one of them by its place or its
name. It uses no database and no network, and it does not skip: a check that did
not run counts as failed. A check is a `Test…` with a name of its own in its
folder: an example, a fuzz test or a second test of one name stops the run.

For a local installation of published images, pass `LOCAL_IMAGE_PINS` to
`make local-up` with the JSON file from `make publish-images`. It then builds
nothing and checks no rule. The instance records the three release digests for
subsequent starts. In shared database mode it pulls only the two node images. A
mirror on a local Docker network can be supplied with `LOCAL_REGISTRY_CONFIG` and
`LOCAL_REGISTRY_NETWORK`.

A bare `go test ./...` misses modules: in a workspace, `./...` stops at the
module it starts in. A new module is added to `go.work` in the same change; a
test fails until it is.

### Release images

Set `IMAGE_REGISTRY` to a disposable loopback registry and optional namespace,
for example `127.0.0.1:5000/test`. The Docker daemon must be able to reach it.
Run `make images`, then `make publish-images` at the same commit with
`IMAGE_PINS` set to the staging JSON output path. The latter pushes the three
images, pulls each digest back and matches it to the built image. Both use the
Docker daemon's Linux architecture by default. Select `linux/amd64` or
`linux/arm64` with `IMAGE_PLATFORM`. Each run pins one platform. The database
smoke test executes on that architecture. The build reads committed source,
and node images receive only the linked binary and run as a non-root user.

`make images` first runs `make test` on the commit, in a copy without your
uncommitted changes, and builds nothing when a test fails. Of your `GOFLAGS`,
only `-p` reaches the tests and the build of an image. No `MEMQL_` setting of
your shell reaches the tests: they run on the throwaway database, whatever
`MEMQL_DATABASE_DSN` names. Each image carries the commit its tests passed at,
in the label `io.memql.image.tested`. `make publish-images` refuses an image
without it: run `make images` at that commit. A repository that uses
`scripts/release-images.sh` needs a `make test` of its own, and the same holds
there: what its tests need of such settings, its `make test` sets. A Makefile
that hands every name on to another command without `$(MAKE)`, as `%:` with
`@sh run $@` or `@make -C sub $@` does, needs a `test` target whose commands
differ from what that rule would run, or `$(MAKE)`, or the answer is "no make
test at" the commit. What it runs is not judged: a `test` that only prints, or
tests kept out of `git archive`, count as tested.

After the fresh-cluster check has exercised the staged Engine and OS images,
set `IMAGE_REGISTRY` to the release registry and `IMAGE_VERIFICATION` to the
resulting JSON receipt. Run `make publish-images` again at the tested commit
with a separate `IMAGE_PINS` path for the release. Docker Buildx and jq are
required. The command validates the seven recorded pins, checks the Engine
images' source, commit and role, then copies their exact manifests by digest.
Each published tag identifies the source revision, platform and digest.
The output file is replaced once every registry digest matches the receipt.

### Local instance

The local targets use k3d, kubectl, Docker, OpenSSL, jq, Perl, Go, and the
database image built by `make db-image`. Select a cluster with `LOCAL_INSTANCE`
(default `memql-local`) and its private directory with `LOCAL_STATE`. Keep that
directory for subsequent runs. It holds the kubeconfig, database credentials and
signing keys. The cluster exposes its Kubernetes API on loopback and leaves your
current context alone. The `identity` and `api` Services expose HTTP on 8080 and
the API stream on 50051. Use the instance kubeconfig for port forwarding.

The provider-neutral Kustomize profiles live in `deploy/instance`. The default
`dedicated` profile creates PostgreSQL with a persistent volume. For `shared`,
set `LOCAL_DATABASE_MODE=shared` and supply `LOCAL_DATABASE_DSN` through the
environment on first use. Use a separately provisioned logical database and
role for each instance. The shared profile leaves the server in place when the
instance is removed. `LOCAL_NAMESPACE`, `LOCAL_DOMAIN`, and `LOCAL_IDENTITY_ORIGIN`
select the namespace, instance domain, and sign-in origin. The namespace is
written down in the state directory, and every later command goes by that.

The first three `local-key` commands replace the master key while the instance
runs. Between the first and the last an owner starts what seals every stored
secret again: [the four steps](component/masterkey/MASTER_KEY.md). Each command
can be stopped at any moment and run again. The state directory then holds the
keys that were taken away too, for its owner alone. When it is older than the
instance, these commands and `make local-up` stop before they write over a key,
and `make local-key-fetch` brings it home.

## Rules

1. **Tests first.** Bring or write the tests that define done, run them, and
   see them fail. Then add the smallest code that makes them pass. Never weaken,
   skip or delete a test to get a pass; a test that no longer applies is removed
   on purpose, and the commit message says why.
2. **A surgical move, not a copy.** Bring only what the task names, from a
   recorded source commit, with its tests. The commit message names the source
   repository, the commit and the paths.
3. **Nothing that does not belong.** No AI work code. No client, company or
   person named in code, comments, tests or documents. No file calls MemQL a
   database (the licence of TimescaleDB Community, which it runs on).
4. **One short page per part.** No old documentation. A page says what the part
   does, what it needs and how to run its tests, and it changes in the same
   change as the code.
5. **One task, one branch, one worktree.** The branch is named
   `<task ID>-<short name>`. Touch only that task's files. Once the task has
   landed, remove the worktree and delete the branch here and on GitHub.
6. **Done means shown.** Run `make test` and show its output before you call a
   task done.
7. **History is public and permanent.** Commit with the account's GitHub
   no-reply address, never a private one. Never force-push: the rules of `main`
   refuse it.
8. **No workflows, no pull requests.** There are no GitHub workflows. Pull
   requests are off: a finished task is a branch, and only the owner's account
   lands it on `main`.
9. **Every command goes through make.** A command this file teaches is
   `make <target>`, and the Makefile has the target. A new command is a new
   target, added in the same change. `tests/repo/agents_md_make_test.go`
   fails otherwise.
10. **Tests sit by what they test.** A package's tests are in its folder, and
    the checks of this repository's own rules are in `tests/repo` or, beside
    what they check, in a file named `gate_test.go`, `gates_test.go`,
    `*_gate_test.go` or `*_gates_test.go`. The only Go file at the repository
    root is `main.go`, the node program: `tests/repo` fails otherwise.
