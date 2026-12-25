# The commands AGENTS.md names.

# Every package of every module in the workspace. A relative ./... stops at the
# module it starts in; the module path pattern reaches every module go.work lists.
MODULE   := github.com/MemQL/Engine
ALL_PKGS := $(MODULE)/...

GO       ?= go
DB_IMAGE ?= memql-db:16-dev

# Recipes run without the options and functions of the shell make is called from:
# with one of those a failing script can count as a success.
SHELL := /usr/bin/env bash -p

.PHONY: build check-rules nodes test db-image proto-gen proto-gen-check sdk-gen sdk-gen-check

## Compile every package of every module. No program is kept.
build:
	$(GO) build $(ALL_PKGS)

## Check this repository's rules: every test in tests/repo and in a file named
## gate_test.go, gates_test.go, *_gate_test.go or *_gates_test.go. No program is
## built before they have passed.
# bash -p takes no options, functions or start-up file from the calling shell.
check-rules:
	@GO="$(GO)" bash -p scripts/check-rules.sh

## Check the rules, then build the two node programs into bin/: the sign-in node
## and the API node.
# One command: make can be told to ignore a failure or to take a target as made.
# The builds have the workspace and the flags of go that the checks have. Of the
# caller's that is how much runs at once: another workspace or flag can put into a
# program what nobody checked.
nodes:
	GO="$(GO)" bash -p scripts/check-rules.sh && \
	GOFLAGS="$$(bash -p scripts/go-flags.sh)" && export GOWORK="$$PWD/go.work" GOFLAGS && \
	$(GO) build -tags identity -o bin/memql-identity . && \
	$(GO) build -tags bff -o bin/memql-bff .

## Run every test of every module against a database.
test:
	GO=$(GO) MEMQL_TEST_DB_IMAGE=$(DB_IMAGE) bash scripts/test.sh $(ALL_PKGS)

## Build the database image, once its checks pass.
db-image:
	docker build --target verified deploy/db-image
	docker build --tag $(DB_IMAGE) deploy/db-image

.PHONY: images publish-images

## Run every test on the current commit, then build from it an installable image
## of each bare node and the verified database.
images:
	@GO="$(GO)" bash scripts/engine-images.sh build

## Push the built images and write the verified digest references. An image that
## does not carry the commit its tests passed at is refused.
publish-images:
	@bash scripts/engine-images.sh publish

## Regenerate the Go bindings of the proto sources, with the pinned tools.
## PROTO_GEN_ONLY=<proto dir> narrows the run to one directory.
proto-gen:
	@bash scripts/proto-gen.sh $(if $(PROTO_GEN_ONLY),--only=$(PROTO_GEN_ONLY),)

## Regenerate, compare with the committed bindings, and fail on drift.
proto-gen-check:
	@bash scripts/proto-gen.sh --check

## Regenerate the Go SDK's typed client from the engine's DSL.
sdk-gen:
	$(GO) run ./scripts/sdk-gen --dsl=dsl --out=sdk/go/client

## Regenerate, compare with the committed client, and fail on drift.
sdk-gen-check:
	$(GO) run ./scripts/sdk-gen --check --dsl=dsl --out=sdk/go/client

.PHONY: local-up local-down test-local

## Check the rules, then start a private development instance on this machine.
local-up:
	@GO="$(GO)" DB_IMAGE="$(DB_IMAGE)" bash scripts/local-instance.sh up

## Remove the development cluster owned by this state directory.
local-down:
	@bash scripts/local-instance.sh down

.PHONY: local-key-new local-key-swap local-key-drop local-key-fetch

## Replace the master key of the local instance (component/masterkey/MASTER_KEY.md):
## give every node a new key, which comes first once each of them opens with both.
local-key-new:
	@bash scripts/local-instance.sh key-new

## The way back before the old key is gone: let the two keys change places.
local-key-swap:
	@bash scripts/local-instance.sh key-swap

## Take the second key away once it opens nothing. KEY=<mark> names it.
local-key-drop:
	@bash scripts/local-instance.sh key-drop

## Bring the keys that the local instance uses into its state directory, when that is
## from another day or has lost its node.env.
local-key-fetch:
	@bash scripts/local-instance.sh key-fetch

## Prove the owner claim and SDK query on a fresh local installation.
test-local:
	@GO="$(GO)" DB_IMAGE="$(DB_IMAGE)" bash scripts/test-local.sh
