# The commands AGENTS.md names.

# Every package of every module in the workspace. A relative ./... stops at the
# module it starts in; the module path pattern reaches every module go.work lists.
MODULE   := github.com/MemQL/Engine
ALL_PKGS := $(MODULE)/...

GO       ?= go
DB_IMAGE ?= memql-db:16-dev

.PHONY: build nodes test db-image proto-gen proto-gen-check sdk-gen sdk-gen-check

## Build every package of every module.
build:
	$(GO) build $(ALL_PKGS)

## Build the two node programs into bin/: the sign-in node and the API node.
nodes:
	$(GO) build -tags identity -o bin/memql-identity .
	$(GO) build -tags bff -o bin/memql-bff .

## Run every test of every module against a database.
test:
	GO=$(GO) MEMQL_TEST_DB_IMAGE=$(DB_IMAGE) bash scripts/test.sh $(ALL_PKGS)

## Build the database image, once its checks pass.
db-image:
	docker build --target verified deploy/db-image
	docker build --tag $(DB_IMAGE) deploy/db-image

.PHONY: images publish-images

## Build an installable image of each bare node and the verified database.
images:
	@GO="$(GO)" bash scripts/engine-images.sh build

## Push the built images and write the verified digest references.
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

## Start a private development instance on this machine.
local-up:
	@GO="$(GO)" DB_IMAGE="$(DB_IMAGE)" bash scripts/local-instance.sh up

## Remove the development cluster owned by this state directory.
local-down:
	@bash scripts/local-instance.sh down

## Prove the owner claim and SDK query on a fresh local installation.
test-local:
	@GO="$(GO)" DB_IMAGE="$(DB_IMAGE)" bash scripts/test-local.sh
