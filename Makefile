# The commands AGENTS.md names.

# Every package of every module in the workspace. A relative ./... stops at the
# module it starts in; the module path pattern reaches every module go.work lists.
MODULE   := github.com/MemQL/Engine
ALL_PKGS := $(MODULE)/...

GO       ?= go
DB_IMAGE ?= memql-db:16-dev

.PHONY: build test db-image proto-gen proto-gen-check

## Build every package of every module.
build:
	$(GO) build $(ALL_PKGS)

## Run every test of every module against a database.
test:
	GO=$(GO) MEMQL_TEST_DB_IMAGE=$(DB_IMAGE) bash scripts/test.sh $(ALL_PKGS)

## Build the database image, once its checks pass.
db-image:
	docker build --target verified deploy/db-image
	docker build --tag $(DB_IMAGE) deploy/db-image

## Regenerate the Go bindings of the proto sources, with the pinned tools.
## PROTO_GEN_ONLY=<proto dir> narrows the run to one directory.
proto-gen:
	@bash scripts/proto-gen.sh $(if $(PROTO_GEN_ONLY),--only=$(PROTO_GEN_ONLY),)

## Regenerate, compare with the committed bindings, and fail on drift.
proto-gen-check:
	@bash scripts/proto-gen.sh --check
