# The commands AGENTS.md names.

# Every package of every module in the workspace. A relative ./... stops at the
# module it starts in; the module path pattern reaches every module go.work lists.
MODULE   := github.com/MemQL/Engine
ALL_PKGS := $(MODULE)/...

GO       ?= go
DB_IMAGE ?= memql-db:16-dev

.PHONY: build test db-image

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
