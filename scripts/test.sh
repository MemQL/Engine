#!/usr/bin/env bash
# Runs every test of every workspace module against a database. A database test
# never skips here: MEMQL_REQUIRE_DB=1 makes a missing database fail the run.
#
# MEMQL_DATABASE_DSN names the database. Unset, a throwaway database is started
# from the database image (MEMQL_TEST_DB_IMAGE, built by `make db-image`) on a
# free local port, and removed when the run ends.
#
# Usage: scripts/test.sh [go test flags] <package pattern>...
set -euo pipefail

readonly IMAGE="${MEMQL_TEST_DB_IMAGE:-memql-db:16-dev}"

# The throwaway server: what these settings give up is only what a crash would
# lose, never what a query sees. UTF-8 with the C locale, as a production
# cluster is initialised; the driver refuses any other encoding.
readonly INIT='set -eu
printf "%s\n" memql_dev > /tmp/pw
initdb -D /tmp/data -U memql --pwfile=/tmp/pw --auth-local=trust --auth-host=scram-sha-256 \
    --encoding=UTF8 --locale=C \
    -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=100 \
    -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off \
    -c "listen_addresses=*" >/tmp/initdb.log
echo "host all all all scram-sha-256" >> /tmp/data/pg_hba.conf
echo "CREATE DATABASE memql;" | postgres --single -D /tmp/data postgres >/dev/null
exec postgres -D /tmp/data'

function fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

function start_database() {
    docker image inspect "$IMAGE" >/dev/null 2>&1 \
        || fail "the database image ${IMAGE} is not on this machine: build it with 'make db-image'"
    local name="engine-test-db-$$" i port
    docker run -d --rm --name "$name" -p 127.0.0.1::5432 --entrypoint bash "$IMAGE" -c "$INIT" >/dev/null \
        || fail "could not start a database from ${IMAGE}"
    trap "docker rm -f '$name' >/dev/null 2>&1 || true" EXIT
    for i in $(seq 1 60); do
        if docker exec "$name" pg_isready -q -h 127.0.0.1 -p 5432 -U memql -d memql; then
            port="$(docker port "$name" 5432/tcp | head -n 1)"
            export MEMQL_DATABASE_DSN="postgres://memql:memql_dev@127.0.0.1:${port##*:}/memql?sslmode=disable"
            printf 'Test database: %s on 127.0.0.1:%s, removed at the end\n' "$name" "${port##*:}" >&2
            return 0
        fi
        sleep 1
    done
    docker logs "$name" >&2 || true
    fail "the database from ${IMAGE} did not start within 60 seconds"
}

function main() {
    [[ "$#" -gt 0 ]] || fail "usage: scripts/test.sh [go test flags] <package pattern>..."
    if [[ -z "${MEMQL_DATABASE_DSN:-}" ]]; then
        start_database
    fi
    export MEMQL_REQUIRE_DB=1
    # -count=1: a cached pass must not hide a database that has gone.
    # -timeout=40m: app starts whole nodes and asks each of them everything as everybody, which
    # takes a quarter of an hour, and more on a busy machine. Go's own limit is ten minutes.
    "${GO:-go}" test -count=1 -timeout=40m "$@"
}

main "$@"
