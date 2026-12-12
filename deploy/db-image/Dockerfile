# syntax=docker/dockerfile:1
#
# The database image of the engine: PostgreSQL 16, TimescaleDB Community and
# pgvector, as a CloudNativePG operand image. Every environment runs it, and
# the tests run against it (scripts/test.sh).
#
#   PostgreSQL    16       CloudNativePG `standard` base, which ships pgvector
#   TimescaleDB   2.29.1   Community build, current
#   TimescaleDB   2.28.3   Community build, previous minor
#
# Community and not the Apache build: the schema needs continuous aggregates,
# compression and retention policies.
#
# Two TimescaleDB libraries: an upgrade restarts every instance onto the new
# image while the catalog still names the old version, so the previous
# versioned library must stay on disk until ALTER EXTENSION ... UPDATE runs.
# Move the version here first; move the clusters' extension version once their
# instances have restarted.
#
# A tag begins with the PostgreSQL major (16-dev, 16.15-timescaledb-2.29.1):
# CloudNativePG reads the major from it and refuses a tag it cannot parse.

ARG CNPG_BASE=ghcr.io/cloudnative-pg/postgresql:16.15-standard-bookworm@sha256:4f151a9907fd7e8e487e4dc28c53e84b3bced2bd77a1590c0daaf237bd9bc4d9

# The signing key of the Timescale repository, fetched in its own stage so the
# final image never gains curl and gnupg.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS gpgkey
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg; \
    curl -fsSL https://packagecloud.io/timescale/timescaledb/gpgkey \
        | gpg --dearmor -o /timescaledb.gpg; \
    test -s /timescaledb.gpg

FROM ${CNPG_BASE} AS operand
ARG PG_MAJOR=16
ARG TIMESCALEDB_VERSION=2.29.1
ARG TIMESCALEDB_PREVIOUS_VERSION=2.28.3
COPY --from=gpgkey /timescaledb.gpg /usr/share/keyrings/timescaledb.gpg
USER root
RUN set -eux; \
    codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"; \
    echo "deb [signed-by=/usr/share/keyrings/timescaledb.gpg] https://packagecloud.io/timescale/timescaledb/debian/ ${codename} main" \
        > /etc/apt/sources.list.d/timescaledb.list; \
    apt-get update; \
    \
    pkg="timescaledb-2-postgresql-${PG_MAJOR}"; \
    loader="timescaledb-2-loader-postgresql-${PG_MAJOR}"; \
    resolve() { apt-cache madison "$1" | awk -v p="$2~" 'index($3, p) == 1 { print $3; exit }'; }; \
    cur="$(resolve "$pkg" "${TIMESCALEDB_VERSION}")"; \
    prev="$(resolve "$pkg" "${TIMESCALEDB_PREVIOUS_VERSION}")"; \
    loaderVersion="$(resolve "$loader" "${TIMESCALEDB_VERSION}")"; \
    if [ -z "$cur" ]; then echo "ERROR: TimescaleDB ${TIMESCALEDB_VERSION} not available for ${codename}/pg${PG_MAJOR}" >&2; exit 1; fi; \
    if [ -z "$prev" ]; then echo "ERROR: TimescaleDB ${TIMESCALEDB_PREVIOUS_VERSION} not available for ${codename}/pg${PG_MAJOR}" >&2; exit 1; fi; \
    if [ -z "$loaderVersion" ]; then echo "ERROR: TimescaleDB loader ${TIMESCALEDB_VERSION} not available for ${codename}/pg${PG_MAJOR}" >&2; exit 1; fi; \
    echo "INFO:  current=${cur} previous=${prev} loader=${loaderVersion}"; \
    \
    apt-get install -y --no-install-recommends "${pkg}=${prev}" "${loader}=${loaderVersion}"; \
    cp "/usr/lib/postgresql/${PG_MAJOR}/lib/timescaledb-${TIMESCALEDB_PREVIOUS_VERSION}.so" /tmp/timescaledb-previous.so; \
    \
    apt-get install -y --no-install-recommends "${pkg}=${cur}" "${loader}=${loaderVersion}"; \
    mv /tmp/timescaledb-previous.so "/usr/lib/postgresql/${PG_MAJOR}/lib/timescaledb-${TIMESCALEDB_PREVIOUS_VERSION}.so"; \
    \
    test -f "/usr/lib/postgresql/${PG_MAJOR}/lib/timescaledb.so"; \
    test -f "/usr/lib/postgresql/${PG_MAJOR}/lib/timescaledb-${TIMESCALEDB_VERSION}.so"; \
    test -f "/usr/lib/postgresql/${PG_MAJOR}/lib/timescaledb-${TIMESCALEDB_PREVIOUS_VERSION}.so"; \
    test "$(awk -F"'" '/^default_version[[:space:]]*=/{print $2}' "/usr/share/postgresql/${PG_MAJOR}/extension/timescaledb.control")" = "${TIMESCALEDB_VERSION}"; \
    test -f "/usr/share/postgresql/${PG_MAJOR}/extension/vector.control"; \
    \
    rm -rf /var/lib/apt/lists/*
# CloudNativePG operand images run as uid 26 (postgres).
USER 26
LABEL org.opencontainers.image.title="memql-db" \
      org.opencontainers.image.description="PostgreSQL 16 + TimescaleDB Community + pgvector operand image for CloudNativePG" \
      org.opencontainers.image.source="https://github.com/MemQL/Engine" \
      io.memql.postgres.major="16" \
      io.memql.timescaledb.version="2.29.1" \
      io.memql.timescaledb.previous="2.28.3"

# `make db-image` builds this stage first: it runs the checks of
# smoke-in-container.sh against the image and leaves nothing of them in a layer.
# An archive extracted under umask 077 makes the script unreadable to UID 26.
# Set permissions only on the disposable copy mounted by the check.
FROM scratch AS smoke
COPY --chmod=0444 smoke-in-container.sh /memql-db-smoke.sh

FROM operand AS verified
RUN --mount=type=bind,from=smoke,source=/memql-db-smoke.sh,target=/memql-db-smoke.sh,readonly \
    --mount=type=tmpfs,target=/tmp \
    bash /memql-db-smoke.sh "${PG_MAJOR}" "${TIMESCALEDB_VERSION}" "${TIMESCALEDB_PREVIOUS_VERSION}"

FROM operand AS runtime
