#!/usr/bin/env bash
set -euo pipefail
umask 077

# Build the new cluster beside the durable directory. A failed first start
# cannot leave a partial database that the next start treats as initialized.
root=/var/lib/memql/postgres
data="$root/data"
if [[ ! -f "$data/PG_VERSION" ]]; then
    incoming="$root/initializing"
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    if [[ -e "$data" ]]; then
        echo 'Existing database directory is missing PG_VERSION' >&2
        exit 1
    fi
    mkdir -p "$root"
    rm -rf "$incoming"
    mkdir -m 700 "$incoming"
    printf '%s\n' "${POSTGRES_PASSWORD:?database password required}" > "$scratch/password"
    initdb -D "$incoming" -U memql --pwfile="$scratch/password" --auth-local=trust --auth-host=scram-sha-256 \
        --encoding=UTF8 --locale=C -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off \
        -c 'listen_addresses=*' -c unix_socket_directories=/tmp
    rm -f "$scratch/password"
    printf '%s\n' 'host all all all scram-sha-256' >> "$incoming/pg_hba.conf"
    # This temporary server accepts only local socket connections.
    pg_ctl -D "$incoming" -l "$scratch/init.log" -w -o "-c listen_addresses='' -c unix_socket_directories=$scratch" start
    if ! createdb -h "$scratch" -U memql memql; then
        pg_ctl -D "$incoming" -m immediate -w stop
        exit 1
    fi
    pg_ctl -D "$incoming" -m fast -w stop
    mv "$incoming" "$data"
    rm -rf "$scratch"
    trap - EXIT
fi
unset POSTGRES_PASSWORD
exec postgres -D "$data"
