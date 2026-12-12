#!/usr/bin/env bash
# A fresh, uniquely named instance for the external owner-claim proof.
set -euo pipefail
umask 077
scratch=$(mktemp -d)
export LOCAL_INSTANCE="memql-test-$(openssl rand -hex 5)"
export LOCAL_STATE="$scratch/state" LOCAL_NAMESPACE=memql
export LOCAL_DATABASE_MODE=dedicated LOCAL_DOMAIN=example.test LOCAL_IDENTITY_ORIGIN=https://identity.test
pids=()
cleanup() {
    local status=$? pid
    trap - EXIT
    for pid in "${pids[@]:-}"; do [[ -z $pid ]] || kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]:-}"; do [[ -z $pid ]] || wait "$pid" 2>/dev/null || true; done
    if [[ -e $LOCAL_STATE/owner ]] && ! bash scripts/local-instance.sh down; then
        printf 'Cleanup needs the retained state in %s\n' "$LOCAL_STATE" >&2
        exit 1
    fi
    rm -rf "$scratch"
    exit "$status"
}
trap cleanup EXIT
bash scripts/local-instance.sh up
forward() {
    local service=$1 port=$2 log="$scratch/$1.log" i bound
    kubectl --kubeconfig "$LOCAL_STATE/kubeconfig" --context "k3d-$LOCAL_INSTANCE" -n "$LOCAL_NAMESPACE" \
        port-forward --address=127.0.0.1 "service/$service" ":$port" >"$log" 2>&1 &
    pids+=("$!")
    for i in {1..100}; do
        bound=$(sed -nE 's/^Forwarding from (127\.0\.0\.1:[0-9]+) -> .*/\1/p' "$log" | head -1)
        if [[ -n $bound ]]; then FORWARDED=$bound; return; fi
        kill -0 "$!" 2>/dev/null || break
        sleep 0.2
    done
    printf 'Could not forward service %s\n' "$service" >&2
    return 1
}
forward identity 8080
export E7_IDENTITY_HTTP=$FORWARDED
forward api 50051
export E7_API_STREAM=$FORWARDED
"${GO:-go}" test -tags=e7 -count=1 -v -run '^TestInstalledInstanceOwner$' ./app
