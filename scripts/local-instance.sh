#!/usr/bin/env bash
# Bring up or remove one explicitly owned single-node development cluster.
set -euo pipefail
umask 077
# A cd looks there first, and this script builds the source it stands in.
unset CDPATH
fail() { printf '%s\n' "$*" >&2; exit 1; }

action=${1:-}
case "$action" in up|down) ;; *) fail "expected up or down" ;; esac
name=${LOCAL_INSTANCE:-memql-local}
namespace=${LOCAL_NAMESPACE:-memql}
label='io.memql.local.install'
[[ $name =~ ^[a-z][a-z0-9-]{0,28}[a-z0-9]$ ]] || fail "invalid instance name"
[[ $namespace =~ ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || fail "invalid namespace"
state=${LOCAL_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/memql/$name}
[[ $state = /* && $state != / ]] || fail "use an absolute private state directory"
if [[ $action == down && ! -s $state/owner ]]; then fail "cannot verify cluster ownership"; fi
mkdir -p "$state"
[[ ! -L $state && -O $state ]] || fail "use a private state directory owned by this user"
mkdir "$state/.lock" || fail "another operation holds the state directory lock"
tmp=$(mktemp -d)
cleanup() { rm -rf "$tmp"; rmdir "$state/.lock"; }
trap cleanup EXIT

# A recorded random owner is also attached to the server container. A cluster
# with a matching display name is never enough to authorize use or deletion.
server="k3d-$name-server-0"
owner=$(cat "$state/owner" 2>/dev/null || true)
if owner_label=$(docker inspect --format '{{index .Config.Labels "io.memql.local.install"}}' "$server" 2>/dev/null); then
    [[ -n $owner && $owner_label == "$owner" ]] || fail "cannot verify cluster ownership"
    exists=true
else
    docker info >/dev/null || fail "Docker is unavailable"
    exists=false
fi
if [[ -f $state/name ]]; then
    [[ $(cat "$state/name") == "$name" ]] || fail "state directory belongs to a different instance"
fi
export KUBECONFIG="$state/kubeconfig"
if [[ $action == down ]]; then
    [[ -s $state/name && -n $owner ]] || fail "cannot verify cluster ownership"
    if [[ $exists == true ]]; then k3d cluster delete "$name"; fi
    if [[ -f $state/profile && $(cat "$state/profile") == shared ]]; then
        rm -f "$state/kubeconfig"
        printf 'Shared database and instance keys retained in %s.\n' "$state"
        exit 0
    fi
    rm -f "$state/owner" "$state/name" "$state/kubeconfig" "$state/config.env" "$state/node.env" "$state/identity.env" "$state/profile" "$state/image-pins.json"
    exit 0
fi

root=$(cd "$(dirname "$0")/.." && pwd)
profile=${LOCAL_DATABASE_MODE:-dedicated}
case "$profile" in dedicated|shared) ;; *) fail "LOCAL_DATABASE_MODE must be dedicated or shared" ;; esac
domain=${LOCAL_DOMAIN:-memql.localhost}
origin=${LOCAL_IDENTITY_ORIGIN:-https://identity.$domain}
[[ $domain =~ ^[a-z0-9.-]+$ && $origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || fail "invalid instance domain or identity origin"
if [[ -s $state/profile && $(cat "$state/profile") != "$profile" ]]; then fail "database mode differs from the existing instance"; fi
if [[ ! -f $state/node.env && $profile == shared ]]; then
    [[ -n ${LOCAL_DATABASE_DSN:-} && $LOCAL_DATABASE_DSN != *$'\n'* && $LOCAL_DATABASE_DSN != *$'\r'* ]] || fail "supply this instance's provisioned database in LOCAL_DATABASE_DSN"
fi
pins=${LOCAL_IMAGE_PINS:-}
if [[ -z $pins && -f $state/image-pins.json ]]; then pins=$state/image-pins.json; fi
if [[ -n $pins ]]; then
    # Validate one immutable reference per role before changing instance state.
    # Keep the snapshot used for this run even if the caller edits its file.
    jq -ecs '
        if length == 1 then .[0] else null end |
        select(type == "object" and keys == ["api","database","identity"]) |
        select(all(.[]; type == "string" and test(
            "^((localhost|[a-z0-9-]+(\\.[a-z0-9-]+)+)(:[0-9]+)?|[a-z0-9-]+:[0-9]+)/([a-z0-9]+([._-][a-z0-9]+)*/)*[a-z0-9]+([._-][a-z0-9]+)*@sha256:[0-9a-f]{64}\\z"
        )))' "$pins" > "$tmp/pins.json" || fail "invalid image pins"
fi
registry_args=()
if [[ -n ${LOCAL_REGISTRY_CONFIG:-} ]]; then
    [[ -f $LOCAL_REGISTRY_CONFIG && -r $LOCAL_REGISTRY_CONFIG ]] || fail "cannot read local registry configuration"
    registry_args+=(--registry-config "$LOCAL_REGISTRY_CONFIG")
fi
if [[ -n ${LOCAL_REGISTRY_NETWORK:-} ]]; then
    registry_args+=(--network "$LOCAL_REGISTRY_NETWORK")
fi
if [[ -z $pins ]]; then
    # The node is built from this source. Published images were checked before.
    # Through a path: a function of the calling shell can have the name bash.
    /usr/bin/env bash -p "$root/scripts/check-rules.sh"
fi
if [[ -z $owner ]]; then
    owner=$(openssl rand -hex 16)
    printf '%s\n' "$owner" > "$state/owner"
fi
printf '%s\n' "$name" > "$state/name"
printf '%s\n' "$profile" > "$state/profile"
if [[ ! -f $state/node.env ]]; then
    if [[ $profile == dedicated ]]; then
        password=$(openssl rand -hex 32)
        printf 'POSTGRES_PASSWORD=%s\nMEMQL_DATABASE_DSN=postgres://memql:%s@postgres:5432/memql?sslmode=disable\n' "$password" "$password" > "$tmp/node.env"
    else
        printf 'MEMQL_DATABASE_DSN=%s\n' "$LOCAL_DATABASE_DSN" > "$tmp/node.env"
    fi
    printf 'MEMQL_MASTER_KEY=%s\nMEMQL_NODE_BOOTSTRAP_TOKEN=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" >> "$tmp/node.env"
    mv "$tmp/node.env" "$state/node.env"
fi
if [[ ! -f $state/identity.env ]]; then
    printf 'MEMQL_IDENTITY_SIGNING_KEY_B64=%s\n' "$(openssl rand -base64 32)" > "$tmp/identity.env"
    mv "$tmp/identity.env" "$state/identity.env"
fi
cat > "$state/config.env" <<CONFIG
MEMQL_SERVICE_NAME=memql
MEMQL_DOMAIN=$domain
MEMQL_DEPLOY_PROVIDER=docker-local
MEMQL_IDENTITY_ENABLED=true
MEMQL_IDENTITY_BASE_URL=$origin
MEMQL_IDENTITY_VERIFIER_BASE_URL=http://identity:8080
MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER=$origin
MEMQL_IDENTITY_VERIFIER_AUDIENCE=memql
MEMQL_IDENTITY_ALLOW_INSECURE_BOOTSTRAP=1
MEMQL_IDENTITY_BOOTSTRAP_DOMAIN=test
MEMQL_IDENTITY_BRAND_NAME=Local instance
MEMQL_IDENTITY_REGISTERED_CLIENTS=[{"clientId":"example-client","redirectURIs":["http://127.0.0.1:7421/callback"]}]
CONFIG
if [[ $exists == false ]]; then
    k3d cluster create "$name" --servers 1 --agents 0 --no-lb --api-port 127.0.0.1:0 \
        --image "${LOCAL_K3S_IMAGE:-rancher/k3s:v1.36.4-k3s1}" \
        --k3s-arg '--disable=traefik,servicelb,metrics-server@server:0' \
        --runtime-label "$label=$owner@server:0" --kubeconfig-update-default=false --kubeconfig-switch-context=false \
        ${registry_args[@]+"${registry_args[@]}"} --wait --timeout 4m
fi
k3d kubeconfig get "$name" > "$tmp/config"
# Docker assigns the exposed port atomically. k3d can leave the requested
# port (zero) in the generated connection info; use the actual loopback bind.
binding=$(docker port "$server" 6443/tcp)
[[ $binding =~ ^127\.0\.0\.1:[1-9][0-9]*$ ]] || fail "unexpected cluster API binding"
kubectl --kubeconfig "$tmp/config" config set-cluster "k3d-$name" --server="https://$binding" >/dev/null
mv "$tmp/config" "$KUBECONFIG"
k() { kubectl --kubeconfig "$KUBECONFIG" --context "k3d-$name" --namespace "$namespace" "$@"; }
k create namespace "$namespace" --dry-run=client -o yaml | k apply -f -
# Keep secret values out of argv, terminal output and resource annotations.
k create secret generic instance-secrets --from-env-file="$state/node.env" --dry-run=client -o yaml | k apply --server-side --field-manager=memql-local -f -
k create secret generic identity-signing --from-env-file="$state/identity.env" --dry-run=client -o yaml | k apply --server-side --field-manager=memql-local -f -
k create configmap instance-config --from-env-file="$state/config.env" --dry-run=client -o yaml | k apply -f -

cp -R "$root/deploy/instance" "$tmp/instance"
chmod -R u+w "$tmp/instance"
if [[ -n $pins ]]; then
    # Both deployments use the same development image name in the base.
    # Patch each named container so their individual release pins survive.
    patch_image() {
        local kind=$1 name=$2 container=$3 role=$4 image
        image=$(jq -r --arg role "$role" '.[$role]' "$tmp/pins.json")
        cat <<PATCH
- patch: |-
    apiVersion: apps/v1
    kind: $kind
    metadata:
      name: $name
    spec:
      template:
        spec:
          containers:
          - name: $container
            image: $image
            imagePullPolicy: Always
PATCH
    }
    {
        printf '%s\n' 'apiVersion: kustomize.config.k8s.io/v1beta1' 'kind: Kustomization' "resources: [instance/$profile]" 'patches:'
        patch_image Deployment identity node identity
        patch_image Deployment api node api
        if [[ $profile == dedicated ]]; then patch_image StatefulSet postgres postgres database; fi
    } > "$tmp/kustomization.yaml"
else
    db_image=${DB_IMAGE:-memql-db:16-dev}
    if [[ $profile == dedicated ]]; then
        docker image inspect "$db_image" >/dev/null || fail "build the local Postgres image with make db-image"
        docker save "$db_image" | docker exec -i "$server" ctr -n k8s.io images import - >/dev/null
    fi
    arch=$(k get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')
    case "$arch" in amd64|arm64) ;; *) fail "unsupported local node architecture" ;; esac
    mkdir "$tmp/image"
    # Built with the workspace and the flags of go that the rules were checked
    # with.
    flags=$(bash -p "$root/scripts/go-flags.sh")
    (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK="$root/go.work" GOFLAGS="$flags" \
        "${GO:-go}" build -trimpath -o "$tmp/image/node" .)
    # The local image uses a non-root binary and standard CA roots. Release images
    # are built separately. Each imported image has its own content-addressed tag.
    cat > "$tmp/image/Dockerfile" <<'DOCKER'
FROM alpine:3.22
COPY --chmod=0555 node /usr/local/bin/memql-node
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/memql-node"]
DOCKER
    digest=$(shasum -a 256 "$tmp/image/node" | cut -c1-16)
    node_image="memql-local-node:$name-$owner-$digest"
    docker build --quiet --platform "linux/$arch" -t "$node_image" "$tmp/image" >/dev/null
    docker save "$node_image" | docker exec -i "$server" ctr -n k8s.io images import - >/dev/null
    docker image rm "$node_image" >/dev/null

    cat > "$tmp/kustomization.yaml" <<KUSTOMIZE
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [instance/$profile]
images:
- name: memql-local-node
  newTag: ${node_image##*:}
KUSTOMIZE
    if [[ $profile == dedicated && $db_image != memql-db:16-dev ]]; then
        [[ $db_image =~ ^[A-Za-z0-9./:_-]+:[A-Za-z0-9._-]+$ ]] || fail "DB_IMAGE must name a tagged local image"
        printf '%s\n' '- name: memql-db' "  newName: ${db_image%:*}" "  newTag: ${db_image##*:}" >> "$tmp/kustomization.yaml"
    fi
fi
k apply -k "$tmp"
k rollout status deployment/identity --timeout=4m
k rollout status deployment/api --timeout=4m
if [[ -n $pins ]]; then
    # Rename on the state filesystem so a subsequent up sees a complete set.
    cp "$tmp/pins.json" "$state/.image-pins.new"
    mv "$state/.image-pins.new" "$state/image-pins.json"
fi
printf 'Instance %s is ready. Kubeconfig %s, namespace %s.\n' "$name" "$KUBECONFIG" "$namespace"
