# Source this file from the image target of a repository that builds MemQL nodes.
# The repository needs a make test: no program is built before it has passed on
# the commit, and no image is published that does not say so.
set -euo pipefail

# Set for every shell, these lead a cd to another checkout, have a script end
# early as if it had succeeded, or put a function in the place of a tool. They
# stay out of this recipe and of the tests it runs.
set +o posix
export -n SHELLOPTS
unset BASH_ENV CDPATH
image_functions=$(declare -Fx)
unset -f ${image_functions//declare -fx /}

image_recipe_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

image_error() { echo "images: $*" >&2; exit 1; }

# Unpacks the commit into a new folder, without anything that is not committed,
# and names the workspace its go commands run in.
image_extract() {
    mkdir "$1"
    git -C "$image_repo_root" archive "$image_revision" | tar -x -C "$1"
    image_go_work=off
    if [[ -f "$1/go.work" ]]; then image_go_work="$1/go.work"; fi
}

# Removes a folder of this recipe. Tests can leave folders in it that cannot be
# written, as Go does with the modules it downloads, or not even read. A file is
# left as it is: it can be linked from elsewhere.
image_remove() {
    find "$1" -type d ! -perm -700 -exec chmod u+rwx {} \; 2>/dev/null || true
    rm -rf "$1"
}

# Runs the repository's own `make test` on the commit, in a copy that is not the
# one built: what the tests leave behind gets into no image. The flags and the
# Makefiles of the make that called this recipe do not reach them, nor does any
# setting of a node: one starts it on a broken tree, one names the database that
# the tests would run on, and some are keys. What a repository's tests need of
# them, its make test sets.
image_test_commit() {
    local tested="$image_tmp/source.tested"
    image_extract "$tested"
    (
        cd "$tested" || exit 1
        unset MAKEFLAGS GNUMAKEFLAGS MAKEFILES
        for name in "${!MEMQL_@}"; do unset "$name"; done
        export GOWORK="$image_go_work" GOFLAGS="$image_go_flags"
        # make test can succeed where a repository has none. By a rule of its own
        # make turns a script test.sh into a program test: -r leaves that out. It
        # takes a folder test, or an empty target, as made: -q tells. A rule for
        # every name does for test what it does for the name of the commit.
        local own any
        if ! own=$(make -rsn test) || make -rq test >/dev/null 2>&1 ||
            { any=$(make -rsn "$image_revision" 2>/dev/null) && [[ "$own" == "${any//$image_revision/test}" ]]; }; then
            image_error "no make test at $image_revision: a repository's tests pass before its images are built"
        fi
        make test || image_error "make test failed at $image_revision: no image is built from it"
    ) || exit 1
    image_remove "$tested"
    image_tested=$image_revision
}

image_release_init() {
    image_project=$1
    image_mode=$2
    [[ "$image_project" =~ ^[A-Za-z][A-Za-z0-9-]*$ ]] || image_error "invalid image project"
    case "$image_mode" in build|publish) ;; *) image_error "expected build or publish" ;; esac
    image_registry=${IMAGE_REGISTRY:?set IMAGE_REGISTRY to the registry host and optional namespace}
    local host=${image_registry%%/*}
    [[ "$host" == localhost || "$host" == *[.:]* ]] || image_error "use a fully qualified registry"
    [[ "$image_registry" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)*$ ]] || image_error "invalid registry or namespace"
    image_promote=false
    case "${host%%:*}" in
        localhost|127.0.0.1) ;;
        *)
            [[ "$image_mode" == publish ]] || image_error "build candidates with a loopback IMAGE_REGISTRY"
            [[ -r "${IMAGE_VERIFICATION:-}" ]] || image_error "supply the fresh-cluster receipt in IMAGE_VERIFICATION"
            image_promote=true
            ;;
    esac
    image_platform=${IMAGE_PLATFORM:-}
    if [[ -z "$image_platform" ]]; then
        case "$(docker info --format '{{.Architecture}}')" in
            arm64|aarch64) image_platform=linux/arm64 ;;
            amd64|x86_64) image_platform=linux/amd64 ;;
            *) image_error "set IMAGE_PLATFORM to linux/arm64 or linux/amd64" ;;
        esac
    fi
    case "$image_platform" in linux/arm64|linux/amd64) ;; *) image_error "unsupported platform: $image_platform" ;; esac
    image_arch=${image_platform#linux/}
    image_slug=$(printf '%s' "$image_project" | tr '[:upper:]' '[:lower:]')
    image_repo_root=$(git rev-parse --show-toplevel)
    image_revision=$(git -C "$image_repo_root" rev-parse HEAD)
    image_tmp=$(mktemp -d)
    image_source="$image_tmp/source"
    image_pins_tmp=""
    trap 'image_remove "$image_tmp"; if [[ -n "$image_pins_tmp" ]]; then rm -f "$image_pins_tmp"; fi' EXIT

    image_tested=""
    if [[ "$image_mode" == build ]]; then
        # One set of flags for the go commands of the tests and of the build. Of
        # the caller's, only how much runs at once: others pick tests or tags, or
        # put another file in place of one that is committed.
        image_go_flags=$(bash -p "$image_recipe_root/scripts/go-flags.sh")
        image_test_commit
        image_extract "$image_source"
    else
        : "${IMAGE_PINS:?set IMAGE_PINS to the output JSON path}"
        if [[ "$image_promote" == true ]]; then
            [[ ! "$IMAGE_VERIFICATION" -ef "$IMAGE_PINS" ]] || image_error "IMAGE_PINS would overwrite the verification receipt"
            cp "$IMAGE_VERIFICATION" "$image_tmp/receipt.json"
            jq -e -f "$image_recipe_root/scripts/release-receipt.jq" "$image_tmp/receipt.json" >/dev/null \
                || image_error "incomplete or invalid fresh-cluster verification receipt"
        fi
        image_pins_tmp=$(mktemp "${IMAGE_PINS}.tmp.XXXXXX")
        image_pin_separator=""
        printf '{\n' > "$image_pins_tmp"
    fi
}

image_select() {
    image_role=$1
    [[ "$image_role" =~ ^[a-z][a-z0-9-]*$ ]] || image_error "invalid image role"
    image_repo="$image_registry/$image_slug-$image_role"
    image_stage="$image_repo:${2:-}$image_revision-$image_arch"
    image_labels=(--label "org.opencontainers.image.source=https://github.com/MemQL/$image_project"
                  --label "org.opencontainers.image.revision=$image_revision"
                  --label "io.memql.image.role=$image_role"
                  --label "io.memql.image.tested=$image_tested")
}

image_publish() {
    local id selected platform revision tested tag digest log pin actual
    id=$(docker image inspect --format '{{.Id}}' "$image_stage") \
        || image_error "$image_stage is not on this machine: run make images at this commit"
    [[ "$id" =~ ^sha256:[0-9a-f]{64}$ ]] || image_error "missing local image ID for $image_stage"
    platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$id")
    revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$id")
    [[ "$platform" == "$image_platform" && "$revision" == "$image_revision" ]] || image_error "local image differs from the selected platform or commit: $image_stage"
    tested=$(docker image inspect --format '{{index .Config.Labels "io.memql.image.tested"}}' "$id")
    [[ "$tested" == "$image_revision" ]] \
        || image_error "$image_stage does not say that the tests passed at its commit: run make images at this commit"

    selected=$(docker image inspect --platform "$image_platform" --format '{{.Id}}' "$id")
    tag="$image_stage-${id#sha256:}"
    docker tag "$id" "$tag"
    log="$image_tmp/$image_role.push"
    docker push --platform "$image_platform" "$tag" | tee "$log"
    digest=$(awk '$2 == "digest:" { print $3 }' "$log")
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || image_error "missing registry digest for $tag"
    pin="$image_repo@$digest"
    docker pull --platform "$image_platform" "$pin"
    actual=$(docker image inspect --platform "$image_platform" --format '{{.Id}}' "$pin")
    [[ "$actual" == "$selected" ]] || image_error "registry returned a different image for $pin"
    image_record "$pin"
}

image_record() {
    printf '%s  "%s": "%s"' "$image_pin_separator" "$image_role" "$1" >> "$image_pins_tmp"
    image_pin_separator=$',\n'
}

# Validate every expected role before sending the first manifest to the release registry.
image_prepare_promotion() {
    local pin labels
    pin=$(jq -er --arg project "$image_slug" --arg role "$image_role" \
        '.[$project][$role]' "$image_tmp/receipt.json")
    docker pull --platform "$image_platform" "$pin"
    labels=$(docker image inspect --platform "$image_platform" --format '{{json .Config.Labels}}' "$pin")
    jq -en --argjson labels "$labels" --arg revision "$image_revision" --arg role "$image_role" \
        --arg source "https://github.com/MemQL/$image_project" \
        '$labels["org.opencontainers.image.revision"] == $revision and
         $labels["org.opencontainers.image.source"] == $source and
         $labels["io.memql.image.role"] == $role' >/dev/null \
        || image_error "verified $image_role is from a different source, commit or role"
    jq -en --argjson labels "$labels" --arg revision "$image_revision" \
        '$labels["io.memql.image.tested"] == $revision' >/dev/null \
        || image_error "verified $image_role does not say that the tests passed at its commit: run make images at this commit and verify those images"
    printf '%s %s %s %s\n' "$image_role" "$image_repo" "$image_stage" "$pin" >> "$image_tmp/promotions"
}

image_promote_verified() {
    local repo stage src digest tag actual
    while read -r image_role repo stage src; do
        digest=${src##*@}
        tag="$stage-${digest#sha256:}"
        docker buildx imagetools create --prefer-index=false --tag "$tag" "$src"
        actual=$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')
        [[ "$actual" == "$digest" ]] || image_error "registry digest changed during promotion of $src"
        image_record "$repo@$digest"
    done < "$image_tmp/promotions"
}

image_publish_selected() {
    if [[ "$image_promote" == true ]]; then image_prepare_promotion; else image_publish; fi
}

release_node() {
    local role=$1 pkg=$2 tags=$3 node_type=$4 dockerfile context
    image_select "$role"
    if [[ "$image_mode" == publish ]]; then image_publish_selected; return; fi
    if [[ $# == 5 ]]; then
        dockerfile="$image_source/$5"
    elif [[ "$image_project" == Engine ]]; then
        dockerfile="$image_source/deploy/node-image/Dockerfile"
    else
        dockerfile="$image_recipe_root/deploy/node-image/Dockerfile"
    fi
    context="$image_tmp/$role"
    mkdir "$context"
    local args=(-trimpath -buildvcs=false)
    if [[ "$tags" != - ]]; then args+=(-tags "$tags"); fi
    local buildinfo=github.com/MemQL/Engine/core/buildinfo
    local stamps="-X $buildinfo.commit=$image_revision"
    local release
    release=$(git -C "$image_repo_root" tag --points-at "$image_revision" | awk '/^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.-]+)?$/ {print; exit}')
    if [[ -n "$release" ]]; then stamps+=" -X $buildinfo.release=$release"; fi
    (cd "$image_source" && GOWORK="$image_go_work" GOFLAGS="$image_go_flags" \
        GOOS=linux GOARCH="$image_arch" CGO_ENABLED=0 \
        "${GO:-go}" build "${args[@]}" -ldflags "$stamps" -o "$context/node" "$pkg")
    docker build --platform "$image_platform" "${image_labels[@]}" --build-arg "NODE_TYPE=$node_type" \
        --tag "$image_stage" -f "$dockerfile" "$context"
}

release_database() {
    image_select database 16-
    if [[ "$image_mode" == publish ]]; then image_publish_selected; return; fi
    local context="$image_source/deploy/db-image"
    docker build --platform "$image_platform" --target verified "$context"
    docker build --platform "$image_platform" --target runtime "${image_labels[@]}" --tag "$image_stage" "$context"
}

image_release_finish() {
    if [[ "$image_mode" == publish ]]; then
        if [[ "$image_promote" == true ]]; then image_promote_verified; fi
        printf '\n}\n' >> "$image_pins_tmp"
        mv "$image_pins_tmp" "$IMAGE_PINS"
        image_pins_tmp=""
        printf 'Verified image references written to %s\n' "$IMAGE_PINS"
    fi
}
