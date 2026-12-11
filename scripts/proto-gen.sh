#!/usr/bin/env bash
#
# proto-gen.sh -- regenerate (or drift-check) the Go bindings of the proto
# sources in PROTO_TARGETS, with a pinned protoc, pinned protoc-gen-go and
# protoc-gen-go-grpc plugins and a pinned Go toolchain for the plugins, so every
# machine produces the same bytes.
#
#   scripts/proto-gen.sh                      # regenerate in place
#   scripts/proto-gen.sh --check              # fail on drift, leave the tree as found
#   scripts/proto-gen.sh --only=component/bus # narrow either mode to one proto dir
#
# The protoc version appears only in the `// protoc vX.Y.Z` header of each
# generated file, so the drift check ignores that line. The generated body is
# decided by protoc-gen-go and by the Go toolchain that compiled it:
# protoc-gen-go formats its output with go/format, whose comment rendering
# changed between Go 1.26 and 1.27. That toolchain is therefore pinned too.

set -euo pipefail

readonly PROTOC_GEN_GO_VERSION="v1.36.11"
readonly PROTOC_GEN_GO_GRPC_VERSION="v1.6.2"
# The Go toolchain protoc-gen-go is COMPILED with, not the one this repository
# builds with. Bumping it changes every generated file once, in one commit.
readonly PROTOC_PLUGIN_GOTOOLCHAIN="go1.26.1"
readonly PROTOC_VERSION="33.4"

# "<dir>|<grpc:yes|no>|<space-separated .proto files>"; each writes into
# <dir>/gen. grpc=no for protos with no service: protoc-gen-go-grpc would still
# emit a file for them.
readonly PROTO_TARGETS=(
	"component/grpc|yes|memql.proto"
	"component/bus|no|bus.proto"
	"component/node|yes|node.proto"
)
# Hunks whose only changed lines match this are ignored (the protoc stamp).
readonly STAMP_IGNORE='^//[[:space:]].*protoc'

# Filled by select_targets: the targets this run covers and the generated
# trees they write.
SELECTED_TARGETS=()
GEN_PATHS=()

repo_root() { git rev-parse --show-toplevel; }

# select_targets narrows PROTO_TARGETS to the directory named by --only (all of
# them when it is empty) and derives GEN_PATHS from the result. An --only that
# matches nothing is fatal: a run that regenerates nothing must not exit 0.
select_targets() {
	local only="${1:-}"
	local target dir known=""
	for target in "${PROTO_TARGETS[@]}"; do
		dir="${target%%|*}"
		known="${known:+${known}, }${dir}"
		if [[ -n "$only" && "$dir" != "$only" ]]; then
			continue
		fi
		SELECTED_TARGETS+=("$target")
		GEN_PATHS+=("${dir}/gen")
	done
	if [[ ${#SELECTED_TARGETS[@]} -eq 0 ]]; then
		echo "ERROR: --only=${only} matches no proto target." >&2
		echo "       Known targets: ${known}" >&2
		exit 1
	fi
}

# protoc_platform echoes the asset suffix protobuf's releases use for this
# host, matching github.com/protocolbuffers/protobuf/releases.
protoc_platform() {
	local kernel arch
	kernel="$(uname -s | tr '[:upper:]' '[:lower:]')"
	arch="$(uname -m)"
	case "${kernel}/${arch}" in
		darwin/arm64)  echo "osx-aarch_64" ;;
		darwin/x86_64) echo "osx-x86_64" ;;
		linux/x86_64)  echo "linux-x86_64" ;;
		linux/aarch64|linux/arm64) echo "linux-aarch_64" ;;
		*)
			echo "ERROR: unsupported platform ${kernel}/${arch} for pinned protoc ${PROTOC_VERSION}." >&2
			exit 1
			;;
	esac
}

# resolve_protoc echoes the path to the PINNED protoc, downloading it into
# bin/tools/ on first use. The pinned binary is used even when a system protoc
# exists.
resolve_protoc() {
	local platform tools_dir dir
	platform="$(protoc_platform)"
	tools_dir="$(repo_root)/bin/tools"
	dir="${tools_dir}/protoc-${PROTOC_VERSION}-${platform}"
	if [[ -x "${dir}/bin/protoc" ]]; then
		echo "${dir}/bin/protoc"
		return 0
	fi
	mkdir -p "${dir}"
	local url="https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-${platform}.zip"
	echo "  downloading pinned protoc ${PROTOC_VERSION} for ${platform}..." >&2
	local zip="${dir}/protoc.zip"
	if curl -sSL --fail --retry 5 --retry-all-errors --retry-delay 2 -o "${zip}" "${url}" &&
		unzip -oq "${zip}" -d "${dir}"; then
		rm -f "${zip}"
		chmod +x "${dir}/bin/protoc"
		echo "${dir}/bin/protoc"
		return 0
	fi
	rm -rf "${dir}"

	# Fall back to a system protoc rather than failing outright. The fallback
	# is safe for --check, which ignores the version stamp; a plain regenerate
	# may rewrite the stamp in every generated file, hence the warning.
	if command -v protoc >/dev/null 2>&1; then
		echo "WARNING: could not fetch pinned protoc ${PROTOC_VERSION} (${url})." >&2
		echo "         Falling back to system protoc $(protoc --version 2>/dev/null | awk '{print $2}')." >&2
		echo "         Drift detection is unaffected (the version stamp is ignored when diffing)," >&2
		echo "         but a plain regenerate may rewrite the stamp in every generated file." >&2
		command -v protoc
		return 0
	fi

	echo "ERROR: could not fetch pinned protoc ${PROTOC_VERSION} from ${url}," >&2
	echo "       and no system protoc is available as a fallback." >&2
	echo "       Install one (e.g. 'apt-get install -y protobuf-compiler' or 'brew install protobuf') and retry." >&2
	exit 1
}

# install_plugin builds the pinned plugin with the pinned toolchain. A failure
# is fatal rather than a fallback to the local Go, which would silently produce
# a different generated tree.
install_plugin() {
	local bin="$1" module="$2"
	if GOTOOLCHAIN="${PROTOC_PLUGIN_GOTOOLCHAIN}" GOBIN="$bin" go install "$module"; then
		return 0
	fi
	echo "" >&2
	echo "ERROR: could not build ${module} with ${PROTOC_PLUGIN_GOTOOLCHAIN}." >&2
	echo "       That toolchain is part of the pin: it decides the comment rendering" >&2
	echo "       in every generated .pb.go. Go fetches a pinned toolchain from the" >&2
	echo "       module proxy, so this usually means GOPROXY is unreachable or" >&2
	echo "       GOTOOLCHAIN=local is set." >&2
	exit 1
}

# ensure_tools provisions the pinned protoc and the pinned plugins, cached under
# bin/tools/ in directories named after the pins, then prepends them to PATH.
ensure_tools() {
	local protoc_bin
	protoc_bin="$(resolve_protoc)"
	export PATH="$(dirname "${protoc_bin}"):$PATH"
	local bin
	bin="$(repo_root)/bin/tools/protoc-plugins-${PROTOC_GEN_GO_VERSION}-${PROTOC_GEN_GO_GRPC_VERSION}-${PROTOC_PLUGIN_GOTOOLCHAIN}"
	# Both binaries are checked: an install interrupted between the two would
	# otherwise leave a half-populated directory that later runs treat as warm.
	if [[ ! -x "${bin}/protoc-gen-go" || ! -x "${bin}/protoc-gen-go-grpc" ]]; then
		mkdir -p "$bin"
		echo "  installing protoc-gen-go@${PROTOC_GEN_GO_VERSION} + protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION} with ${PROTOC_PLUGIN_GOTOOLCHAIN}..."
		install_plugin "$bin" "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"
		install_plugin "$bin" "google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}"
	fi
	export PATH="$bin:$PATH"
}

# regenerate runs protoc over every selected target, in place. Targets flagged
# grpc=no get --go_out only.
regenerate() {
	local target dir grpc files grpc_args
	for target in "${SELECTED_TARGETS[@]}"; do
		dir="${target%%|*}"
		grpc="${target#*|}"
		grpc="${grpc%%|*}"
		files="${target##*|}"
		grpc_args=()
		if [[ "$grpc" == "yes" ]]; then
			grpc_args=(--go-grpc_out=gen --go-grpc_opt=paths=source_relative)
		fi
		echo "  regenerating ${dir} (${files})..."
		mkdir -p "${dir}/gen"
		# "${grpc_args[@]+...}" guards the empty-array expansion under set -u on
		# bash 3.2 (macOS), where a bare "${grpc_args[@]}" aborts as unbound.
		# shellcheck disable=SC2086 -- word-splitting the file list is intended.
		(cd "$dir" && protoc --proto_path=. \
			--go_out=gen --go_opt=paths=source_relative \
			${grpc_args[@]+"${grpc_args[@]}"} \
			$files)
	done
}

# run_check regenerates, diffs ignoring the stamp, restores the tree, and fails
# on real drift. The restore is from a backup taken first, not from git: a git
# restore would reset to HEAD and discard a regeneration not yet committed.
run_check() {
	local backup
	backup="$(mktemp -d)"
	local p
	for p in "${GEN_PATHS[@]}"; do
		mkdir -p "${backup}/$(dirname "$p")"
		cp -R "$p" "${backup}/$(dirname "$p")/"
	done

	regenerate
	local rc=0
	git diff --exit-code -I"$STAMP_IGNORE" -- "${GEN_PATHS[@]}" || rc=$?

	for p in "${GEN_PATHS[@]}"; do
		rm -rf "$p"
		cp -R "${backup}/$p" "$p"
	done
	rm -rf "${backup}"
	if [[ $rc -ne 0 ]]; then
		echo "" >&2
		echo "ERROR: proto bindings are out of date (${GEN_PATHS[*]})." >&2
		echo "       A .proto changed without its generated .pb.go. Run 'make proto-gen' and commit the result." >&2
		exit 1
	fi
	echo "proto-gen: no drift"
}

main() {
	cd "$(repo_root)"

	local arg check=0 only=""
	for arg in "$@"; do
		case "$arg" in
			--check) check=1 ;;
			--only=*) only="${arg#--only=}" ;;
			*)
				echo "ERROR: unknown argument '${arg}'." >&2
				echo "       usage: proto-gen.sh [--check] [--only=<proto dir>]" >&2
				exit 1
				;;
		esac
	done

	# Selection first, so a bad --only fails before anything is downloaded.
	select_targets "$only"
	ensure_tools
	if [[ $check -eq 1 ]]; then
		run_check
	else
		regenerate
		echo "proto-gen: regenerated ${GEN_PATHS[*]} (review and commit; the // protoc stamp line is cosmetic)"
	fi
}

main "$@"
