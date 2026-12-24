#!/usr/bin/env bash
# Runs the checks of this repository's rules, which every build of a program
# waits for: who may read and write each kind of record, what the shipped
# declarations must hold, what the source must not do. They need no database
# and no network, and take seconds.
#
# Another repository may read this file into a script of its own, which checks the
# source that script stands in, so what this file needs is looked for beside it.
#
# A check is found by where it stands or how it is named:
#
#   - every test in tests/repo, and
#   - every test in a file named gate_test.go, gates_test.go, *_gate_test.go or
#     *_gates_test.go, in any package of any module.
#
# A test that is skipped, whole or in part, or that a build tag leaves out, fails
# nothing, so each check found here has to be seen to pass.
set -euo pipefail

# A shell can end early and still report success: bash 3.2 does so after an error
# in the script. The checks have passed once the last line says so.
passed=no log=""
trap '[[ -z "$log" ]] || rm -f "$log"; [[ $passed == yes ]] || exit 1' EXIT

# The source to check is the one the running script stands in. Set for every shell,
# these lead a cd elsewhere, have bash read this file otherwise, or have grep print
# more than it found. They do not reach a check either.
set +o posix
export -n SHELLOPTS
unset BASH_ENV CDPATH GREP_OPTIONS
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$(dirname "$0")/.."

fail() { printf 'check-rules: %s\n' "$*" >&2; exit 1; }

# A check has no database, and the setting that starts a node on a broken tree
# must not hide what is broken. It runs here, whatever platform the program is
# for. In some languages a-z holds capital letters, and awk stops at a byte that
# is no letter.
for name in "${!MEMQL_@}"; do unset "$name"; done
export LC_ALL=C
unset GOOS GOARCH
# The workspace and the flags of go are the ones a program is built with, whatever
# is set for every go command: this repository's own workspace, if it has one, and
# the flags go-flags.sh names.
export GOWORK=off
if [[ -f go.work ]]; then GOWORK="$PWD/go.work"; fi
GOFLAGS=$(bash -p "$here/go-flags.sh")
export GOFLAGS

# Prints "<folder> <name>" for each test, example and fuzz test of the checks.
checks() {
    find . \( -name '.?*' -o -name '_*' -o -name testdata \) -prune -o -name '*_test.go' -print |
        grep -E '^\./tests/repo/|[/_]gates?_test\.go$' |
        while IFS= read -r file; do
            sed -nE "s@^func ((Test|Example|Fuzz)([^a-z(][^(]*)?)\(.*@${file%/*} \1@p" "$file" || exit 1
        done | grep -v ' TestMain$' | sort
}

found=$(checks) || [[ -z "$found" ]] || fail "cannot look for the checks in every folder and file"
[[ -n "$found" ]] || fail "found no check: they stand in tests/repo and in files named gate_test.go, gates_test.go, *_gate_test.go or *_gates_test.go"
# Each is looked for below among the tests that ran, by its name.
other=$(grep -E ' (Example|Fuzz)' <<<"$found") || true
[[ -z "$other" ]] || fail "an example or a fuzz test is no check, write it as a test: ${other//$'\n'/, }"
twice=$(uniq -d <<<"$found")
[[ -z "$twice" ]] || fail "a check needs a name of its own in its folder: ${twice//$'\n'/, }"
folders=($(cut -d' ' -f1 <<<"$found" | sort -u))
names=$(cut -d' ' -f2 <<<"$found" | sort -u | paste -sd'|' -)
printf 'Checking the rules: %d checks in %d packages.\n' "$(wc -l <<<"$found")" "${#folders[@]}"

log=$(mktemp)
status=0
"${GO:-go}" test -v -run "^($names)\$" "${folders[@]}" >"$log" || status=$?

# Names each check that has not passed and shows what it printed, and what no
# test printed: the reason a program ended early stands there.
module=$(awk '$1 == "module" { print $2; exit }' go.mod)
awk -v module="$module" '
    # The import path of a folder begins with the module of the root.
    function path(folder) { sub(/^\./, module, folder); return folder }

    FNR == NR { package[NR] = path($1); test[NR] = $2; checks = NR; next }

    # Whose lines follow. A part of a test belongs to the test.
    /^=== / {
        from = $3
        sub(/\/.*/, "", from)
        if ($2 == "RUN" && !(from in state)) { state[from] = "open"; order[++tests] = from }
        next
    }
    /^(panic|fatal error): / { from = "" }
    /^(PASS|FAIL)$/ { from = ""; next }
    match($0, /--- (PASS|FAIL|SKIP): [^ ]+ \(/) {
        name = top = substr($0, RSTART + 10, RLENGTH - 12)
        sub(/\/.*/, "", top)
        if (top in state) {
            from = top
            if (substr($0, RSTART + 4, 4) != "PASS") state[from] = "failed"
            else if (name == top && state[from] == "open") state[from] = "passed"
        }
    }

    # The end of a package.
    /^(ok|FAIL|\?) *\t/ {
        at = path($2)
        ended[at]
        before = left
        for (i = 1; i <= tests; i++) if (state[order[i]] != "passed") {
            printf "%s", said[order[i]]
            left = left "not passed: " at " " order[i] "\n"
        }
        if (!tests) left = left "not run: " at "\n"
        else for (i = 1; i <= checks; i++) if (package[i] == at && !(test[i] in state)) {
            left = left "not run: " at " " test[i] "\n"
        }
        if ($1 == "FAIL" || left != before) printf "%s", said[""]
        print
        split("", state); split("", said); tests = 0; from = ""
        next
    }
    { said[from] = said[from] $0 "\n" }

    END {
        for (i = 1; i <= checks; i++) if (!(package[i] in ended)) {
            ended[package[i]]
            left = left "not run: " package[i] "\n"
        }
        printf "%s", left
        exit (left != "")
    }
' <(printf '%s\n' "$found") "$log" || status=1
[[ $status == 0 ]] || fail "a rule of this repository is not kept, or its check did not run"
passed=yes
