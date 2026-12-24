#!/usr/bin/env bash
# Prints the flags of go that a program of this repository is checked, tested and
# built with. Of the caller's GOFLAGS that is how much runs at once: another flag
# can put into a program what nobody checked. A word counts when it is -p= and
# digits and nothing else, because go ends a word at characters that a shell and
# make leave in it.
#
# -count=1: Go keeps a result without knowing of a file a check has read in
# another module. With it there is always a flag, and go does not look for one
# that it has stored.
set -euo pipefail
set -f
export LC_ALL=C

flags=-count=1
for flag in ${GOFLAGS:-}; do
    if [[ $flag =~ ^--?p=[0-9]+$ ]]; then flags+=" $flag"; fi
done
printf '%s\n' "$flags"
