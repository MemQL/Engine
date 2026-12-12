#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/release-images.sh"
image_release_init Engine "${1:-}"
release_node identity . identity identity
release_node api . bff bff
release_database
image_release_finish
