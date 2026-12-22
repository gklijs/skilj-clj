#!/usr/bin/env bash
# Fails when specs/skilj.allium differs from the copy in a skilj checkout:
# both implementations follow the one specification, kept in skilj.
#
#   scripts/check-spec-in-sync.sh <path to the skilj checkout>
set -euo pipefail
cd "$(dirname "$0")/.."
if diff -u "$1/specs/skilj.allium" specs/skilj.allium; then
  echo "check-spec-in-sync: specs/skilj.allium matches $1"
else
  echo "check-spec-in-sync: specs/skilj.allium differs from $1 - copy skilj's and update specs/STATUS.md" >&2
  exit 1
fi
