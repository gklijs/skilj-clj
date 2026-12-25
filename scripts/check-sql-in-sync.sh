#!/usr/bin/env bash
# Fails when a file skilj-clj copies from skilj differs from the copy in a skilj
# checkout: the SQL its bounded-context upgrade runs and the shape skilj records
# (resources/skilj/sql, from skilj-core/src/db/sql), and the fixtures of old
# schemas its tests upgrade.
#
#   scripts/check-sql-in-sync.sh <path to the skilj checkout>
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; status=0
check() {
  if ! diff -u "$skilj/$1" "$2" > /dev/null; then
    echo "check-sql-in-sync: $2 differs from $skilj/$1 - copy skilj's" >&2; status=1
  fi
}
for f in bounded_context_shape.txt event_tag_dictionary.sql index_event_tags.sql index_event_tags_pg19.sql; do
  check "skilj-core/src/db/sql/$f" "resources/skilj/sql/$f"
done
check skilj/tests/fixtures/v0_0_1_bounded_context.sql test/skilj/fixtures/v0_0_1_bounded_context.sql
check skilj-core/tests/fixtures/index_event_tags_0_4_0.sql test/interop/fixtures/index_event_tags_0_4_0.sql
[ "$status" = 0 ] && echo "check-sql-in-sync: every copied file matches $skilj"
exit "$status"
