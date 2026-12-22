#!/usr/bin/env bash
# Regenerates resources/skilj/bounded_context_pg{15,19}.sql from a bounded
# context skilj (Rust) provisioned. Run it when skilj's bounded-context shape
# changes (skilj-core/src/db/sql/bounded_context_shape.txt).
#
#   scripts/capture-bounded-context-ddl.sh <pg15-18 database url> <pg19 database url> [context]
#
# Each URL names a database where a current skilj has provisioned `context`
# (default: courses, as skilj-demo's server does). Needs docker for pg_dump.
set -euo pipefail
cd "$(dirname "$0")/.."
context="${3:-courses}"
capture() {
  local url="$1" out="$2" major
  major=$(docker run --rm --network host postgres:19 psql "$url" -tAc "SELECT current_setting('server_version_num')::int / 10000")
  {
    echo "-- A bounded context's schema exactly as skilj (Rust) provisions it, captured with"
    echo "-- pg_dump from PostgreSQL $major. @CONTEXT@ is replaced by the bounded context's name."
    echo "-- Regenerate with scripts/capture-bounded-context-ddl.sh when skilj's shape changes."
    docker run --rm --network host "postgres:$major" pg_dump "$url" --schema="bc_$context" \
        --schema-only --no-owner --no-privileges \
      | grep -v '^\\restrict\|^\\unrestrict\|^SET \|^SELECT pg_catalog.set_config\|^-- Dumped\|^-- PostgreSQL database dump' \
      | sed "s/bc_$context/bc_@CONTEXT@/g" | cat -s
  } > "$out"
  echo "wrote $out"
}
capture "$1" resources/skilj/bounded_context_pg15.sql
capture "$2" resources/skilj/bounded_context_pg19.sql
