#!/usr/bin/env bash
# Checks that skilj-clj's GraphQL surface answers as skilj-graphql does:
# starts the Rust demo server on a fresh database, then
# test/interop/graphql_conformance.clj serves skilj-clj's on the same
# database and compares, caller by caller, the schema and the answers. Then
# the same with both as federation subgraphs (SKILJ_FEDERATION_PREFIX).
#
#   scripts/graphql-conformance.sh <path to the skilj checkout> <postgres admin url>
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug. CONFORMANCE_PART=direct or federated runs that part only; two
# runs can go at the same time.
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"
db="skilj_graphql_conformance_$$"; url="${admin%/*}/$db"; port=$((20000 + $$ % 10000)); fed_port=$((port + 10000))
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
psql_admin() { docker run --rm --network host postgres:19 psql "$admin" -qc "$1"; }
psql_admin "CREATE DATABASE $db"
log=$(mktemp); fed_log=$(mktemp); pid=; fed_pid=
trap 'kill $pid $fed_pid 2>/dev/null || true; psql_admin "DROP DATABASE IF EXISTS $db WITH (FORCE)"; rm -f "$log" "$fed_log"' EXIT
wait_for() { # log
  for _ in $(seq 1 120); do grep -q listening "$1" && return; sleep 0.5; done
  tail -30 "$1"; exit 1
}
DATABASE_URL="$url" PORT=$port "$server" > "$log" 2>&1 & pid=$!
wait_for "$log"
DATABASE_URL="$url" PORT=$fed_port SKILJ_FEDERATION_PREFIX=demo "$server" > "$fed_log" 2>&1 & fed_pid=$!
wait_for "$fed_log"
secret=$(grep -o "createSuperadmin GraphQL mutation): [0-9a-f]*" "$log" | awk '{print $NF}')
CONFORMANCE_PART="${CONFORMANCE_PART:-}" RUST_FEDERATED_URL="http://127.0.0.1:$fed_port/graphql" java -cp "src:resources:test:examples:$cp" clojure.main -m interop.graphql-conformance \
  "$url" "http://127.0.0.1:$port/graphql" "$skilj" "$secret" 2>&1 | grep -v SLF4J
