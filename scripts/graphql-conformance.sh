#!/usr/bin/env bash
# Checks that skilj-clj's GraphQL surface answers as skilj-graphql does:
# starts the Rust demo server on a fresh database, then
# test/interop/graphql_conformance.clj serves skilj-clj's on the same
# database and compares, caller by caller, the schema and the answers.
#
#   scripts/graphql-conformance.sh <path to the skilj checkout> <postgres admin url>
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"
db="skilj_graphql_conformance_$$"; url="${admin%/*}/$db"; port=18768
server="$skilj/target/debug/server"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
psql_admin() { docker run --rm --network host postgres:19 psql "$admin" -qc "$1"; }
psql_admin "CREATE DATABASE $db"
log=$(mktemp)
trap 'kill $pid 2>/dev/null || true; psql_admin "DROP DATABASE IF EXISTS $db WITH (FORCE)"; rm -f "$log"' EXIT
DATABASE_URL="$url" PORT=$port "$server" > "$log" 2>&1 & pid=$!
for _ in $(seq 1 120); do grep -q listening "$log" && break; sleep 0.5; done
grep -q listening "$log" || { tail -30 "$log"; exit 1; }
secret=$(grep -o "createSuperadmin GraphQL mutation): [0-9a-f]*" "$log" | awk '{print $NF}')
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.graphql-conformance \
  "$url" "http://127.0.0.1:$port/graphql" "$skilj" "$secret" 2>&1 | grep -v SLF4J
