#!/usr/bin/env bash
# Checks that skilj-clj's REST surface answers as skilj-rest does: starts the
# Rust demo server on a fresh database, then test/interop/rest_conformance.clj
# serves skilj-clj's REST surface on the same database and sends every request
# to both, comparing the answers.
#
#   scripts/rest-conformance.sh <path to the skilj checkout> <postgres admin url>
#
# Needs the Rust demo server built (cargo build -p skilj-demo --bin server)
# and Maven (or set CLASSPATH to a classpath with the dependencies).
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"
db="skilj_rest_conformance_$$"; url="${admin%/*}/$db"; port=18766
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
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.rest-conformance "$url" "http://127.0.0.1:$port" 2>&1 \
  | grep -v SLF4J
