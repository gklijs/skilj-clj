#!/usr/bin/env bash
# Checks that skilj-clj's debugging MCP server (skilj.mcp) answers as skilj's
# does: the Rust demo server provisions a fresh database, then
# test/interop/mcp_conformance.clj writes the cases' data and sends every case
# to the Rust demo's `mcp` binary and to skilj.mcp, comparing what each writes
# back.
#
#   scripts/mcp-conformance.sh <path to the skilj checkout> <postgres admin url>
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug; the `mcp` binary is looked for beside it.
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"
db="skilj_mcp_conformance_$$"; url="${admin%/*}/$db"; port=$((20000 + $$ % 10000))
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
mcp="$(dirname "$server")/mcp"
[ -x "$server" ] && [ -x "$mcp" ] || { echo "build the Rust demo first: cargo build -p skilj-demo --bin server --bin mcp"; exit 1; }
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
psql_admin() { docker run --rm --network host postgres:19 psql "$admin" -qc "$1"; }
psql_admin "CREATE DATABASE $db"
log=$(mktemp); pid=
trap 'kill $pid 2>/dev/null || true; psql_admin "DROP DATABASE IF EXISTS $db WITH (FORCE)"; rm -f "$log"' EXIT
DATABASE_URL="$url" PORT=$port "$server" > "$log" 2>&1 & pid=$!
for _ in $(seq 1 120); do grep -q listening "$log" && break; sleep 0.5; done
grep -q listening "$log" || { tail -30 "$log"; exit 1; }
# Provisioned: the servers compared read a database nothing else writes to.
kill $pid; wait $pid 2>/dev/null || true
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.mcp-conformance "$url" "$mcp" 2>&1 | grep -v SLF4J
