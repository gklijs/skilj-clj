#!/usr/bin/env bash
# Checks that skilj's own Rust tools that talk to a deployment work against
# skilj-clj as they work against skilj, without a port: skilj-tui (a GraphQL
# client), skilj-inspector (reads the database directly; `skilj-inspector mcp`
# serves the same reads over MCP) and skilj-temporal (REST, through
# skilj-bridge). This builds scripts/tools-probe (on the skilj checkout next to
# this one, see its Cargo.toml), starts the Rust demo server on a fresh
# database and two Temporal test servers, then
# test/interop/tools_conformance.clj starts skilj-clj alone on a second fresh
# database, writes the same to both, runs each tool against each through the
# probe, and compares what each tool showed. Last, skilj-tui talks to each as
# a federation subgraph (`--graphql-prefix`).
#
#   scripts/tools-conformance.sh <path to the skilj checkout> <postgres admin url> [target dir for the Rust build]
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug, SKILJ_INSPECTOR skilj-inspector's (cargo build -p
# skilj-inspector), TOOLS_PROBE a probe already built, and
# SKILJ_TEMPORAL_TEST_SERVER the temporal-test-server binary (by default the
# one skilj-temporal's tests download to ~/.cache/skilj-temporal-test-server).
# TOOLS_VERBOSE=1 prints what each tool showed, screens included. A failed run
# leaves target/tools-conformance-<pid>: the Rust server's log, and what each
# tool showed on each side (rust.edn, clj.edn).
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"; target="${3:-target/rust-probe}"
rust_db="skilj_tools_rust_$$"; clj_db="skilj_tools_clj_$$"
rust_url="${admin%/*}/$rust_db"; clj_url="${admin%/*}/$clj_db"
port=$((20000 + $$ % 10000)); temporal_rust=$((port + 10000)); temporal_clj=$((port + 20000))
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
inspector="${SKILJ_INSPECTOR:-$(dirname "$server")/skilj-inspector}"
temporal="${SKILJ_TEMPORAL_TEST_SERVER:-$HOME/.cache/skilj-temporal-test-server/temporal-test-server-sdk-rust-0.1.0}"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
[ -x "$inspector" ] || { echo "build skilj-inspector first: cargo build -p skilj-inspector"; exit 1; }
[ -x "$temporal" ] || { echo "no temporal-test-server at $temporal: run skilj-temporal's tests once, or set SKILJ_TEMPORAL_TEST_SERVER"; exit 1; }
probe="${TOOLS_PROBE:-}"
if [ -z "$probe" ]; then
  CARGO_TARGET_DIR="$target" cargo build -q --manifest-path scripts/tools-probe/Cargo.toml
  probe="$target/debug/tools-probe"
fi
probe="$(realpath "$probe")"; inspector="$(realpath "$inspector")"
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
psql_admin() { docker run --rm --network host postgres:19 psql "$admin" -qc "$1"; }
work="$PWD/target/tools-conformance-$$"; mkdir -p "$work"; log="$work/rust-server.log"
psql_admin "CREATE DATABASE $rust_db"
psql_admin "CREATE DATABASE $clj_db"
pids=()
cleanup() {
  status=$?
  kill "${pids[@]}" 2>/dev/null || true
  psql_admin "DROP DATABASE IF EXISTS $rust_db WITH (FORCE)"
  psql_admin "DROP DATABASE IF EXISTS $clj_db WITH (FORCE)"
  if [ $status -eq 0 ]; then rm -rf "$work"; else echo "kept $work"; fi
}
trap cleanup EXIT
DATABASE_URL="$rust_url" PORT=$port "$server" > "$log" 2>&1 & pids+=($!)
"$temporal" $temporal_rust > /dev/null 2>&1 & pids+=($!)
"$temporal" $temporal_clj > /dev/null 2>&1 & pids+=($!)
for _ in $(seq 1 120); do grep -q listening "$log" && break; sleep 0.5; done
grep -q listening "$log" || { tail -30 "$log"; exit 1; }
# The JWT the demo printed for its seeded admin Role.
jwt=$(grep -A1 "Role credential for GraphQL" "$log" | tail -1 | tr -d ' ')
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.tools-conformance "$work" \
  "$rust_url" "$clj_url" "http://127.0.0.1:$port" "$(realpath "$server")" "$skilj" "$probe" "$inspector" \
  "http://127.0.0.1:$temporal_rust" "http://127.0.0.1:$temporal_clj" "$jwt" 2>&1 | grep -v SLF4J
