#!/usr/bin/env bash
# Checks that skilj's message-broker bridges (skilj-kafka, skilj-amqp,
# skilj-nats) work against skilj-clj as they work against skilj. They speak
# only skilj's REST surface, through skilj-bridge, so they need no port. This
# builds scripts/bridge-probe (on the skilj checkout next to this one, see its
# Cargo.toml), starts the Rust demo server on a fresh database, then
# test/interop/bridge_conformance.clj serves skilj-clj's REST surface on the
# same database, runs the probe against both, and compares what each answered
# and what each run stored.
#
#   scripts/bridge-conformance.sh <path to the skilj checkout> <postgres admin url> [target dir for the Rust build]
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug, BRIDGE_PROBE a probe already built. BRIDGE_VERBOSE=1 prints
# what the Rust server answered and stored, step by step.
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"; target="${3:-target/rust-probe}"
db="skilj_bridge_conformance_$$"; url="${admin%/*}/$db"; port=$((20000 + $$ % 10000))
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
probe="${BRIDGE_PROBE:-}"
if [ -z "$probe" ]; then
  CARGO_TARGET_DIR="$target" cargo build -q --manifest-path scripts/bridge-probe/Cargo.toml
  probe="$target/debug/bridge-probe"
fi
probe="$(realpath "$probe")"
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
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.bridge-conformance "$url" "http://127.0.0.1:$port" "$probe" 2>&1 \
  | grep -v SLF4J
