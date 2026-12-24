#!/usr/bin/env bash
# Checks local mode across skilj and skilj-clj: the Rust demo server's
# `--local` and skilj-clj's skilj.local on the same data directories
# (test/interop/local_mode.clj). Each starts what the other created, refuses
# to start what the other runs, finds the other's running server for
# `mcp --local`, and they take turns on the same lock file. Needs no
# database of its own: both run PostgreSQL from ~/.theseus/postgresql.
#
#   scripts/local-mode-interop.sh <path to the skilj checkout>
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug; the demo's `mcp` binary is expected beside it.
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server --bin mcp"; exit 1; }
[ -x "$(dirname "$server")/mcp" ] || { echo "build the demo's mcp binary too: cargo build -p skilj-demo --bin mcp"; exit 1; }
command -v flock > /dev/null || { echo "needs util-linux's flock"; exit 1; }
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
# Data directories on the real disk, not in a RAM-backed /tmp.
work="target/local-mode-interop-$$"
stop_left_running() {
  for dir in "$work"/*/; do
    [ -f "$dir/postmaster.pid" ] || continue
    version=$(cat "$dir/PG_VERSION")
    [ "$version" = 18 ] && release=18.6.0 || release=19.0.0
    "$HOME/.theseus/postgresql/$release/bin/pg_ctl" stop -D "$dir" -m fast > /dev/null 2>&1 || true
  done
}
trap 'stop_left_running; rm -rf "$work"' EXIT
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.local-mode "$server" "$work" 2>&1 | grep -v SLF4J
