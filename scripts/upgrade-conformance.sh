#!/usr/bin/env bash
# Checks skilj-clj's bounded-context upgrade and preflight against skilj's
# (docs/architecture.md §249): test/interop/upgrade_conformance.clj compares
# skilj's preflight report (scripts/preflight-probe) with skilj-clj's on old,
# refused and empty databases; upgrades the same old contexts with the Rust
# demo server and with skilj-clj and compares their pg_dump; and starts both
# at once on old contexts. Each check uses fresh databases it drops again.
#
#   scripts/upgrade-conformance.sh <path to the skilj checkout> <postgres admin url> [target dir for the Rust build]
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug, PREFLIGHT_PROBE a probe already built. Needs docker, for
# pg_dump of the server's major.
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"; target="${3:-target/rust-probe}"
server="${SKILJ_SERVER:-$skilj/target/debug/server}"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
probe="${PREFLIGHT_PROBE:-}"
if [ -z "$probe" ]; then
  CARGO_TARGET_DIR="$target" cargo build -q --manifest-path scripts/preflight-probe/Cargo.toml
  probe="$target/debug/preflight-probe"
fi
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
java -cp "src:resources:test:examples:$cp" clojure.main -m interop.upgrade-conformance \
  "$admin" "$(realpath "$server")" "$(realpath "$probe")" 2>&1 | grep -v SLF4J
