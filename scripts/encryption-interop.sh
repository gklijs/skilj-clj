#!/usr/bin/env bash
# Checks skilj-clj's encryption of sensitive fields against skilj-core's own
# code, both ways: builds scripts/crypto-probe (on the skilj checkout next to
# this one, see its Cargo.toml) and runs test/interop/crypto_roundtrip.clj.
#
#   scripts/encryption-interop.sh [<postgres admin url> [target dir for the Rust build]]
#
# With a Postgres admin URL it also checks the keys in a fresh database: each
# side finds the data key the other provisioned.
set -euo pipefail
cd "$(dirname "$0")/.."
admin="${1:-}"
target="${2:-target/rust-probe}"
CARGO_TARGET_DIR="$target" cargo build -q --manifest-path scripts/crypto-probe/Cargo.toml
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
scratch=$(mktemp -d)
url=""
if [ -n "$admin" ]; then
  db="skilj_encryption_interop_$$"; url="${admin%/*}/$db"
  docker run --rm --network host postgres:19 psql "$admin" -qc "CREATE DATABASE $db"
  trap 'rm -rf "$scratch"; docker run --rm --network host postgres:19 psql "$admin" -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)"' EXIT
else
  trap 'rm -rf "$scratch"' EXIT
fi
java -cp "src:resources:test:$cp" clojure.main -m interop.crypto-roundtrip "$target/debug/crypto-probe" "$scratch" $url 2>&1 | grep -v SLF4J
