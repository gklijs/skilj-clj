#!/usr/bin/env bash
# Checks skilj-clj's encryption of sensitive fields against skilj-core's own
# code, both ways: builds scripts/crypto-probe (on the skilj checkout next to
# this one, see its Cargo.toml) and runs test/interop/crypto_roundtrip.clj.
#
#   scripts/encryption-interop.sh [<postgres admin url> [target dir for the Rust build]]
#
# It checks blind tags too: the hashes and key fingerprints skilj-clj derives,
# against skilj-core's BlindIndex.
#
# With a Postgres admin URL it also checks the keys in a fresh database: each
# side finds the data key the other provisioned. The same goes for blind tags:
# each side starts on the blind_tags rows the other registered, and reads what
# the other rotated or erased. And blobs: each side reads the blobs the other
# uploaded, plain and sealed in frames for a subject, and an erasure ends both
# sides' reads. And the master keys' lifecycle: each side reads the data keys
# the other rewrapped, Rust's rewrap waits for Clojure's lock, and a
# retirement by either holds for both. And data keys from before key
# providers (skilj-core's legacy wrap): each side reads them with the legacy
# master key, and reads without it what the other rewrapped.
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
