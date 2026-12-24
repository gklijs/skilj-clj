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
# master key, and reads without it what the other rewrapped. And the Vault
# Transit provider, against a Vault dev server in a container (skipped when
# Docker can't start one): each side reads the data keys the other wrapped,
# rotated, rewrapped inside Vault, moved to a context's own key and back, and
# retired there. And the blobs again in a bucket, on Versity Gateway in a
# container (skipped when Docker can't start one), which checks signatures
# as S3 does: each side reads what the other uploaded with skilj-blob-s3's
# S3BlobStore and skilj.s3. And secrets: each side fetches the secrets the
# other stored, granted, rotated and revoked, and Rust's change of a secret
# waits for the lock Clojure holds on it.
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
vault_url=""
vault=""
s3=""
cleanup() {
  rm -rf "$scratch"
  if [ -n "$vault" ]; then docker stop "$vault" >/dev/null; fi
  if [ -n "$s3" ]; then docker stop "$s3" >/dev/null; fi
  if [ -n "$admin" ]; then
    for d in "$db" "${db}_vault"; do
      docker run --rm --network host postgres:19 psql "$admin" -qc "DROP DATABASE IF EXISTS $d WITH (FORCE)"
    done
  fi
}
trap cleanup EXIT
if [ -n "$admin" ]; then
  db="skilj_encryption_interop_$$"; url="${admin%/*}/$db"
  docker run --rm --network host postgres:19 psql "$admin" -qc "CREATE DATABASE $db"
  # The Vault Transit provider, against Vault's dev server, in a database of its own.
  if vault=$(docker run -d --rm -p 127.0.0.1::8200 -e VAULT_DEV_ROOT_TOKEN_ID=myroot \
               -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 hashicorp/vault:1.17); then
    export VAULT_ADDR="http://$(docker port "$vault" 8200 | head -1)" VAULT_TOKEN=myroot
    for _ in $(seq 240); do
      curl -sf -o /dev/null "$VAULT_ADDR/v1/sys/health" && break
      sleep 0.25
    done
    curl -sf -H "X-Vault-Token: myroot" -d '{"type":"transit"}' "$VAULT_ADDR/v1/sys/mounts/transit"
    curl -sf -H "X-Vault-Token: myroot" -d '{"type":"aes256-gcm96"}' "$VAULT_ADDR/v1/transit/keys/skilj" >/dev/null
    vault_url="${admin%/*}/${db}_vault"
    docker run --rm --network host postgres:19 psql "$admin" -qc "CREATE DATABASE ${db}_vault"
  else
    vault=""
    echo "skipping the Vault Transit provider: starting a Vault container failed"
  fi
  # The S3 blob store, against Versity Gateway, in the same database.
  if s3=$(docker run -d --rm -p 127.0.0.1::7070 -e ROOT_ACCESS_KEY=skiljinterop \
            -e ROOT_SECRET_KEY=skiljinteropsecret versity/versitygw:v1.12.0 posix /tmp); then
    s3_endpoint="http://$(docker port "$s3" 7070 | head -1)"
    for _ in $(seq 240); do
      curl -sf -o /dev/null -X PUT --aws-sigv4 "aws:amz:us-east-1:s3" --user skiljinterop:skiljinteropsecret \
        "$s3_endpoint/skilj-interop" && break
      sleep 0.25
    done
    export SKILJ_INTEROP_S3_BUCKET=skilj-interop AWS_ENDPOINT="$s3_endpoint" \
      AWS_ALLOW_HTTP=true AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=skiljinterop AWS_SECRET_ACCESS_KEY=skiljinteropsecret
  else
    s3=""
    echo "skipping the S3 blob store: starting a Versity Gateway container failed"
  fi
fi
java -cp "src:resources:test:$cp" clojure.main -m interop.crypto-roundtrip "$target/debug/crypto-probe" "$scratch" $url $vault_url 2>&1 | grep -v SLF4J
