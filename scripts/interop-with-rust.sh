#!/usr/bin/env bash
# Checks that skilj-clj and skilj (Rust) share a database, both ways:
#   1. Clojure creates the database and writes banking events; the Rust demo
#      server then starts on it and must see them.
#   2. The Rust server writes; Clojure must see that.
#
#   scripts/interop-with-rust.sh <path to the skilj checkout> <postgres admin url>
#
# e.g. scripts/interop-with-rust.sh ~/projects/skilj postgres://postgres:postgres@127.0.0.1:5432/postgres
# Needs the Rust demo server built (cargo build -p skilj-demo --bin server)
# and Maven (or set CLASSPATH to a classpath with the dependencies).
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"; admin="$2"
db="skilj_interop_$$"; url="${admin%/*}/$db"; port=18765
server="$skilj/target/debug/server"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
clj() { java -cp "src:resources:test:examples:$cp" clojure.main -m interop.banking "$url" "$@" 2>&1 | grep -v SLF4J; }
psql_admin() { docker run --rm --network host postgres:19 psql "$admin" -qc "$1"; }
psql_admin "CREATE DATABASE $db"
log=$(mktemp)
trap 'kill $pid 2>/dev/null || true; psql_admin "DROP DATABASE IF EXISTS $db WITH (FORCE)"; rm -f "$log"' EXIT

echo "--- Clojure creates the database and writes"
clj acc 100 40

echo "--- Rust starts on it"
DATABASE_URL="$url" PORT=$port "$server" > "$log" 2>&1 & pid=$!
for _ in $(seq 1 120); do grep -q listening "$log" && break; sleep 0.5; done
grep -q listening "$log" || { tail -30 "$log"; exit 1; }
token() { grep "  banking/$1:" "$log" | awk '{print $2}'; }
trigger() {
  curl -s -H "authorization: Bearer $(token "$1")" -H 'content-type: application/json' \
       -d "{\"payload\":{\"account_id\":\"acc\",\"amount\":$2}}" "http://localhost:$port/v1/commands/trigger"; echo
}
out=$(trigger WithdrawMoney 61); echo "rust: WithdrawMoney 61 -> $out"
grep -q 'balance 60,' <<<"$out" || { echo "FAIL: Rust didn't see Clojure's events"; exit 1; }
out=$(trigger DepositMoney 5); echo "rust: DepositMoney 5 -> $out"
grep -q '"triggeredEventSequences":\[2\]' <<<"$out" || { echo "FAIL: Rust didn't continue the sequence"; exit 1; }

echo "--- Clojure again"
out=$(clj acc 1 66); echo "$out"
grep -q "WithdrawMoney 66 -> accepted \[4\]" <<<"$out" || { echo "FAIL: Clojure didn't see Rust's events"; exit 1; }
grep -q "AccountBalance acc = 0" <<<"$out" || { echo "FAIL: projection out of step"; exit 1; }
echo "OK: both directions"
