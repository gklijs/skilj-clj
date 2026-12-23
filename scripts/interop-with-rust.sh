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
psql_db() { docker run --rm --network host postgres:19 psql "$url" -qtAc "$1"; }
snapshot_row() { psql_db "SELECT snapshot_version, as_of_sequence, state::text FROM bc_banking.snapshots WHERE tag_value = '$1'"; }
psql_admin "CREATE DATABASE $db"
log=$(mktemp)
trap 'kill $pid 2>/dev/null || true; psql_admin "DROP DATABASE IF EXISTS $db WITH (FORCE)"; rm -f "$log"' EXIT

echo "--- Clojure creates the database and writes"
clj acc 100 40

echo "--- Clojure folds the snapshot, as skilj stores it"
clj snapshot catch-up
row=$(snapshot_row acc); echo "clojure's row: $row"
[ "$row" = '1099511627777|1|{"balance": 60}' ] || { echo "FAIL: Clojure's snapshot row isn't skilj's"; exit 1; }

echo "--- Rust starts on it"
DATABASE_URL="$url" PORT=$port "$server" > "$log" 2>&1 & pid=$!
for _ in $(seq 1 120); do grep -q listening "$log" && break; sleep 0.5; done
grep -q listening "$log" || { tail -30 "$log"; exit 1; }
token() { grep "  banking/$1:" "$log" | awk '{print $2}'; }
trigger() {
  curl -s -H "authorization: Bearer $(token "$1")" -H 'content-type: application/json' \
       -d "{\"payload\":{\"account_id\":\"acc\",\"amount\":$2}}" "http://localhost:$port/v1/commands/trigger"; echo
}
# Rust trusts Clojure's row: with its state changed by hand, Rust decides on that.
# The demo mints no token for WithdrawMoneyFast; Clojure's works against Rust.
fast=$(clj token mint WithdrawMoneyFast | tail -1)
psql_db "UPDATE bc_banking.snapshots SET state = '{\"balance\": 1000}' WHERE tag_value = 'acc'"
out=$(curl -s -H "authorization: Bearer $fast" -H 'content-type: application/json' \
           -d '{"payload":{"account_id":"acc","amount":61}}' "http://localhost:$port/v1/commands/dry-run"); echo "rust: dry run WithdrawMoneyFast 61 on a row saying 1000 -> $out"
grep -q '"accepted":true' <<<"$out" || { echo "FAIL: Rust didn't decide from Clojure's snapshot row"; exit 1; }
psql_db "UPDATE bc_banking.snapshots SET state = '{\"balance\": 60}' WHERE tag_value = 'acc'"
out=$(curl -s -H "authorization: Bearer $fast" -H 'content-type: application/json' \
           -d '{"payload":{"account_id":"acc","amount":61}}' "http://localhost:$port/v1/commands/trigger"); echo "rust: WithdrawMoneyFast 61 -> $out"
grep -q 'balance 60,' <<<"$out" || { echo "FAIL: Rust's snapshot read didn't see Clojure's events"; exit 1; }
out=$(trigger WithdrawMoney 61); echo "rust: WithdrawMoney 61 -> $out"
grep -q 'balance 60,' <<<"$out" || { echo "FAIL: Rust didn't see Clojure's events"; exit 1; }
out=$(trigger DepositMoney 5); echo "rust: DepositMoney 5 -> $out"
grep -q '"triggeredEventSequences":\[2\]' <<<"$out" || { echo "FAIL: Rust didn't continue the sequence"; exit 1; }

echo "--- A token Clojure mints works against Rust, until Clojure revokes it"
credential=$(clj token mint DepositMoney | tail -1)
send() {
  curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $credential" -H 'content-type: application/json' \
       -d '{"payload":{"account_id":"other","amount":1}}' "http://localhost:$port/v1/commands/trigger"
}
code=$(send); echo "rust, Clojure's token: $code"
[ "$code" = 200 ] || { echo "FAIL: Rust refused a token Clojure minted"; exit 1; }
clj token revoke "${credential%%.*}"
code=$(send); echo "rust, revoked token: $code"
[ "$code" = 401 ] || [ "$code" = 403 ] || { echo "FAIL: Rust accepted a token Clojure revoked"; exit 1; }
out=$(clj token auth "$(token WithdrawMoney)" | tail -1); echo "$out"
grep -q "authenticates as command WithdrawMoney active" <<<"$out" || { echo "FAIL: Clojure didn't authenticate Rust's token"; exit 1; }

echo "--- A token triggers through either side, with one idempotency record"
out=$(curl -s -H "authorization: Bearer $(token DepositMoney)" -H 'content-type: application/json' \
           -H 'Idempotency-Key: interop-1' -d '{"payload":{"account_id":"acc","amount":2}}' \
           "http://localhost:$port/v1/commands/trigger"); echo "rust: DepositMoney 2 (key interop-1) -> $out"
grep -q '"accepted":true' <<<"$out" || { echo "FAIL: Rust didn't accept the keyed trigger"; exit 1; }
out=$(clj token trigger "$(token DepositMoney)" 2 interop-1 | tail -1); echo "$out"
grep -q "trigger 2 -> deduplicated" <<<"$out" || { echo "FAIL: Clojure didn't see Rust's idempotency record"; exit 1; }
out=$(clj token trigger "$(token DepositMoney)" 2 interop-2 | tail -1); echo "$out"
grep -q "trigger 2 -> accepted" <<<"$out" || { echo "FAIL: Clojure didn't trigger through Rust's token"; exit 1; }

echo "--- External events through either side share redelivery watermarks"
ext=$(clj token mint-external | tail -1)
external() {
  curl -s -H "authorization: Bearer $ext" -H 'content-type: application/json' \
       -d "{\"payload\":{\"account_id\":\"ext\",\"amount\":1},\"sourceContent\":\"deposit\",\"dedupe\":{\"partitionKey\":\"p\",\"sequence\":$1}}" \
       "http://localhost:$port/v1/events/external"; echo
}
out=$(external 5); echo "rust: external 5 -> $out"
grep -q '"redelivered":false' <<<"$out" || { echo "FAIL: Rust refused an external event through Clojure's token"; exit 1; }
out=$(clj token external "$ext" p 5 | tail -1); echo "$out"
grep -q "external 5 -> redelivered" <<<"$out" || { echo "FAIL: Clojure didn't see Rust's watermark"; exit 1; }
out=$(clj token external "$ext" p 6 | tail -1); echo "$out"
grep -q "external 6 -> created" <<<"$out" || { echo "FAIL: Clojure didn't create the next message"; exit 1; }
out=$(external 6); echo "rust: external 6 -> $out"
grep -q '"redelivered":true' <<<"$out" || { echo "FAIL: Rust didn't see Clojure's watermark"; exit 1; }

echo "--- Clojure again"
out=$(clj acc 1 70); echo "$out"
grep -q "WithdrawMoney 70 -> accepted \[9\]" <<<"$out" || { echo "FAIL: Clojure didn't see Rust's events"; exit 1; }
grep -q "AccountBalance acc = 0" <<<"$out" || { echo "FAIL: projection out of step"; exit 1; }

echo "--- Rust folds the snapshot; Clojure decides from its row"
for _ in $(seq 1 40); do [ "$(snapshot_row acc)" = '1099511627777|9|{"balance": 0}' ] && break; sleep 0.25; done
row=$(snapshot_row acc); echo "rust's row: $row"
[ "$row" = '1099511627777|9|{"balance": 0}' ] || { echo "FAIL: Rust didn't fold the events into the snapshot"; exit 1; }
out=$(clj snapshot row acc | tail -1); echo "$out"
grep -q "snapshot acc balance 0 as of 9 version 1" <<<"$out" || { echo "FAIL: Clojure didn't read Rust's row"; exit 1; }
psql_db "UPDATE bc_banking.snapshots SET state = '{\"balance\": 1000}' WHERE tag_value = 'acc'"
out=$(clj snapshot fast acc 500 | tail -1); echo "clojure, on a row saying 1000: $out"
grep -q "WithdrawMoneyFast 500 -> accepted \[10\]" <<<"$out" || { echo "FAIL: Clojure didn't decide from Rust's snapshot row"; exit 1; }
echo "OK: both directions"
