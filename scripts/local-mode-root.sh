#!/usr/bin/env bash
# Checks local mode's system backend, which runs when the process is root
# (initdb and postgres refuse to run as root, so the system's Postgres runs as
# the `postgres` user): test/interop/local_mode_root.clj, as root in a
# postgres:19 container, with this machine's JDK, Maven repository and
# checkout mounted read-only, and then the Rust demo server's `--local`, as
# root, on the same data directories.
#
#   scripts/local-mode-root.sh <path to the skilj checkout>
#
# SKILJ_SERVER names the demo server's binary when it isn't in the checkout's
# target/debug; it has to run on the container's glibc (Debian 13's, 2.41).
set -euo pipefail
cd "$(dirname "$0")/.."
skilj="$1"
server="$(readlink -f "${SKILJ_SERVER:-$skilj/target/debug/server}")"
[ -x "$server" ] || { echo "build the Rust demo server first: cargo build -p skilj-demo --bin server"; exit 1; }
java_home="$(readlink -f "${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")}")"
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
repo="$(mvn -q -o help:evaluate -Dexpression=settings.localRepository -DforceStdout 2>/dev/null || echo "$HOME/.m2/repository")"
here="$PWD"
docker run --rm --entrypoint /opt/jdk/bin/java \
  -v "$java_home":/opt/jdk:ro -v "$repo":"$repo":ro -v "$here":"$here":ro \
  -v "$(dirname "$server")":/rust:ro -w "$here" postgres:19 \
  -cp "src:resources:test:examples:$cp" clojure.main -m interop.local-mode-root \
  /var/tmp/skilj-root "/rust/$(basename "$server")" 2>&1 | grep -v SLF4J
