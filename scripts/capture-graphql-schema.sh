#!/usr/bin/env bash
# Captures skilj's GraphQL schema catalogue from a running skilj (Rust)
# server: the schema a superadmin sees, through introspection, without the
# types generated per projection, as resources/skilj/graphql_schema.graphqls.
#
#   scripts/capture-graphql-schema.sh <graphql url> <superadmin jwt>
set -euo pipefail
cd "$(dirname "$0")/.."
cp="${CLASSPATH:-}"
if [ -z "$cp" ]; then
  mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
  cp="$(cat target/classpath.txt)"
fi
java -cp "src:resources:test:$cp" clojure.main -m interop.graphql-schema capture "$1" "$2" \
  resources/skilj/graphql_schema.graphqls 2>&1 | grep -v SLF4J
