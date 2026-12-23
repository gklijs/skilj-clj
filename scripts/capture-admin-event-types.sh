#!/usr/bin/env bash
# Captures the event types skilj (Rust) registers in the admin bounded
# context - the access trail's and the master keys' - from a database a
# current skilj has started on, as resources/skilj/admin_event_types.tsv:
# name, schema, tag mappings (the stored texts).
#
#   scripts/capture-admin-event-types.sh <database url>
set -euo pipefail
cd "$(dirname "$0")/.."
{
  echo "# The admin bounded context's event types as skilj registers them: name, schema, tag mappings."
  echo "# Captured with scripts/capture-admin-event-types.sh."
  docker run --rm --network host postgres:19 psql "$1" -AtF $'\t' -c \
    "SELECT name, schema, tag_mappings::text FROM bc_admin.event_types ORDER BY name"
} > resources/skilj/admin_event_types.tsv
