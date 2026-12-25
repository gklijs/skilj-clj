(ns skilj.upgrade
  "skilj's bounded-context upgrade (docs/architecture.md §158, §159, §249,
  §256): the patches skilj's startup runs on every bounded context, so a
  context an older skilj provisioned - back to v0.0.1 - reaches the shape a
  current one provisions, with the rows its patches rewrite rewritten as
  they rewrite them. Each patch is skilj's, in skilj's order and with
  skilj's SQL; one that finds nothing to do reads the catalog only, and
  takes no table lock (§158).

  Function bodies, whose text skilj's recorded shape hashes, come from the
  captured DDL (`resources/skilj/bounded_context_pg*.sql`) and skilj's own
  SQL files (`resources/skilj/sql`, kept identical by
  `scripts/check-sql-in-sync.sh`), never retyped."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db])
  (:import (java.sql Connection DriverManager SQLException)
           (com.zaxxer.hikari HikariDataSource)
           (org.postgresql.util PSQLException)))

;; --- running SQL --------------------------------------------------------------------

(defn- exec!
  "`sql`, one statement (or a DO block), on its own connection: its own
  transaction, as sqlx's `query(..).execute(pool)` runs it. A `CREATE INDEX
  CONCURRENTLY` runs so too."
  [ds ^String sql]
  (with-open [^Connection c (jdbc/get-connection ds)]
    (db/execute-script! c sql)))

(defn- run-script!
  "`sql`, any number of statements, in one transaction: what sqlx's
  `raw_sql` sends as one simple query, which Postgres runs as one."
  [ds ^String sql]
  (jdbc/with-transaction [tx ds]
    (db/execute-script! tx sql)))

(defn sql-literal [^String value] (str "'" (str/replace value "'" "''") "'"))

;; --- the guarded DDL of §158 --------------------------------------------------------

(defn- add-columns-patch
  "`ddl` adding `columns` to `table`, run only when one of them is missing:
  `ADD COLUMN IF NOT EXISTS` takes its ACCESS EXCLUSIVE lock before finding
  nothing to add, the catalog check takes none."
  [schema table columns ddl]
  (let [t (sql-literal (str schema "." table))
        missing (str/join " OR " (for [c columns]
                                   (str "NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(" t ") "
                                        "AND attname = " (sql-literal c) " AND attnum > 0 AND NOT attisdropped)")))]
    (str "DO $patch$ BEGIN IF " missing " THEN " ddl "; END IF; END $patch$")))

(defn- create-index-patch [schema index ddl]
  (str "DO $patch$ BEGIN IF to_regclass(" (sql-literal (str schema "." index)) ") IS NULL THEN "
       ddl "; END IF; END $patch$"))

(def ^:private create-table-patch create-index-patch)

(defn- add-constraint-patch [schema table constraint ddl]
  (str "DO $patch$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint "
       "WHERE conrelid = to_regclass(" (sql-literal (str schema "." table)) ") AND conname = "
       (sql-literal constraint) ") THEN " ddl "; END IF; END $patch$"))

(defn- add-column!
  "skilj's usual one-column patch: `ALTER TABLE <table> ADD COLUMN IF NOT
  EXISTS <definition>`, guarded by the catalog."
  [ds schema table column definition]
  (exec! ds (add-columns-patch schema table [column]
                              (str "ALTER TABLE " schema "." table " ADD COLUMN IF NOT EXISTS " column " " definition))))

(def ^:private status-checks
  "skilj's STATUS_CHECKS: `[table name condition]`."
  [["deadlines" "deadlines_status_check"
    "status IN ('pending', 'firing', 'fired', 'cancelled', 'parked', 'forgotten')"]
   ["blobs" "blobs_state_check" "state IN ('pending', 'referenced', 'deleted')"]
   ["blob_pins" "blob_pins_holder_kind_check" "holder_kind IN ('parked_delivery', 'command_proposal')"]])

(defn- check-ddl [[_ name condition]] (str "CONSTRAINT " name " CHECK (" condition ")"))

(defn- status-check [table] (first (filter #(= table (first %)) status-checks)))

;; --- skilj's function bodies --------------------------------------------------------

(def do-select-major
  "From this PostgreSQL major on, skilj indexes tags with ON CONFLICT DO
  SELECT (docs/architecture.md §268): the major its captured DDL differs at."
  19)

(defn ddl-template
  "The DDL captured from a bounded context skilj provisioned on a server of
  `major`, `@CONTEXT@` standing for the context's name."
  [major]
  (slurp (io/resource (if (>= major do-select-major)
                        "skilj/bounded_context_pg19.sql"
                        "skilj/bounded_context_pg15.sql"))))

(defn- function-ddl
  "skilj's `CREATE OR REPLACE FUNCTION` of `fname` in `name`'s schema, as
  the DDL captured from a schema skilj provisioned holds it: the body
  byte for byte, which is what skilj's shape hashes."
  [major fname name]
  (let [t (ddl-template major)
        start (or (str/index-of t (str "CREATE FUNCTION bc_@CONTEXT@." fname "("))
                  (throw (ex-info (str "no function " fname " in the captured DDL") {:function fname})))
        [as tag] (re-find #"\n\s+AS (\$[A-Za-z0-9_]*\$)" (subs t start))
        body (+ start (str/index-of (subs t start) as) (count as))
        end (+ (str/index-of t (str tag ";") body) (count tag))]
    (-> (subs t start end)
        (str/replace-first "CREATE FUNCTION" "CREATE OR REPLACE FUNCTION")
        (str/replace "@CONTEXT@" name))))

(defn- sql-file [file] (slurp (io/resource (str "skilj/sql/" file))))

(defn- event-tag-dictionary-sql
  "skilj's `event_tag_dictionary_sql()`: both `index_event_tags()` variants
  and the SQL picking one by the server's major filled in."
  []
  (-> (sql-file "event_tag_dictionary.sql")
      (str/replace "@INDEX_EVENT_TAGS_PG19@" (str/trimr (sql-file "index_event_tags_pg19.sql")))
      (str/replace "@INDEX_EVENT_TAGS@" (str/trimr (sql-file "index_event_tags.sql")))
      (str/replace "@SERVER_MAJOR@" "(current_setting('server_version_num')::int / 10000)")
      (str/replace "@DO_SELECT_MAJOR@" (str do-select-major))))

;; --- the patches, in skilj's order ----------------------------------------------------

(defn- ensure-idempotency-keys-table! [ds schema]
  (run-script! ds (str "CREATE TABLE IF NOT EXISTS " schema ".idempotency_keys (
            command_type_name TEXT NOT NULL,
            client_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            triggered_event_sequences BIGINT[] NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (command_type_name, client_id, idempotency_key)
        );
        " (create-index-patch schema "idempotency_keys_created_at"
                              (str "CREATE INDEX IF NOT EXISTS idempotency_keys_created_at ON "
                                   schema ".idempotency_keys (created_at)")))))

(defn- migrate-idempotency-keys-client-id-scoping!
  "docs/architecture.md §37: `idempotency_keys` keyed by client too."
  [ds name schema]
  (let [raw (str "bc_" name)]
    (jdbc/with-transaction [tx ds]
      (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint)" raw])
      (when-not (:e (db/query-one tx ["SELECT EXISTS (
            SELECT 1 FROM information_schema.key_column_usage
            WHERE table_schema = ? AND table_name = 'idempotency_keys'
              AND constraint_name = 'idempotency_keys_pkey'
              AND column_name = 'client_id'
        ) AS e" raw]))
        (db/execute-script! tx (str "ALTER TABLE " schema ".idempotency_keys ADD COLUMN IF NOT EXISTS client_id TEXT NOT NULL DEFAULT ''"))
        (db/execute-script! tx (str "ALTER TABLE " schema ".idempotency_keys DROP CONSTRAINT IF EXISTS idempotency_keys_pkey"))
        (db/execute-script! tx (str "ALTER TABLE " schema ".idempotency_keys ADD PRIMARY KEY (command_type_name, client_id, idempotency_key)"))))))

(defn- private-field-grants-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".private_field_grants (
            id TEXT PRIMARY KEY,
            grantor_role_id TEXT NOT NULL REFERENCES public.roles (id),
            grantee_role_id TEXT NOT NULL REFERENCES public.roles (id),
            event_sequence BIGINT REFERENCES " schema ".events (sequence),
            command_id BIGINT REFERENCES " schema ".commands (id),
            status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
            created_at TIMESTAMPTZ NOT NULL,
            revoked_at TIMESTAMPTZ,
            field TEXT,
            CHECK (event_sequence IS NULL OR command_id IS NULL)
        )"))

(defn- ensure-private-field-grants-table! [ds schema]
  (exec! ds (private-field-grants-table-ddl schema))
  (exec! ds (create-index-patch schema "private_field_grants_by_grantee"
                               (str "CREATE INDEX IF NOT EXISTS private_field_grants_by_grantee ON "
                                    schema ".private_field_grants (grantee_role_id, status)")))
  (add-column! ds schema "private_field_grants" "field" "TEXT"))

(defn- command-approval-policies-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".command_approval_policies (
            command_type_name TEXT PRIMARY KEY REFERENCES " schema ".command_types (name),
            approver_role TEXT,
            deadline_seconds BIGINT CHECK (deadline_seconds IS NULL OR "
       "(deadline_seconds > 0 AND deadline_seconds <= 100000000000)),
            allow_self_approval BOOLEAN NOT NULL DEFAULT false
        )"))

(defn- command-proposals-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".command_proposals (
            id TEXT PRIMARY KEY,
            command_type_name TEXT NOT NULL REFERENCES " schema ".command_types (name),
            payload TEXT NOT NULL,
            metadata_version BIGINT NOT NULL,
            metadata_client_id TEXT NOT NULL,
            metadata_created_at TIMESTAMPTZ NOT NULL,
            metadata_correlation_id TEXT,
            metadata_causation_id TEXT,
            status TEXT NOT NULL CHECK (status IN "
       "('pending', 'approving', 'approved', 'rejected', 'expired', 'forgotten')),
            idempotency_key TEXT,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ,
            decided_at TIMESTAMPTZ,
            decided_by_role_id TEXT REFERENCES public.roles (id),
            rejection_reason TEXT,
            rejection_kind TEXT,
            command_external_id TEXT REFERENCES " schema ".commands (external_id),
            tags JSONB NOT NULL DEFAULT '[]'::jsonb
        )"))

(defn- ensure-command-approval-tables! [ds schema]
  (exec! ds (create-table-patch schema "command_approval_policies" (command-approval-policies-table-ddl schema)))
  (add-column! ds schema "command_approval_policies" "allow_self_approval" "BOOLEAN NOT NULL DEFAULT false")
  (exec! ds (create-table-patch schema "command_proposals" (command-proposals-table-ddl schema)))
  (exec! ds (create-index-patch schema "command_proposals_by_status"
                               (str "CREATE INDEX command_proposals_by_status ON " schema
                                    ".command_proposals (status, created_at)")))
  (exec! ds (create-index-patch schema "command_proposals_page_order"
                               (str "CREATE INDEX command_proposals_page_order ON " schema
                                    ".command_proposals (created_at, id)"))))

(defn- ensure-secret-tables! [ds schema]
  (exec! ds (str "CREATE TABLE IF NOT EXISTS " schema ".secret_versions (
            id BIGSERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            version BIGINT NOT NULL,
            ciphertext TEXT NOT NULL,
            encryption_key_id BIGINT NOT NULL REFERENCES " schema ".encryption_keys (id),
            status TEXT NOT NULL CHECK (status IN ('active', 'rotated', 'revoked')),
            expires_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL,
            rotated_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            last_read_at TIMESTAMPTZ,
            last_read_by TEXT,
            UNIQUE (name, version)
        )"))
  (exec! ds (create-index-patch schema "secret_versions_unique_active"
                               (str "CREATE UNIQUE INDEX IF NOT EXISTS secret_versions_unique_active ON "
                                    schema ".secret_versions (name) WHERE status = 'active'")))
  (exec! ds (create-index-patch schema "secret_versions_by_name"
                               (str "CREATE INDEX IF NOT EXISTS secret_versions_by_name ON "
                                    schema ".secret_versions (name, version DESC)")))
  (exec! ds (str "CREATE TABLE IF NOT EXISTS " schema ".secret_grants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            grantee_role_id TEXT NOT NULL REFERENCES public.roles (id),
            status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
            created_at TIMESTAMPTZ NOT NULL,
            revoked_at TIMESTAMPTZ
        )"))
  (exec! ds (create-index-patch schema "secret_grants_by_grantee"
                               (str "CREATE INDEX IF NOT EXISTS secret_grants_by_grantee ON "
                                    schema ".secret_grants (grantee_role_id, status)"))))

(defn- ensure-cross-context-route-cursors-table! [ds schema]
  (exec! ds (str "CREATE TABLE IF NOT EXISTS " schema ".cross_context_route_cursors (
            route_name TEXT PRIMARY KEY,
            last_dispatched_sequence BIGINT NOT NULL DEFAULT -1,
            updated_at TIMESTAMPTZ NOT NULL,
            retry_attempt_count INT NOT NULL DEFAULT 0,
            retry_first_failed_at TIMESTAMPTZ,
            retry_next_attempt_at TIMESTAMPTZ
        )")))

(defn- ensure-deadline-cursors-table! [ds schema]
  (exec! ds (str "CREATE TABLE IF NOT EXISTS " schema ".deadline_cursors (
            cursor_owner TEXT PRIMARY KEY,
            last_dispatched_sequence BIGINT NOT NULL DEFAULT -1,
            updated_at TIMESTAMPTZ NOT NULL
        )")))

(defn- deadlines-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".deadlines (
            id TEXT PRIMARY KEY,
            schedule_name TEXT NOT NULL,
            fire_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ,
            tags JSONB NOT NULL,
            correlation_id TEXT,
            target_bounded_context TEXT NOT NULL,
            target_command_type TEXT NOT NULL,
            payload TEXT NOT NULL,
            status TEXT NOT NULL " (check-ddl (status-check "deadlines")) ",
            created_at TIMESTAMPTZ NOT NULL,
            resolved_at TIMESTAMPTZ,
            firing_at TIMESTAMPTZ,
            attempt_count INT NOT NULL DEFAULT 0,
            first_failed_at TIMESTAMPTZ,
            next_attempt_at TIMESTAMPTZ,
            last_error TEXT,
            recurrence_schedule TEXT,
            recurrence_policy TEXT CHECK (recurrence_policy IN ('skip', 'fire_once', 'fire_all')),
            recurrence_start_at TIMESTAMPTZ,
            recurrence_end_at TIMESTAMPTZ,
            recurrence_valid_until TIMESTAMPTZ,
            recurrence_parent_id TEXT,
            recurrence_sequence BIGINT
        )"))

(defn- ensure-deadlines-table! [ds schema]
  (exec! ds (deadlines-table-ddl schema))
  (add-column! ds schema "deadlines" "firing_at" "TIMESTAMPTZ")
  (add-column! ds schema "deadlines" "expires_at" "TIMESTAMPTZ")
  (exec! ds (add-columns-patch schema "deadlines" ["attempt_count" "first_failed_at" "next_attempt_at" "last_error"]
                              (str "ALTER TABLE " schema ".deadlines "
                                   "ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0, "
                                   "ADD COLUMN IF NOT EXISTS first_failed_at TIMESTAMPTZ, "
                                   "ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ, "
                                   "ADD COLUMN IF NOT EXISTS last_error TEXT")))
  (exec! ds (add-columns-patch schema "deadlines"
                              ["recurrence_schedule" "recurrence_policy" "recurrence_start_at" "recurrence_end_at"
                               "recurrence_valid_until" "recurrence_parent_id" "recurrence_sequence"]
                              (str "ALTER TABLE " schema ".deadlines "
                                   "ADD COLUMN IF NOT EXISTS recurrence_schedule TEXT, "
                                   "ADD COLUMN IF NOT EXISTS recurrence_policy TEXT "
                                   "CHECK (recurrence_policy IN ('skip', 'fire_once', 'fire_all')), "
                                   "ADD COLUMN IF NOT EXISTS recurrence_start_at TIMESTAMPTZ, "
                                   "ADD COLUMN IF NOT EXISTS recurrence_end_at TIMESTAMPTZ, "
                                   "ADD COLUMN IF NOT EXISTS recurrence_valid_until TIMESTAMPTZ, "
                                   "ADD COLUMN IF NOT EXISTS recurrence_parent_id TEXT, "
                                   "ADD COLUMN IF NOT EXISTS recurrence_sequence BIGINT")))
  (exec! ds (create-index-patch schema "deadlines_tags_gin"
                               (str "CREATE INDEX IF NOT EXISTS deadlines_tags_gin ON " schema
                                    ".deadlines USING GIN (tags)"))))

(defn- ensure-partition-progress-table! [ds schema table key-column references]
  (run-script! ds (str "CREATE TABLE IF NOT EXISTS " schema "." table " (
            " key-column " TEXT NOT NULL" references ",
            partition_index INT NOT NULL,
            caught_up_to BIGINT NOT NULL DEFAULT -1,
            partition_count INT,
            updated_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (" key-column ", partition_index)
        );
        " (add-columns-patch schema table ["partition_count"]
                             (str "ALTER TABLE " schema "." table " ADD COLUMN IF NOT EXISTS partition_count INT")))))

(defn- ensure-external-message-cursors-table! [ds schema]
  (exec! ds (str "CREATE TABLE IF NOT EXISTS " schema ".external_message_cursors (
            adapter_id TEXT NOT NULL,
            partition_key TEXT NOT NULL,
            last_sequence BIGINT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (adapter_id, partition_key)
        )")))

(defn- ensure-external-message-keys-table! [ds schema]
  (run-script! ds (str "CREATE TABLE IF NOT EXISTS " schema ".external_message_keys (
            adapter_id TEXT NOT NULL,
            message_key TEXT NOT NULL,
            event_sequence BIGINT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (adapter_id, message_key)
        );
        " (create-index-patch schema "external_message_keys_created_at"
                              (str "CREATE INDEX IF NOT EXISTS external_message_keys_created_at ON "
                                   schema ".external_message_keys (created_at)")))))

(defn- ensure-event-read-token-start-from-column! [ds schema]
  (add-column! ds schema "access_tokens" "start_from" "TEXT NOT NULL DEFAULT 'beginning'")
  (add-column! ds schema "access_tokens" "start_at_sequence" "BIGINT")
  (add-column! ds schema "access_tokens" "start_at_time" "TIMESTAMPTZ")
  (exec! ds (add-constraint-patch schema "access_tokens" "access_tokens_start_from_check"
                                 (str "ALTER TABLE " schema ".access_tokens ADD CONSTRAINT access_tokens_start_from_check "
                                      "CHECK (start_from IN ('beginning', 'latest', 'at_sequence', 'at_time'))"))))

(defn- ensure-correlation-causation-columns! [ds schema]
  (add-column! ds schema "events" "metadata_correlation_id" "TEXT")
  (add-column! ds schema "events" "metadata_causation_id" "TEXT")
  (add-column! ds schema "commands" "metadata_correlation_id" "TEXT")
  (add-column! ds schema "commands" "metadata_causation_id" "TEXT")
  (exec! ds (create-index-patch schema "events_by_correlation_id"
                               (str "CREATE INDEX IF NOT EXISTS events_by_correlation_id ON " schema ".events "
                                    "(metadata_correlation_id) WHERE metadata_correlation_id IS NOT NULL")))
  (exec! ds (create-index-patch schema "commands_by_correlation_id"
                               (str "CREATE INDEX IF NOT EXISTS commands_by_correlation_id ON " schema ".commands "
                                    "(metadata_correlation_id) WHERE metadata_correlation_id IS NOT NULL"))))

(defn- ensure-cross-context-route-retry-columns! [ds schema]
  (add-column! ds schema "cross_context_route_cursors" "retry_attempt_count" "INT NOT NULL DEFAULT 0")
  (add-column! ds schema "cross_context_route_cursors" "retry_first_failed_at" "TIMESTAMPTZ")
  (add-column! ds schema "cross_context_route_cursors" "retry_next_attempt_at" "TIMESTAMPTZ"))

(defn- ensure-parked-deliveries-table! [ds schema]
  (run-script! ds (str "CREATE TABLE IF NOT EXISTS " schema ".parked_deliveries (
            id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            kind TEXT NOT NULL,
            identifier TEXT NOT NULL,
            access_token_id TEXT,
            target_bounded_context TEXT,
            target_command_type TEXT,
            request_json JSONB NOT NULL,
            error TEXT NOT NULL,
            attempt_count INT NOT NULL,
            first_failed_at TIMESTAMPTZ NOT NULL,
            last_failed_at TIMESTAMPTZ NOT NULL,
            tags JSONB NOT NULL DEFAULT '[]'::jsonb
        );
        " (create-index-patch schema "parked_deliveries_page_order"
                              (str "CREATE INDEX IF NOT EXISTS parked_deliveries_page_order ON "
                                   schema ".parked_deliveries (first_failed_at DESC, id DESC)")))))

(def ^:private parked-deliveries-legacy-dedup-index "parked_deliveries_source_kind_identifier_key")
(def ^:private parked-deliveries-occurrence-index "parked_deliveries_occurrence_key")

(defn- migrate-parked-deliveries-dedup-and-unique-index!
  "docs/architecture.md §56: one parked delivery per occurrence, the
  duplicates an older skilj parked deleted (the latest failure kept), and
  the legacy unique index replaced."
  [ds name schema]
  (let [raw (str "bc_" name)]
    (jdbc/with-transaction [tx ds]
      (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint)" raw])
      (let [{:keys [has_current has_legacy]}
            (db/query-one tx ["SELECT
            EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = ? AND indexname = ?) AS has_current,
            EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = ? AND indexname = ?) AS has_legacy"
                              raw parked-deliveries-occurrence-index raw parked-deliveries-legacy-dedup-index])]
        (when-not (and has_current (not has_legacy))
          (when-not has_current
            (db/execute-script! tx (str "DELETE FROM " schema ".parked_deliveries a USING " schema ".parked_deliveries b "
                                        "WHERE a.source = b.source AND a.kind = b.kind AND a.identifier = b.identifier "
                                        "AND a.access_token_id IS NOT DISTINCT FROM b.access_token_id "
                                        "AND (a.last_failed_at, a.id) < (b.last_failed_at, b.id)"))
            (db/execute-script! tx (str "CREATE UNIQUE INDEX IF NOT EXISTS " parked-deliveries-occurrence-index " ON "
                                        schema ".parked_deliveries (source, kind, identifier, (COALESCE(access_token_id, '')))")))
          (db/execute-script! tx (str "DROP INDEX IF EXISTS " schema "." parked-deliveries-legacy-dedup-index)))))))

(defn- ensure-registrations-generation!
  "The registrations generation every instance compares to its own, bumped
  by the triggers on the type tables (§207)."
  [ds major name schema]
  (let [function-name (sql-literal (str schema ".bump_registrations_generation()"))
        triggers (for [[table trigger events when]
                       [["event_types" "event_types_bump_registrations_generation" "AFTER INSERT OR DELETE" ""]
                        ["event_types" "event_types_change_bumps_registrations_generation" "AFTER UPDATE"
                         (str " WHEN ((to_jsonb(OLD) - 'schedule_position' - 'last_fired_at') "
                              "IS DISTINCT FROM (to_jsonb(NEW) - 'schedule_position' - 'last_fired_at'))")]
                        ["command_types" "command_types_bump_registrations_generation" "AFTER INSERT OR DELETE" ""]
                        ["command_types" "command_types_change_bumps_registrations_generation" "AFTER UPDATE"
                         " WHEN (OLD.* IS DISTINCT FROM NEW.*)"]]]
                   (str "DO $patch$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_trigger "
                        "WHERE tgrelid = to_regclass(" (sql-literal (str schema "." table)) ") AND tgname = "
                        (sql-literal trigger) ") THEN "
                        "CREATE TRIGGER " trigger " " events " ON " schema "." table " FOR EACH ROW" when
                        " EXECUTE FUNCTION " schema ".bump_registrations_generation(); END IF; END $patch$"))]
    (run-script! ds (str "SELECT pg_advisory_xact_lock(hashtext("
                         (sql-literal (str "skilj_registrations_generation:" schema)) ")::bigint);
        CREATE TABLE IF NOT EXISTS " schema ".registrations_generation (
            id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
            generation BIGINT NOT NULL
        );
        INSERT INTO " schema ".registrations_generation (generation) VALUES (0)
            ON CONFLICT (id) DO NOTHING;
        DO $patch$ BEGIN IF to_regprocedure(" function-name ") IS NULL THEN
            " (function-ddl major "bump_registrations_generation" name) ";
        END IF; END $patch$;
        " (str/join ";\n" triggers)))))

(defn ensure-registration-version-columns!
  "`registered_by_version` on the three registration tables, added the
  first time an instance with an application version registers there
  (§104), not by the upgrade."
  [ds name]
  (let [present (:n (db/query-one ds ["SELECT count(*) AS n FROM information_schema.columns
                                       WHERE table_schema = ? AND column_name = 'registered_by_version'
                                       AND table_name IN ('event_types', 'command_types', 'projections')"
                                      (str "bc_" name)]))]
    (when (< present 3)
      (let [s (db/schema-ident name)]
        (run-script! ds (str "ALTER TABLE " s ".event_types ADD COLUMN IF NOT EXISTS registered_by_version BIGINT;
         ALTER TABLE " s ".command_types ADD COLUMN IF NOT EXISTS registered_by_version BIGINT;
         ALTER TABLE " s ".projections ADD COLUMN IF NOT EXISTS registered_by_version BIGINT"))))))

;; --- make_bounded_context_current ---------------------------------------------------

(defn- ensure-event-tags-index!
  "The tag dictionary (§245) and the trigger function for the server's
  major (§268, §270): an `event_tags` table an older skilj kept is rebuilt
  into the dictionary from every event's tags, under a lock fencing event
  writers."
  [ds schema]
  (run-script! ds (-> (event-tag-dictionary-sql)
                      (str/replace "@SCHEMA@" schema)
                      (str/replace "@LOCK_KEY@" (sql-literal (str "skilj_event_tags:" schema))))))

(defn- ensure-blind-tags-table! [ds schema]
  (exec! ds (str "DO $patch$ BEGIN IF to_regclass(" (sql-literal (str schema ".blind_tags")) ") IS NULL THEN
            CREATE TABLE IF NOT EXISTS " schema ".blind_tags (
                tag_key TEXT PRIMARY KEY,
                normalizer_version BIGINT NOT NULL,
                key_fingerprint TEXT,
                key_generation BIGINT NOT NULL DEFAULT 0,
                erasure JSONB NOT NULL,
                registered_at TIMESTAMPTZ NOT NULL
            );
        END IF; END $patch$")))

(defn- ensure-encryption-key-provider-columns! [ds schema]
  (exec! ds (add-columns-patch schema "encryption_keys" ["key_provider" "master_key_version" "unreadable_since"]
                              (str "ALTER TABLE " schema ".encryption_keys "
                                   "ADD COLUMN IF NOT EXISTS key_provider TEXT, "
                                   "ADD COLUMN IF NOT EXISTS master_key_version INTEGER, "
                                   "ADD COLUMN IF NOT EXISTS unreadable_since TIMESTAMPTZ")))
  (exec! ds (create-index-patch schema "encryption_keys_master_key"
                               (str "CREATE INDEX encryption_keys_master_key ON " schema ".encryption_keys "
                                    "(key_provider, master_key_version, id) WHERE status = 'active'"))))

(defn- ensure-payload-limit-columns! [ds schema]
  (exec! ds (add-columns-patch schema "sequence" ["max_payload_bytes" "warn_payload_bytes"]
                              (str "ALTER TABLE " schema ".sequence "
                                   "ADD COLUMN IF NOT EXISTS max_payload_bytes BIGINT CHECK (max_payload_bytes >= 0), "
                                   "ADD COLUMN IF NOT EXISTS warn_payload_bytes BIGINT CHECK (warn_payload_bytes >= 0)"))))

(defn- blob-tables-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".blobs (
            id TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            size BIGINT NOT NULL CHECK (size >= 0),
            media_type TEXT NOT NULL,
            storage_key TEXT NOT NULL,
            state TEXT NOT NULL " (check-ddl (status-check "blobs")) ",
            subject_key TEXT,
            subject_value TEXT,
            created_at TIMESTAMPTZ NOT NULL,
            grace_from TIMESTAMPTZ NOT NULL,
            referenced_at TIMESTAMPTZ,
            deleted_at TIMESTAMPTZ,
            bytes_removed_at TIMESTAMPTZ
        );
        CREATE INDEX IF NOT EXISTS blobs_pending ON " schema ".blobs (grace_from)
            WHERE state = 'pending';
        CREATE INDEX IF NOT EXISTS blobs_to_remove ON " schema ".blobs (id)
            WHERE state = 'deleted' AND bytes_removed_at IS NULL;
        CREATE INDEX IF NOT EXISTS blobs_by_subject ON " schema ".blobs (subject_key, subject_value)
            WHERE subject_key IS NOT NULL;
        CREATE TABLE IF NOT EXISTS " schema ".blob_pins (
            blob_id TEXT NOT NULL REFERENCES " schema ".blobs (id),
            holder_kind TEXT NOT NULL " (check-ddl (status-check "blob_pins")) ",
            holder_id TEXT NOT NULL,
            PRIMARY KEY (blob_id, holder_kind, holder_id)
        );
        CREATE TABLE IF NOT EXISTS " schema ".blob_bytes (
            storage_key TEXT PRIMARY KEY,
            bytes BYTEA NOT NULL
        );
        ALTER TABLE " schema ".blob_bytes ALTER COLUMN bytes SET STORAGE EXTERNAL;
        CREATE TABLE IF NOT EXISTS " schema ".blob_references (
            id BIGSERIAL PRIMARY KEY,
            blob_id TEXT NOT NULL REFERENCES " schema ".blobs (id),
            event_sequence BIGINT,
            command_id BIGINT,
            field TEXT NOT NULL,
            CHECK ((event_sequence IS NULL) <> (command_id IS NULL))
        );
        CREATE INDEX IF NOT EXISTS blob_references_by_blob
            ON " schema ".blob_references (blob_id, id)"))

(defn- ensure-blob-tables!
  "The blob tables (§209), and `blob_bytes.bytes` on STORAGE EXTERNAL
  (§279): only the column's metadata changes, stored rows stay as they
  are."
  [ds schema]
  (let [{:keys [present external]}
        (db/query-one ds ["SELECT
             to_regclass(?) IS NOT NULL AND to_regclass(?) IS NOT NULL
             AND to_regclass(?) IS NOT NULL AND to_regclass(?) IS NOT NULL AS present,
             EXISTS (
                 SELECT 1 FROM pg_attribute
                 WHERE attrelid = to_regclass(?)
                   AND attname = 'bytes'
                   AND attnum > 0
                   AND NOT attisdropped
                   AND attstorage = 'e'
             ) AS external"
                          (str schema ".blobs") (str schema ".blob_bytes") (str schema ".blob_references")
                          (str schema ".blob_pins") (str schema ".blob_bytes")])]
    (cond
      (not present) (run-script! ds (blob-tables-ddl schema))
      (not external) (exec! ds (str "ALTER TABLE " schema ".blob_bytes ALTER COLUMN bytes SET STORAGE EXTERNAL")))))

(defn- protected-source-type [alias]
  (str "(" alias ".sensitive_fields <> '[]'::jsonb OR " alias ".private_fields <> '[]'::jsonb "
       "OR EXISTS (SELECT 1 FROM jsonb_array_elements(" alias ".blob_fields) AS f "
       "WHERE f->>'subject_key' IS NOT NULL))"))

(defn- source-content-protection-installed? [connectable name]
  (= 2 (:n (db/query-one connectable ["SELECT count(*) AS n FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = ? AND NOT t.tgisinternal AND
         ((c.relname = 'events' AND t.tgname = 'protect_external_source') OR
          (c.relname = 'event_types' AND t.tgname = 'protect_existing_external_sources'))"
                                      (str "bc_" name)]))))

(defn- ensure-source-content-protection!
  "§240: an external event's source content redacted when its type has
  protected fields, the stored ones scrubbed once, under a lock fencing
  writers of events and their types."
  [ds major name schema]
  (when-not (source-content-protection-installed? ds name)
    (jdbc/with-transaction [tx ds]
      (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtextextended(?, 0))"
                        (str "source_content_protection:" name)])
      (when-not (source-content-protection-installed? tx name)
        (db/execute-script! tx (str "LOCK TABLE " schema ".event_types, " schema ".events IN SHARE ROW EXCLUSIVE MODE; "
                                    "DROP TRIGGER IF EXISTS protect_external_source ON " schema ".events; "
                                    "DROP TRIGGER IF EXISTS protect_existing_external_sources ON " schema ".event_types;"))
        (db/execute-script! tx (str (function-ddl major "protect_external_source" name) ";
        CREATE TRIGGER protect_external_source BEFORE INSERT OR UPDATE ON " schema ".events
            FOR EACH ROW WHEN (NEW.origin_kind = 'external_triggered'
                AND NEW.origin_source_content IS DISTINCT FROM '[redacted]')
            EXECUTE FUNCTION " schema ".protect_external_source();
        " (function-ddl major "protect_existing_external_sources" name) ";
        CREATE TRIGGER protect_existing_external_sources AFTER INSERT OR UPDATE ON " schema ".event_types
            FOR EACH ROW EXECUTE FUNCTION " schema ".protect_existing_external_sources();"))
        (db/execute-script! tx (str "UPDATE " schema ".events e SET origin_source_content = '[redacted]' "
                                    "FROM " schema ".event_types et WHERE e.event_type_name = et.name "
                                    "AND e.origin_kind = 'external_triggered' AND " (protected-source-type "et") " "
                                    "AND e.origin_source_content IS DISTINCT FROM '[redacted]'"))))))

;; --- the scoping tags of §275 -------------------------------------------------------

(def ^:private scoping-tags-marker "scoping_tags v3")

(defn- command-proposal-tags-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".command_proposal_tags (
            tag_key TEXT NOT NULL,
            tag_value TEXT NOT NULL,
            command_type_name TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            proposal_id TEXT NOT NULL,
            PRIMARY KEY (tag_key, tag_value, proposal_id)
        )"))

(defn- parked-delivery-tags-table-ddl [schema]
  (str "CREATE TABLE IF NOT EXISTS " schema ".parked_delivery_tags (
            tag_key TEXT NOT NULL,
            tag_value TEXT NOT NULL,
            kind TEXT NOT NULL,
            target_bounded_context TEXT,
            target_command_type TEXT,
            access_token_id TEXT,
            first_failed_at TIMESTAMPTZ NOT NULL,
            delivery_id TEXT NOT NULL,
            PRIMARY KEY (tag_key, tag_value, delivery_id)
        )"))

(defn- command-proposal-trigger-ddl [schema]
  (str "DROP TRIGGER IF EXISTS command_proposals_sync_tags ON " schema ".command_proposals;
         CREATE TRIGGER command_proposals_sync_tags
             AFTER INSERT OR UPDATE OR DELETE ON " schema ".command_proposals
             FOR EACH ROW EXECUTE FUNCTION " schema ".sync_command_proposal_tags()"))

(defn- parked-delivery-trigger-ddl [schema]
  (str "DROP TRIGGER IF EXISTS parked_deliveries_sync_tags ON " schema ".parked_deliveries;
         CREATE TRIGGER parked_deliveries_sync_tags
             AFTER INSERT OR UPDATE OR DELETE ON " schema ".parked_deliveries
             FOR EACH ROW EXECUTE FUNCTION " schema ".sync_parked_delivery_tags()"))

(def ^:private parked-hydration-predicate
  "(p.kind IN ('cross_context_route', 'deadline') OR (p.request_json ? 'payload'))")

(defn- command-proposal-expected-tags-expr [schema]
  (str "COALESCE(
            (SELECT " schema ".extract_plain_tags(ct.tag_mappings, p.payload)
               FROM " schema ".command_types ct
              WHERE ct.name = p.command_type_name),
            '[]'::jsonb
        )"))

(defn- parked-delivery-expected-tags-expr [schema this-bc-literal]
  (str "COALESCE(
            CASE
                WHEN p.kind IN ('cross_context_route', 'deadline')
                     AND p.target_bounded_context = " this-bc-literal " THEN
                    (SELECT " schema ".extract_plain_tags(ct.tag_mappings, p.request_json::text)
                       FROM " schema ".command_types ct
                      WHERE ct.name = p.target_command_type)
                WHEN p.kind = 'external_event'
                     AND p.access_token_id IS NOT NULL
                     AND (p.request_json ? 'payload') THEN
                    (SELECT " schema ".extract_plain_tags(et.tag_mappings, (p.request_json->'payload')::text)
                       FROM " schema ".access_tokens tok
                       JOIN " schema ".event_types et ON et.name = tok.event_type_name
                      WHERE tok.id = p.access_token_id
                        AND tok.kind = 'external_event')
                WHEN p.kind = 'command_trigger'
                     AND p.access_token_id IS NOT NULL
                     AND (p.request_json ? 'payload') THEN
                    (SELECT " schema ".extract_plain_tags(ct.tag_mappings, (p.request_json->'payload')::text)
                       FROM " schema ".access_tokens tok
                       JOIN " schema ".command_types ct ON ct.name = tok.command_type_name
                      WHERE tok.id = p.access_token_id
                        AND tok.kind = 'command')
                ELSE '[]'::jsonb
            END,
            '[]'::jsonb
        )"))

(defn- ensure-scoping-tags!
  "§275: the tags pending proposals and parked deliveries are scoped by,
  kept in child tables by triggers. A parent without them gets the column,
  the table and the trigger, its rows' tags derived with the type's plain
  mappings; one whose functions are outdated gets its tags derived again,
  and stray child rows cleaned up."
  [ds major name schema]
  (jdbc/with-transaction [tx ds]
    (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint)" (str "skilj_cp_scoping_tags:" schema)])
    (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint)" (str "skilj_pd_scoping_tags:" schema)])
    (let [marker (str "%" scoping-tags-marker "%")
          {:keys [fn_extract_ok fn_sync_cp_ok fn_sync_pd_ok cp_parent_ok cp_objects_ok pd_parent_ok pd_objects_ok]}
          (db/query-one tx ["SELECT
            COALESCE((
                SELECT p.prosrc LIKE ?
                   AND p.proconfig IS NOT DISTINCT FROM ARRAY['extra_float_digits=1']
                  FROM pg_proc p
                 WHERE p.oid = to_regprocedure(?)
            ), false) AS fn_extract_ok,
            COALESCE((
                SELECT p.prosrc LIKE ?
                   AND p.proconfig IS NULL
                  FROM pg_proc p
                 WHERE p.oid = to_regprocedure(?)
            ), false) AS fn_sync_cp_ok,
            COALESCE((
                SELECT p.prosrc LIKE ?
                   AND p.proconfig IS NULL
                  FROM pg_proc p
                 WHERE p.oid = to_regprocedure(?)
            ), false) AS fn_sync_pd_ok,
            to_regclass(?) IS NOT NULL AS cp_parent_ok,
            to_regclass(?) IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_attribute a
                     WHERE a.attrelid = to_regclass(?) AND a.attname = 'tags' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_trigger t
                     WHERE t.tgrelid = to_regclass(?) AND t.tgname = 'command_proposals_sync_tags'
                       AND NOT t.tgisinternal
                ) AS cp_objects_ok,
            to_regclass(?) IS NOT NULL AS pd_parent_ok,
            to_regclass(?) IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_attribute a
                     WHERE a.attrelid = to_regclass(?) AND a.attname = 'tags' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_trigger t
                     WHERE t.tgrelid = to_regclass(?) AND t.tgname = 'parked_deliveries_sync_tags'
                       AND NOT t.tgisinternal
                ) AS pd_objects_ok"
                            marker (str schema ".extract_plain_tags(jsonb, text)")
                            marker (str schema ".sync_command_proposal_tags()")
                            marker (str schema ".sync_parked_delivery_tags()")
                            (str schema ".command_proposals")
                            (str schema ".command_proposal_tags") (str schema ".command_proposals")
                            (str schema ".command_proposals")
                            (str schema ".parked_deliveries")
                            (str schema ".parked_delivery_tags") (str schema ".parked_deliveries")
                            (str schema ".parked_deliveries")])
          cp-backfill? (and cp_parent_ok (not cp_objects_ok))
          cp-repair? (and cp_parent_ok cp_objects_ok (not fn_extract_ok))
          pd-backfill? (and pd_parent_ok (not pd_objects_ok))
          pd-repair? (and pd_parent_ok pd_objects_ok (or (not fn_extract_ok) (not fn_sync_pd_ok)))]
      (when-not (and fn_extract_ok fn_sync_cp_ok fn_sync_pd_ok
                     (not cp-backfill?) (not cp-repair?) (not pd-backfill?) (not pd-repair?))
        (when-not fn_extract_ok (db/execute-script! tx (function-ddl major "extract_plain_tags" name)))
        (when-not fn_sync_cp_ok (db/execute-script! tx (function-ddl major "sync_command_proposal_tags" name)))
        (when-not fn_sync_pd_ok (db/execute-script! tx (function-ddl major "sync_parked_delivery_tags" name)))
        (let [cp-expected (command-proposal-expected-tags-expr schema)]
          (cond
            cp-backfill?
            (db/execute-script! tx (str "LOCK TABLE " schema ".command_proposals IN SHARE ROW EXCLUSIVE MODE;
             ALTER TABLE " schema ".command_proposals
                 ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '[]'::jsonb;
             " (command-proposal-tags-table-ddl schema) ";
             UPDATE " schema ".command_proposals p
                SET tags = " cp-expected ";
             DELETE FROM " schema ".command_proposal_tags;
             INSERT INTO " schema ".command_proposal_tags
                 (tag_key, tag_value, command_type_name, status, created_at, proposal_id)
             SELECT DISTINCT t->>'key', t->>'value', p.command_type_name, p.status, p.created_at, p.id
               FROM " schema ".command_proposals p,
                    jsonb_array_elements(p.tags) AS t
              WHERE jsonb_typeof(t->'value') = 'string'
                AND t->>'key' IS NOT NULL
             ON CONFLICT (tag_key, tag_value, proposal_id) DO NOTHING;
             " (command-proposal-trigger-ddl schema)))
            cp-repair?
            (db/execute-script! tx (str "LOCK TABLE " schema ".command_proposals IN SHARE ROW EXCLUSIVE MODE;
             UPDATE " schema ".command_proposals p
                SET tags = " cp-expected "
              WHERE p.tags IS DISTINCT FROM " cp-expected ";"))))
        (let [pd-expected (parked-delivery-expected-tags-expr schema (sql-literal name))]
          (cond
            pd-backfill?
            (db/execute-script! tx (str "LOCK TABLE " schema ".parked_deliveries IN SHARE ROW EXCLUSIVE MODE;
             ALTER TABLE " schema ".parked_deliveries
                 ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '[]'::jsonb;
             " (parked-delivery-tags-table-ddl schema) ";
             UPDATE " schema ".parked_deliveries p
                SET tags = " pd-expected ";
             DELETE FROM " schema ".parked_delivery_tags;
             INSERT INTO " schema ".parked_delivery_tags
                 (tag_key, tag_value, kind, target_bounded_context, target_command_type, access_token_id, first_failed_at, delivery_id)
             SELECT DISTINCT t->>'key', t->>'value', p.kind, p.target_bounded_context,
                             p.target_command_type, p.access_token_id, p.first_failed_at, p.id
               FROM " schema ".parked_deliveries p,
                    jsonb_array_elements(p.tags) AS t
              WHERE jsonb_typeof(t->'value') = 'string'
                AND t->>'key' IS NOT NULL
             ON CONFLICT (tag_key, tag_value, delivery_id) DO NOTHING;
             " (parked-delivery-trigger-ddl schema)))
            pd-repair?
            (db/execute-script! tx (str "LOCK TABLE " schema ".parked_deliveries IN SHARE ROW EXCLUSIVE MODE;
             UPDATE " schema ".parked_deliveries p
                SET tags = " pd-expected "
              WHERE p.tags IS DISTINCT FROM " pd-expected ";
             " (when-not fn_sync_pd_ok
                 (str "DELETE FROM " schema ".parked_delivery_tags t
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM " schema ".parked_deliveries p
                       WHERE p.id = t.delivery_id
                         AND " parked-hydration-predicate "
                  );"))))))))))

(defn- drop-events-by-tags-index!
  "The GIN index on `events.tags` an older skilj kept, which the tag
  dictionary replaced (§245), dropped without blocking writes."
  [ds schema]
  (let [index (str schema ".events_by_tags")]
    (when (:e (db/query-one ds ["SELECT to_regclass(?) IS NOT NULL AS e" index]))
      (exec! ds (str "DROP INDEX CONCURRENTLY IF EXISTS " index)))))

(defonce ^:private current-contexts (atom #{}))

(defn make-current!
  "skilj's `make_bounded_context_current`: the patches a bounded context
  needs before a command or a read touches it, which a context an older
  instance created during a rolling deploy (§200) gets on first touch."
  [ds {:keys [name created_at]}]
  (let [schema (db/schema-ident name)
        major (db/server-major ds)]
    (add-column! ds schema "projections" "owner_tag_key" "TEXT")
    (add-column! ds schema "commands" "consistency_query" "JSONB NOT NULL DEFAULT '[]'")
    (ensure-event-tags-index! ds schema)
    (ensure-blind-tags-table! ds schema)
    (ensure-encryption-key-provider-columns! ds schema)
    (ensure-payload-limit-columns! ds schema)
    (ensure-blob-tables! ds schema)
    (doseq [table ["event_types" "command_types"]]
      (add-column! ds schema table "blob_fields" "JSONB NOT NULL DEFAULT '[]'"))
    (add-column! ds schema "event_types" "private_fields" "JSONB NOT NULL DEFAULT '[]'")
    (add-column! ds schema "command_types" "private_fields" "JSONB NOT NULL DEFAULT '[]'")
    (ensure-source-content-protection! ds major name schema)
    (ensure-scoping-tags! ds major name schema)
    (drop-events-by-tags-index! ds schema)
    (swap! current-contexts conj [name (str created_at)])
    nil))

(defn ensure-current!
  "`make-current!` once per bounded context (by name and creation) in this
  process, as skilj's `ensure_bounded_context_current`."
  [ds {:keys [name created_at] :as context}]
  (when-not (contains? @current-contexts [name (str created_at)])
    (make-current! ds context)))

;; --- ensure_bounded_context_constraints ---------------------------------------------

(defn- ensure-sequence-identity!
  "The `sequence` table's singleton key and true-only check, each checked
  on its own."
  [ds schema]
  (let [table (sql-literal (str schema ".sequence"))
        has-key "EXISTS (SELECT 1 FROM pg_constraint p JOIN pg_attribute a
         ON a.attrelid = p.conrelid AND a.attname = 'id' AND NOT a.attisdropped
         WHERE p.conrelid = relation AND p.contype = 'p' AND p.conname = 'sequence_pkey'
         AND p.conkey = ARRAY[a.attnum])"
        has-check "EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = relation
         AND contype = 'c' AND conname = 'sequence_id_check' AND convalidated)"]
    (exec! ds (str "DO $patch$
         DECLARE relation regclass := to_regclass(" table ");
                 existing_key text;
         BEGIN
            IF " has-key " AND " has-check " THEN RETURN; END IF;
            LOCK TABLE " schema ".sequence IN ACCESS EXCLUSIVE MODE;
            IF NOT " has-key " THEN
                SELECT conname INTO existing_key FROM pg_constraint
                    WHERE conrelid = relation AND contype = 'p';
                IF FOUND THEN
                    RAISE EXCEPTION 'cannot install singleton key on %: conflicting primary key %',
                        relation, existing_key USING ERRCODE = '42P16';
                END IF;
                ALTER TABLE " schema ".sequence ADD COLUMN IF NOT EXISTS id boolean NOT NULL DEFAULT true;
                ALTER TABLE " schema ".sequence ADD CONSTRAINT sequence_pkey PRIMARY KEY (id);
            END IF;
            IF NOT " has-check " THEN
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = relation
                           AND contype = 'c' AND conname = 'sequence_id_check') THEN
                    ALTER TABLE " schema ".sequence VALIDATE CONSTRAINT sequence_id_check;
                ELSE
                    ALTER TABLE " schema ".sequence ADD CONSTRAINT sequence_id_check CHECK (id);
                END IF;
            END IF;
         END $patch$"))))

(defn- ensure-event-tag-refs-identity! [ds schema]
  (exec! ds (str "DO $patch$ BEGIN
            IF EXISTS (SELECT 1 FROM pg_class WHERE oid = to_regclass(" (sql-literal (str schema ".event_tag_refs")) ")
                       AND relreplident <> 'f') THEN
                ALTER TABLE " schema ".event_tag_refs REPLICA IDENTITY FULL;
            END IF;
         END $patch$")))

(defn- ensure-status-checks!
  "The status checks, added NOT VALID in a short transaction and then
  validated under the weaker lock: a failed validation leaves the check
  enforcing new writes, and is retried on the next upgrade."
  [ds schema]
  (doseq [[table name :as check] status-checks]
    (exec! ds (add-constraint-patch schema table name (str "ALTER TABLE " schema "." table " ADD " (check-ddl check) " NOT VALID")))
    (exec! ds (str "DO $patch$ BEGIN
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass(" (sql-literal (str schema "." table)) ")
                           AND conname = " (sql-literal name) " AND NOT convalidated) THEN
                    ALTER TABLE " schema "." table " VALIDATE CONSTRAINT " name ";
                END IF;
             END $patch$"))))

;; --- upgrade_bounded_context --------------------------------------------------------

(defn- upgrade-once! [ds {:keys [name] :as context}]
  (let [schema (db/schema-ident name)
        major (db/server-major ds)]
    (ensure-idempotency-keys-table! ds schema)
    (migrate-idempotency-keys-client-id-scoping! ds name schema)
    (add-column! ds schema "projection_state" "owner" "TEXT")
    (add-column! ds schema "projection_rebuild_state" "owner" "TEXT")
    (add-column! ds schema "projection_state" "as_of_sequence" "BIGINT NOT NULL DEFAULT -1")
    (add-column! ds schema "projection_rebuild_state" "as_of_sequence" "BIGINT NOT NULL DEFAULT -1")
    (add-column! ds schema "event_types" "owner_tag_key" "TEXT")
    (add-column! ds schema "access_tokens" "scope" "TEXT")
    (add-column! ds schema "command_types" "owner_tag_key" "TEXT")
    (add-column! ds schema "snapshots" "owner" "TEXT")
    (add-column! ds schema "event_types" "private_fields" "JSONB NOT NULL DEFAULT '[]'")
    (add-column! ds schema "command_types" "private_fields" "JSONB NOT NULL DEFAULT '[]'")
    (add-column! ds schema "projections" "owner_tag_key" "TEXT")
    (add-column! ds schema "projections" "requires_capability" "TEXT")
    (ensure-private-field-grants-table! ds schema)
    (ensure-command-approval-tables! ds schema)
    (ensure-secret-tables! ds schema)
    (ensure-cross-context-route-cursors-table! ds schema)
    (ensure-deadline-cursors-table! ds schema)
    (ensure-deadlines-table! ds schema)
    (ensure-partition-progress-table! ds schema "projection_partition_progress" "projection_name"
                                      (str " REFERENCES " schema ".projections (name)"))
    (ensure-partition-progress-table! ds schema "snapshot_partition_progress" "snapshot_name" "")
    (add-column! ds schema "read_cursors" "checked_out_at" "TIMESTAMPTZ")
    (ensure-external-message-cursors-table! ds schema)
    (ensure-external-message-keys-table! ds schema)
    (ensure-event-read-token-start-from-column! ds schema)
    (ensure-correlation-causation-columns! ds schema)
    (ensure-cross-context-route-retry-columns! ds schema)
    (ensure-parked-deliveries-table! ds schema)
    (migrate-parked-deliveries-dedup-and-unique-index! ds name schema)
    (ensure-registrations-generation! ds major name schema)
    (make-current! ds context)
    (ensure-sequence-identity! ds schema)
    (ensure-event-tag-refs-identity! ds schema)
    (ensure-status-checks! ds schema)))

(defn- lost-a-concurrent-creation?
  "Whether `e` is what creating an object another session created at the
  same time fails with."
  [e]
  (let [e (loop [e e] (cond (instance? SQLException e) e
                            (and e (.getCause ^Throwable e)) (recur (.getCause ^Throwable e))
                            :else nil))]
    (when e
      (let [state (.getSQLState ^SQLException e)
            server (when (instance? PSQLException e) (.getServerErrorMessage ^PSQLException e))]
        (case state
          ("42P07" "42710" "42701" "42723") true
          "23505" (boolean (some-> server .getConstraint (as-> c (or (str/starts-with? c "pg_type_")
                                                                       (str/starts-with? c "pg_class_")))))
          "XX000" (boolean (some-> server .getMessage (str/includes? "concurrently")))
          false)))))

(defn- detached-connection
  "A connection outside the pool, closed when the work on it is done, which
  releases a session advisory lock held on it - so the patches keep every
  pooled connection. A DataSource of the application's own lends one of its
  connections instead."
  ^Connection [ds]
  (if (instance? HikariDataSource ds)
    (let [^HikariDataSource h ds
          props (doto (java.util.Properties.)
                  (cond-> (.getUsername h) (.setProperty "user" (.getUsername h)))
                  (cond-> (.getPassword h) (.setProperty "password" (.getPassword h))))]
      (DriverManager/getConnection (.getJdbcUrl h) props))
    (jdbc/get-connection ds)))

(def ^:private locked-attempts
  "How often the upgrade holding the context's lock runs the sequence again
  while it loses to one still on its first pass. skilj stops at ten; on a
  v0.0.1 context two skilj-clj instances needed up to ten here, as the
  lock holder catches up and arrives second at the next object again. Each
  loss is the other's progress, and the other waits for the lock once it
  loses, so the losses are bounded by the objects one pass creates."
  100)

(defn upgrade-context!
  "skilj's `upgrade_bounded_context`: every patch, in skilj's order, on
  the bounded context `context` (a `bounded_contexts` row). The first pass
  takes no lock; one that loses to another process creating the same
  object runs again holding `skilj_upgrade_bounded_context:<name>` on a
  connection of its own, as often as it loses to one still on its first
  pass (§249)."
  [ds {:keys [name] :as context}]
  (let [first-pass (try (upgrade-once! ds context) ::done
                        (catch Exception e
                          (if (lost-a-concurrent-creation? e) ::lost (throw e))))]
    (when (= ::lost first-pass)
      (with-open [lock (detached-connection ds)]
        (db/query-one lock ["SELECT pg_advisory_lock(hashtext('skilj_upgrade_bounded_context:' || ?)) AS l" name])
        (loop [attempt 1]
          (let [outcome (try (upgrade-once! ds context) ::done
                             (catch Exception e
                               (if (and (< attempt locked-attempts) (lost-a-concurrent-creation? e))
                                 (do (log/debugf "skilj: bounded context %s: another process patched the same object at the same time; patching again: %s"
                                                 name (first (str/split-lines (ex-message e))))
                                     ::lost)
                                 (throw e))))]
            (when (= ::lost outcome) (recur (inc attempt)))))))
    nil))

;; --- indexes built concurrently (§256) ------------------------------------------------

(defn- index [table name key-columns & {:keys [unique predicate]}]
  {:table table :name name :key-columns key-columns :unique (boolean unique) :predicate predicate})

(def ^:private open-proposal-key-predicate "status IN ('pending', 'approving') AND idempotency_key IS NOT NULL")

(def ^:private open-proposal-index
  (index "command_proposals" "command_proposals_open_idempotency"
         ["command_type_name" "metadata_client_id" "idempotency_key"] :unique true :predicate open-proposal-key-predicate))

(def ^:private open-proposal-index-expression
  "((status = ANY (ARRAY['pending'::text, 'approving'::text])) AND (idempotency_key IS NOT NULL))")

(def ^:private managed-indexes
  "skilj's MANAGED_INDEXES: `[index replaced-index]`."
  [[open-proposal-index (assoc open-proposal-index :name "command_proposals_pending_idempotency"
                               :predicate "status = 'pending' AND idempotency_key IS NOT NULL")]
   [(index "deadlines" "deadlines_claimable" ["fire_at"] :predicate "status IN ('pending', 'firing')")
    (index "deadlines" "deadlines_due" ["fire_at"] :predicate "status = 'pending'")]
   [(index "encryption_keys" "encryption_keys_by_subject" ["subject_key" "subject_value"])]
   [(index "command_proposals" "command_proposals_by_type_status_order" ["command_type_name" "status" "created_at" "id"])]
   [(index "command_proposals" "command_proposals_by_type_order" ["command_type_name" "created_at" "id"])]
   [(index "command_proposal_tags" "command_proposal_tags_by_type_status_order"
           ["tag_key" "tag_value" "command_type_name" "status" "created_at" "proposal_id"])]
   [(index "command_proposal_tags" "command_proposal_tags_by_type_order"
           ["tag_key" "tag_value" "command_type_name" "created_at" "proposal_id"])]
   [(index "command_proposal_tags" "command_proposal_tags_by_proposal" ["proposal_id"])]
   [(index "parked_deliveries" "parked_deliveries_by_target_order"
           ["kind" "target_bounded_context" "target_command_type" "first_failed_at" "id"]
           :predicate "kind IN ('cross_context_route', 'deadline')")]
   [(index "parked_deliveries" "parked_deliveries_by_token_order" ["access_token_id" "kind" "first_failed_at" "id"]
           :predicate "access_token_id IS NOT NULL AND (request_json ? 'payload')")]
   [(index "parked_delivery_tags" "parked_delivery_tags_by_target_order"
           ["tag_key" "tag_value" "kind" "target_bounded_context" "target_command_type" "first_failed_at" "delivery_id"]
           :predicate "kind IN ('cross_context_route', 'deadline')")]
   [(index "parked_delivery_tags" "parked_delivery_tags_by_token_order"
           ["tag_key" "tag_value" "access_token_id" "kind" "first_failed_at" "delivery_id"]
           :predicate "access_token_id IS NOT NULL")]
   [(index "parked_delivery_tags" "parked_delivery_tags_by_delivery" ["delivery_id"])]])

(defn- create-index-sql [{:keys [table name key-columns unique predicate]} schema concurrently?]
  (str "CREATE " (when unique "UNIQUE ") "INDEX " (when concurrently? "CONCURRENTLY ") "IF NOT EXISTS " name
       " ON " schema "." table " (" (str/join ", " key-columns) ")" (when predicate (str " WHERE " predicate))))

(defn- pg-array [v] (if (instance? java.sql.Array v) (vec (.getArray ^java.sql.Array v)) (vec v)))

(defn- index-states
  "`{[raw-schema index-name] :valid|:invalid|:foreign}` of the managed
  indexes (and those they replace) in `schemas`: an index skilj's shape
  calls valid or invalid, anything else under its name foreign."
  [connectable schemas]
  (let [names (into-array String (distinct (mapcat (fn [[m r]] (cond-> [(:name m)] r (conj (:name r)))) managed-indexes)))
        rows (db/query connectable ["SELECT n.nspname::text AS schema, i.relname::text AS name, i.relkind::text AS relkind,
                t.relname::text AS table_name, x.indisvalid AS valid, x.indisunique AS is_unique,
                am.amname::text AS amname, x.indnatts::int4 AS natts,
                (x.indexprs IS NULL) AS no_exprs, (x.indpred IS NOT NULL) AS partial,
                ARRAY(SELECT a.attname::text
                        FROM unnest(x.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.attnum
                       ORDER BY k.ord) AS columns
           FROM pg_class i
           JOIN pg_namespace n ON n.oid = i.relnamespace
           LEFT JOIN pg_index x ON x.indexrelid = i.oid
           LEFT JOIN pg_class t ON t.oid = x.indrelid
           LEFT JOIN pg_am am ON am.oid = i.relam
          WHERE n.nspname = ANY(?) AND i.relname = ANY(?)"
                                    (into-array String schemas) names])]
    (into {}
          (for [[m r] managed-indexes, spec (cond-> [m] r (conj r)), row rows :when (= (:name row) (:name spec))]
            (let [shaped (and (= "i" (:relkind row)) (= (:table spec) (:table_name row)) (= "btree" (:amname row))
                              (= (count (:key-columns spec)) (:natts row)) (true? (:no_exprs row))
                              (= (some? (:predicate spec)) (:partial row)) (= (:unique spec) (:is_unique row))
                              (= (:key-columns spec) (pg-array (:columns row))))]
              [[(:schema row) (:name spec)] (cond (and shaped (true? (:valid row))) :valid shaped :invalid :else :foreign)])))))

(defn- state-of [states raw spec] (if spec (get states [raw (:name spec)] :absent) :absent))

(defn- needs-work? [managed replaced]
  (case managed
    (:absent :invalid) true
    :valid (contains? #{:valid :invalid} replaced)
    :foreign false))

(defn pending-concurrent-index-work
  "The bounded contexts with a managed index to build, rebuild or replace."
  [ds]
  (let [tables (into-array String (distinct (map (comp :table first) managed-indexes)))
        contexts (db/query ds ["SELECT bc.name,
                ARRAY(SELECT c.relname::text FROM pg_class c
                       WHERE c.relnamespace = n.oid AND c.relname = ANY(?)
                         AND c.relkind IN ('r', 'p')) AS present
           FROM bounded_contexts bc
           JOIN pg_namespace n ON n.nspname = 'bc_' || bc.name
          ORDER BY bc.name" tables])
        states (index-states ds (map #(str "bc_" (:name %)) contexts))]
    (vec (for [{:keys [name present]} contexts
               :let [raw (str "bc_" name) present (set (pg-array present))]
               :when (some (fn [[m r]] (and (present (:table m))
                                            (needs-work? (state-of states raw m) (state-of states raw r))))
                           managed-indexes)]
           name))))

(defonce ^:private warned-foreign (atom #{}))

(defn- warn-foreign-once [context index-name]
  (when-not (contains? @warned-foreign [context index-name])
    (swap! warned-foreign conj [context index-name])
    (log/warnf (str "skilj: bounded context %s: an object this release didn't create sits under the name of an index "
                    "it manages (%s); leaving it, and the index it would replace, alone")
               context index-name)))

(defn- table-present? [connectable raw table]
  (:e (db/query-one connectable ["SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = ? AND c.relname = ? AND c.relkind IN ('r', 'p')) AS e" raw table])))

(defn- approval-predicate-matches [connectable raw]
  (:m (db/query-one connectable ["SELECT pg_get_expr(x.indpred, x.indrelid, false) = ? AS m
         FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
         JOIN pg_namespace n ON n.oid = i.relnamespace
         WHERE n.nspname = ? AND i.relname = ?" open-proposal-index-expression raw (:name open-proposal-index)])))

(defn- duplicate-proposal-groups [connectable name]
  (mapv (comp pg-array :ids)
        (db/query connectable [(str "SELECT array_agg(id || ' (' || status || ')' ORDER BY id) AS ids
         FROM " (db/schema-ident name) ".command_proposals
         WHERE " open-proposal-key-predicate "
         GROUP BY command_type_name, metadata_client_id, idempotency_key
         HAVING count(*) > 1
         ORDER BY min(id)")])))

(defn- duplicate-message [groups]
  (str "duplicate open proposals block the upgrade: "
       (str/join ", " (for [ids groups] (str "[" (str/join ", " ids) "]")))
       ". Settle the proposals and retry (docs/deployment.md)"))

(defn schema-upgrade-required [pending]
  (ex-info (str "the database schema needs upgrading before this release can start: " pending)
           {:skilj/error :schema-upgrade-required :pending pending}))

(defn- approval-index-error [context detail]
  (schema-upgrade-required (str "bounded context " context ": " detail)))

(defn- take-index-lock!
  "Takes the session advisory lock `key` on `conn`, polling every 200 ms:
  until the session's `lock_timeout` (none: no limit) runs out, when it
  waits for it with a 1 ms timeout, failing with lock_not_available if it's
  still held. False when `stop?` asks to stop first."
  [conn key lock-wait-ms stop?]
  (let [deadline (when lock-wait-ms (+ (System/currentTimeMillis) lock-wait-ms))]
    (loop []
      (cond
        (:got (db/query-one conn ["SELECT pg_try_advisory_lock(hashtext(?)) AS got" key])) true
        (and deadline (<= deadline (System/currentTimeMillis)))
        (do (db/execute-script! conn "SET lock_timeout = '1ms'")
            (db/query-one conn ["SELECT pg_advisory_lock(hashtext(?)) AS l" key])
            true)
        (stop?) false
        :else (do (Thread/sleep (long (if deadline (min 200 (max 1 (- deadline (System/currentTimeMillis)))) 200)))
                  (recur))))))

(defn- build-index!
  "One managed index, its lock held: dropped first when invalid, built
  concurrently unless valid, and the index it replaces dropped
  concurrently. Whether anything changed."
  [conn name raw schema managed replaced]
  (let [state (state-of (index-states conn [raw]) raw managed)]
    (when (and (= open-proposal-index managed)
               (or (= :foreign state)
                   (and (#{:valid :invalid} state) (not (true? (approval-predicate-matches conn raw))))))
      (throw (approval-index-error name "the replacement index has an unexpected definition")))
    (if (= :foreign state)
      (do (warn-foreign-once name (:name managed)) false)
      (let [dropped (when (= :invalid state)
                      (db/execute-script! conn (str "DROP INDEX CONCURRENTLY IF EXISTS " schema "." (:name managed)))
                      true)
            built (when (not= :valid state)
                    (try (db/execute-script! conn (create-index-sql managed schema true))
                         (catch SQLException e
                           (if (and (= open-proposal-index managed) (= "23505" (.getSQLState e)))
                             (throw (approval-index-error name (duplicate-message (duplicate-proposal-groups conn name))))
                             (throw e))))
                    (let [after (state-of (index-states conn [raw]) raw managed)]
                      (when (not= :valid after)
                        (throw (ex-info (str "index " raw "." (:name managed) " is " (clojure.core/name after)
                                             " after CREATE INDEX CONCURRENTLY")
                                        {:skilj/error :database}))))
                    true)
            replaced-dropped (when replaced
                               (case (state-of (index-states conn [raw]) raw replaced)
                                 (:valid :invalid)
                                 (do (db/execute-script! conn (str "DROP INDEX CONCURRENTLY IF EXISTS " schema "."
                                                                   (:name replaced)))
                                     true)
                                 :foreign (do (warn-foreign-once name (:name replaced)) false)
                                 false))]
        (boolean (or dropped built replaced-dropped))))))

(defn build-concurrent-indexes!
  "skilj's `build_concurrent_indexes_until` for the bounded context `name`:
  each managed index missing or left invalid built with `CREATE INDEX
  CONCURRENTLY` (an invalid one dropped first), and the index it replaces
  dropped concurrently once it's valid - on a connection of its own with no
  statement timeout, one index at a time across instances
  (`skilj_concurrent_index:<schema>.<index>`). `stop?` is asked while
  waiting for that lock. `:up-to-date`, `:changed`, `:skipped` (only a
  foreign object stood in the way) or `:stopped`."
  ([ds name] (build-concurrent-indexes! ds name (constantly false)))
  ([ds name stop?]
   (let [raw (str "bc_" name)
         schema (db/schema-ident name)
         states (index-states ds [raw])
         pending (filterv (fn [[m r]]
                            (when (= :foreign (state-of states raw m)) (warn-foreign-once name (:name m)))
                            (needs-work? (state-of states raw m) (state-of states raw r)))
                          managed-indexes)]
     (if (empty? pending)
       (if (some (fn [[m]] (= :foreign (state-of states raw m))) managed-indexes) :skipped :up-to-date)
       (with-open [conn (detached-connection ds)]
         (db/query-one conn ["SELECT set_config('application_name', ?, false) AS a" "skilj-concurrent-index"])
         (db/execute-script! conn "SET statement_timeout = 0")
         (let [{:keys [lock_timeout ms]}
               (db/query-one conn ["SELECT current_setting('lock_timeout') AS lock_timeout,
                (extract(epoch FROM current_setting('lock_timeout')::interval) * 1000)::float8 AS ms"])
               lock-wait-ms (when (pos? ms) (long ms))]
           (loop [[[managed replaced] & more] pending changed? false]
             (cond
               (nil? managed) (if changed? :changed :up-to-date)
               (not (table-present? conn raw (:table managed))) (recur more changed?)
               (not (take-index-lock! conn (str "skilj_concurrent_index:" schema "." (:name managed)) lock-wait-ms stop?))
               :stopped
               :else
               (do (db/query-one conn ["SELECT set_config('lock_timeout', ?, false) AS l" lock_timeout])
                   (let [changed (build-index! conn name raw schema managed replaced)]
                     (recur more (or changed changed?))))))))))))

(defn- approval-index-status
  "`[state detail]` of a bounded context's open-proposal index: a detail
  when it's foreign, or duplicates block building it."
  [conn name]
  (let [raw (str "bc_" name)]
    (if-not (table-present? conn raw (:table open-proposal-index))
      [:absent nil]
      (let [state (state-of (index-states conn [raw]) raw open-proposal-index)
            [state matches] (if (#{:valid :invalid} state)
                              (let [m (approval-predicate-matches conn raw)]
                                (cond (some? m) [state m]
                                      (not (table-present? conn raw (:table open-proposal-index))) [::gone nil]
                                      :else [:absent true]))
                              [state true])]
        (cond
          (= ::gone state) [:absent nil]
          (or (= :foreign state) (not matches))
          [:foreign (str "bounded context " name ": " (:name open-proposal-index) " has an unexpected definition")]
          (not= :valid state)
          (let [groups (duplicate-proposal-groups conn name)]
            [state (when (seq groups) (str "bounded context " name ": " (duplicate-message groups)))])
          :else [state nil])))))

(defn check-required-approval-indexes!
  "skilj's `check_required_approval_indexes`: refuses (`schema_upgrade_required`)
  a bounded context whose open-proposal index is foreign or blocked by
  duplicates, and with `ready?` one where it isn't valid yet."
  [ds ready?]
  (with-open [conn (jdbc/get-connection ds)]
    (doseq [{:keys [name]} (db/query conn ["SELECT bc.name FROM bounded_contexts bc
         JOIN pg_namespace n ON n.nspname = 'bc_' || bc.name
         JOIN pg_class p ON p.relnamespace = n.oid AND p.relname = 'command_proposals'
             AND p.relkind IN ('r', 'p')
         ORDER BY bc.name"])]
      (let [raw (str "bc_" name)
            status (try (approval-index-status conn name)
                        (catch Exception e
                          (if (table-present? conn raw (:table open-proposal-index)) (throw e) nil)))]
        (when-let [[state detail] status]
          (when detail (throw (schema-upgrade-required detail)))
          (when (and ready? (not= :valid state) (table-present? conn raw (:table open-proposal-index)))
            (throw (approval-index-error name "the open proposal index is missing or invalid"))))))))

;; --- the shape skilj records (§249) ----------------------------------------------------

(def ^:private concurrent-index-specs
  (into {} (for [[m r] managed-indexes, spec (cond-> [m] r (conj r))] [(:name spec) spec])))

(defn shape
  "skilj's `bounded_context_shape`: one sorted line per table, view, column,
  index, constraint, trigger and function (a hash of its body with the
  schema name taken out) of the bounded context `name`, a managed index
  marked invalid or foreign."
  [connectable name]
  (let [raw (str "bc_" name)
        lines (map :line (db/query connectable ["WITH ns AS (SELECT oid FROM pg_namespace WHERE nspname = ?)
         SELECT CASE c.relkind WHEN 'v' THEN 'view ' ELSE 'table ' END || c.relname AS line
           FROM pg_class c WHERE c.relnamespace = (SELECT oid FROM ns)
           AND c.relkind IN ('r', 'p', 'v')
         UNION ALL
         SELECT 'replica identity full on event_tag_refs' FROM pg_class c
           WHERE c.relnamespace = (SELECT oid FROM ns) AND c.relname = 'event_tag_refs'
           AND c.relreplident = 'f'
         UNION ALL
         SELECT 'column ' || c.relname || '.' || a.attname || ' '
             || format_type(a.atttypid, a.atttypmod)
             || CASE WHEN a.attnotnull THEN ' not null' ELSE ' null' END
             || CASE WHEN a.attstorage = t.typstorage THEN ''
                     WHEN a.attstorage = 'p' THEN ' storage plain'
                     WHEN a.attstorage = 'e' THEN ' storage external'
                     WHEN a.attstorage = 'm' THEN ' storage main'
                     WHEN a.attstorage = 'x' THEN ' storage extended'
                     ELSE '' END
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
           JOIN pg_type t ON t.oid = a.atttypid
           WHERE c.relnamespace = (SELECT oid FROM ns) AND c.relkind IN ('r', 'p', 'v')
           AND a.attnum > 0 AND NOT a.attisdropped
         UNION ALL
         SELECT 'index ' || i.relname || ' on ' || t.relname
           FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
           JOIN pg_class t ON t.oid = x.indrelid
           WHERE t.relnamespace = (SELECT oid FROM ns)
         UNION ALL
         SELECT 'constraint ' || con.conname || ' on ' || c.relname || ' (' || con.contype::text || ')'
             || CASE WHEN NOT con.convalidated AND con.contype = 'c'
                         AND (con.conname = ANY(?)
                              OR (c.relname = 'sequence' AND con.conname = 'sequence_id_check'))
                     THEN ' unvalidated' ELSE '' END
           FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid
           WHERE c.relnamespace = (SELECT oid FROM ns) AND con.contype <> 'n'
         UNION ALL
         SELECT 'trigger ' || t.tgname || ' on ' || c.relname
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
           WHERE c.relnamespace = (SELECT oid FROM ns) AND NOT t.tgisinternal
         UNION ALL
         SELECT 'function ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid)
             || ') ' || left(md5(replace(replace(p.prosrc, ?, '@SCHEMA@'), ?, '@SCHEMA@')
                 || COALESCE(chr(10) || 'proconfig:' || (SELECT string_agg(c, ',' ORDER BY c) FROM unnest(p.proconfig) AS c), '')), 12)
           FROM pg_proc p WHERE p.pronamespace = (SELECT oid FROM ns)"
                                                raw (into-array String (map second status-checks))
                                                (db/schema-ident name) raw]))
        index-name (fn [line] (when-let [[_ n] (re-matches #"index (\S+) on \S+" line)] (concurrent-index-specs n)))
        states (when (some index-name lines) (index-states connectable [raw]))]
    (vec (sort (for [line lines]
                 (if-let [spec (index-name line)]
                   (case (state-of states raw spec)
                     :invalid (str line " invalid")
                     :foreign (str line " foreign")
                     line)
                   line))))))

;; --- every bounded context ------------------------------------------------------------

(defn contexts
  "Every bounded context's row, `{:name :created_at}`, sorted by name."
  [connectable]
  (db/query connectable ["SELECT name, created_at FROM bounded_contexts ORDER BY name"]))

(defn- exists? [ds name]
  (some? (db/query-one ds ["SELECT 1 AS e FROM bounded_contexts WHERE name = ?" name])))

(defn upgrade-contexts!
  "What skilj's `build()` does to the bounded contexts before the access
  trail: every listed context's patches, then the approval index check,
  the indexes built concurrently for those that need them (§256), and the
  check again, now requiring the open-proposal index. A context deleted
  meanwhile is skipped (§157). With `:concurrent-indexes? false` (skilj's
  `SchemaChanges::Refuse`) the builds and checks are left to the
  background task."
  ([ds] (upgrade-contexts! ds {}))
  ([ds {:keys [concurrent-indexes?] :or {concurrent-indexes? true}}]
   (doseq [{:keys [name] :as context} (contexts ds)]
     (try (upgrade-context! ds context)
          (catch Exception e
            (when (exists? ds name) (throw e))
            (log/infof "skilj: bounded context %s deleted during startup, skipped: %s" name (ex-message e)))))
   (when concurrent-indexes?
     (check-required-approval-indexes! ds false)
     (doseq [name (pending-concurrent-index-work ds)]
       (try (build-concurrent-indexes! ds name)
            (catch Exception e
              (when (exists? ds name) (throw e)))))
     (check-required-approval-indexes! ds true))))

(defn expected-shape
  "skilj's `expected_bounded_context_shape`: the shape skilj recorded
  (`resources/skilj/sql/bounded_context_shape.txt`, skilj's own file) for a
  server of `major`, a function line's ` N:<hash>` tokens resolved to the
  hash of the highest N at or below `major`, the base hash when there's none."
  [major]
  (vec (for [line (map str/trim (str/split-lines (sql-file "bounded_context_shape.txt")))
             :when (not (or (str/blank? line) (str/starts-with? line "#")))]
         (if-let [[_ base tokens] (re-matches #"(function .* [0-9a-f]{12})((?: \d+:[0-9a-f]{12})+)" line)]
           (let [[_ prefix hash] (re-matches #"(.*) ([0-9a-f]{12})" base)
                 from (->> (re-seq #" (\d+):([0-9a-f]{12})" tokens)
                           (map (fn [[_ n t]] [(parse-long n) t]))
                           (filter #(<= (first %) major))
                           (sort-by first) last second)]
             (str prefix " " (or from hash)))
           line))))
