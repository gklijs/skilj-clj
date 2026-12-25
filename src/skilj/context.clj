(ns skilj.context
  "Bounded contexts: the `bounded_contexts` row and the `bc_<name>` schema
  beside it, provisioned exactly as skilj (Rust) provisions one."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.db :as db]))

(def ^:private do-select-major
  "From this PostgreSQL major on, skilj indexes tags with ON CONFLICT DO SELECT."
  19)

(defn- ddl-template [major]
  (slurp (io/resource (if (>= major do-select-major)
                        "skilj/bounded_context_pg19.sql"
                        "skilj/bounded_context_pg15.sql"))))

(defn provision-ddl
  "Every statement creating `name`'s schema, for a server of `major`."
  [name major]
  (str (str/replace (ddl-template major) "@CONTEXT@" name)
       "\nINSERT INTO " (db/schema-ident name) ".sequence (next_value) VALUES (-1);"
       "\nINSERT INTO " (db/schema-ident name) ".registrations_generation (generation) VALUES (0)"
       " ON CONFLICT (id) DO NOTHING;\n"))

(defn find-context [connectable name]
  (db/query-one connectable ["SELECT name, status, created_at, generation::text AS generation
                              FROM bounded_contexts WHERE name = ?" name]))

(def ^:private required-relations
  "What only a schema at skilj's current shape has. A context missing one was
  provisioned by an older skilj and has to be upgraded by a current one."
  ["event_tag_refs" "event_tag_values" "registrations_generation" "blind_tags"
   "idempotency_keys" "projection_state" "blobs" "blob_bytes" "blob_references" "blob_pins"])

(def ^:private required-columns
  "Columns skilj added to tables an older skilj already created, as
  `[table column]`."
  [["projection_partition_progress" "partition_count"]
   ["snapshot_partition_progress" "partition_count"]])

(defn check-shape!
  "Refuses a bounded context whose schema predates the shape this port writes."
  [connectable name]
  (let [schema (str "bc_" name)
        missing (remove #(:e (db/query-one connectable
                                            ["SELECT to_regclass(?) IS NOT NULL AS e"
                                             (str (db/schema-ident name) "." %)]))
                        required-relations)
        missing (into (vec missing)
                      (keep (fn [[table column]]
                              (when-not (:e (db/query-one connectable
                                                          ["SELECT EXISTS (SELECT 1 FROM information_schema.columns
                                                            WHERE table_schema = ? AND table_name = ? AND column_name = ?) AS e"
                                                           schema table column]))
                                (str table "." column))))
                      required-columns)]
    (when (seq missing)
      (throw (ex-info (str "bounded context " name " was provisioned by an older skilj ("
                           schema " lacks " (str/join ", " missing)
                           "); start a current skilj (Rust) against it once to upgrade it")
                      {:skilj/error :outdated-bounded-context :bounded-context name
                       :missing (vec missing)})))))

(defn blob-storage-outdated?
  "Whether `name`'s `blob_bytes.bytes` isn't on `STORAGE EXTERNAL` yet: a
  context provisioned before skilj set it (docs/architecture.md §279), whose
  bytes Postgres compresses, so each megabyte a read slices off is
  decompressed from the start again."
  [connectable name]
  (not (:e (db/query-one connectable
                         ["SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(?)
                             AND attname = 'bytes' AND attnum > 0 AND NOT attisdropped
                             AND attstorage = 'e') AS e"
                          (str (db/schema-ident name) ".blob_bytes")]))))

(defn ensure-blob-storage!
  "Sets `name`'s `blob_bytes.bytes` to `STORAGE EXTERNAL` when it isn't yet,
  as skilj's `ensure_blob_tables` does at startup (§279). Only the column's
  metadata changes: stored rows stay as they are, still readable, so the
  `ACCESS EXCLUSIVE` lock it takes waits for the transactions on
  `blob_bytes` and is released at once. A context already on it takes no
  lock."
  [ds name]
  (when (blob-storage-outdated? ds name)
    (db/execute! ds [(str "ALTER TABLE " (db/schema-ident name)
                          ".blob_bytes ALTER COLUMN bytes SET STORAGE EXTERNAL")])))

(defn ensure-context!
  "The bounded context `name`, created (by the system, as skilj's own startup
  creates the contexts an application declares, or by the superadmin Role
  `creator-role-id`) when it doesn't exist. One that exists is checked
  against the shape this port writes, and its blob storage brought up to it."
  [ds name & [creator-role-id]]
  (when-not (db/valid-context-name? name)
    (throw (ex-info (str "invalid bounded context name " (pr-str name)
                         ": a lowercase letter, then lowercase letters, digits or _, at most 40")
                    {:skilj/error :invalid-bounded-context-name :name name})))
  (or (when-let [existing (find-context ds name)]
        (check-shape! ds name)
        (ensure-blob-storage! ds name)
        existing)
      (let [created (jdbc/with-transaction [tx ds]
                      (when (db/query-one tx ["INSERT INTO bounded_contexts
                                               (name, status, created_at, created_by_kind, created_by_role_id)
                                               VALUES (?, 'active', now(), ?, ?)
                                               ON CONFLICT (name) DO NOTHING RETURNING name"
                                              name (if creator-role-id "superadmin" "system") creator-role-id])
                        (db/execute! tx ["SET LOCAL check_function_bodies = false"])
                        (db/execute-script! tx (provision-ddl name (db/server-major tx)))
                        true))]
        (when created (db/notify-registration-changed! ds))
        (let [row (find-context ds name)]
          (check-shape! ds name)
          row))))
