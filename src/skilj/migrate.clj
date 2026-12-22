(ns skilj.migrate
  "skilj's global migrations, applied the way sqlx applies them for skilj
  (Rust): the same files, recorded in `_sqlx_migrations` with the same
  checksums, under the same advisory lock. A database migrated by either is
  migrated for both."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.db :as db])
  (:import (java.security MessageDigest)
           (java.sql Connection)
           (java.util.zip CRC32)))

(def migration-files
  "In order. Copied verbatim from skilj-core/migrations; never edit them, or
  their checksums stop matching what Rust recorded."
  ["0001_init.sql"
   "0002_add_bounded_context_template.sql"
   "0003_add_bounded_context_dispatch_template.sql"
   "0004_add_role_access_mapping_scope.sql"
   "0005_add_role_access_mappings_by_bounded_context.sql"
   "0006_add_skilj_epoch.sql"
   "0007_add_role_access_mapping_capabilities.sql"
   "0008_add_encryption_master_key.sql"
   "0009_add_blob_deletions.sql"
   "0010_add_skilj_schema_compatibility.sql"
   "0011_bind_encryption_key_assignments.sql"
   "0012_add_role_identity_subject_key.sql"])

(def schema-level
  "skilj's SCHEMA_LEVEL this port reads and writes."
  2)

(def upgraded-by "skilj-clj 0.1.0")

(defn- migration [file]
  (let [[_ version description] (re-matches #"(\d+)_(.*)\.sql" file)
        bytes (with-open [in (io/input-stream (io/resource (str "skilj/migrations/" file)))]
                (.readAllBytes in))]
    {:version (parse-long version)
     :description (str/replace description "_" " ")
     :sql (String. ^bytes bytes "UTF-8")
     :checksum (.digest (MessageDigest/getInstance "SHA-384") bytes)}))

(defn migrations [] (mapv migration migration-files))

(defn sqlx-lock-id
  "sqlx's advisory lock key for a database: 0x3d32ad9e times the CRC-32 of
  its name."
  [database-name]
  (let [crc (CRC32.)]
    (.update crc (.getBytes ^String database-name "UTF-8"))
    (* 0x3d32ad9e (.getValue crc))))

(defn- relation-exists? [conn name]
  (:e (db/query-one conn ["SELECT to_regclass(?) IS NOT NULL AS e" name])))

(defn- check-compatibility!
  "Refuses a database a newer skilj declared this level too old for, as skilj
  itself does (`schema_too_new`)."
  [conn known-versions]
  (let [recorded (when (relation-exists? conn "skilj_schema_compatibility")
                   (db/query-one conn ["SELECT level, min_compatible_level, upgraded_by
                                        FROM skilj_schema_compatibility WHERE id = 1"]))
        unknown (when (relation-exists? conn "_sqlx_migrations")
                  (->> (db/query conn ["SELECT version FROM _sqlx_migrations ORDER BY version"])
                       (map :version)
                       (remove (set known-versions))))]
    (cond
      (and recorded (> (:min_compatible_level recorded) schema-level))
      (throw (ex-info (str "the database was upgraded by " (:upgraded_by recorded)
                           ", which requires schema level " (:min_compatible_level recorded)
                           "; this release is at level " schema-level)
                      {:skilj/error :schema-too-new :recorded recorded}))

      (and (nil? recorded) (seq unknown))
      (throw (ex-info (str "the database has migration " (first unknown)
                           " this release doesn't know, and no compatibility level")
                      {:skilj/error :schema-too-new :unknown unknown})))))

(defn- apply-migration! [^Connection conn {:keys [version description sql checksum]}]
  (let [started (System/nanoTime)]
    (jdbc/with-transaction [tx conn]
      (db/execute-script! tx sql)
      (db/execute! tx ["INSERT INTO _sqlx_migrations
                        (version, description, success, checksum, execution_time)
                        VALUES (?, ?, TRUE, ?, ?)"
                       version description checksum (- (System/nanoTime) started)]))))

(defn migrate!
  "Brings the global schema up to date. Safe to run concurrently with other
  skilj instances, Rust or Clojure."
  [ds]
  (with-open [^Connection conn (jdbc/get-connection ds)]
    (let [database (:d (db/query-one conn ["SELECT current_database() AS d"]))
          lock-id (sqlx-lock-id database)
          all (migrations)]
      (check-compatibility! conn (map :version all))
      (db/execute! conn ["SELECT pg_advisory_lock(?)" lock-id])
      (try
        (db/execute! conn ["CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                              version BIGINT PRIMARY KEY,
                              description TEXT NOT NULL,
                              installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
                              success BOOLEAN NOT NULL,
                              checksum BYTEA NOT NULL,
                              execution_time BIGINT NOT NULL)"])
        (let [applied (into {} (map (juxt :version identity))
                            (db/query conn ["SELECT version, success, checksum FROM _sqlx_migrations"]))]
          (when-let [dirty (first (filter (complement :success) (vals applied)))]
            (throw (ex-info (str "migration " (:version dirty) " is partially applied")
                            {:skilj/error :dirty-migration :version (:version dirty)})))
          (doseq [{:keys [version checksum] :as m} all]
            (if-let [done (applied version)]
              (when-not (java.util.Arrays/equals ^bytes checksum ^bytes (:checksum done))
                (throw (ex-info (str "migration " version " was applied with a different checksum")
                                {:skilj/error :migration-mismatch :version version})))
              (apply-migration! conn m))))
        (finally
          (db/execute! conn ["SELECT pg_advisory_unlock(?)" lock-id]))))))

(defn record-schema-level!
  "Records this level, never lowering one a newer release recorded - skilj's
  `record_schema_level`."
  [ds]
  (db/execute! ds ["INSERT INTO skilj_schema_compatibility
                    (id, level, min_compatible_level, upgraded_by, upgraded_at)
                    VALUES (1, ?, ?, ?, now())
                    ON CONFLICT (id) DO UPDATE SET level = EXCLUDED.level,
                      min_compatible_level = EXCLUDED.min_compatible_level,
                      upgraded_by = EXCLUDED.upgraded_by, upgraded_at = EXCLUDED.upgraded_at
                    WHERE skilj_schema_compatibility.level < EXCLUDED.level
                       OR (skilj_schema_compatibility.level = EXCLUDED.level
                           AND skilj_schema_compatibility.min_compatible_level
                               < EXCLUDED.min_compatible_level)"
                   schema-level schema-level upgraded-by]))
