(ns skilj.preflight
  "skilj's upgrade preflight and explicit migration (docs/architecture.md
  §249, skilj's `skilj::preflight`): `inspect` reports, reading only, what
  startup would change in a database - the global migrations, the schema
  level, the admin context's access trail, and each bounded context against
  the shape skilj recorded (`skilj.upgrade/expected-shape`) with the rows
  its patches rewrite and the locks they take - in one REPEATABLE READ, READ
  ONLY snapshot; `migrate!` does what startup does to the schema and
  nothing else, for a deploy job ahead of the instances.

  A report is laid out as skilj's `PreflightReport` (`report-json` writes
  it as skilj serializes it), so one database reads the same from either."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.access :as access]
            [skilj.db :as db]
            [skilj.json :as json]
            [skilj.migrate :as migrate]
            [skilj.reads :as reads]
            [skilj.upgrade :as upgrade])
  (:import (java.sql Connection SQLException)
           (java.time Instant ZoneOffset)))

(def report-format "skilj's `REPORT_FORMAT`." 1)

;; --- the shape diff ----------------------------------------------------------------------

(defn- lazy?
  "A column added on first use, not at startup (§104)."
  [line]
  (some #(str/starts-with? line %) ["column event_types.registered_by_version "
                                     "column command_types.registered_by_version "
                                     "column projections.registered_by_version "]))

(defn- shape-key
  "A shape line without what may differ while the object is the same one:
  a check's ` unvalidated`, a column's storage, a function's hash."
  [line]
  (cond
    (str/ends-with? line " unvalidated") (subs line 0 (- (count line) (count " unvalidated")))
    (str/starts-with? line "column ")
    (or (some (fn [suffix] (when (str/ends-with? line suffix) (subs line 0 (- (count line) (count suffix)))))
              [" storage plain" " storage external" " storage main" " storage extended"])
        line)
    (str/starts-with? line "function ") (subs line 0 (or (str/last-index-of line " ") (count line)))
    :else line))

(defn- known-drop? [key]
  (contains? #{"index events_by_tags on events"
               "index parked_deliveries_source_kind_identifier_key on parked_deliveries"
               "table event_tags"}
             key))

(defn- storage-shape-line
  "skilj's `storage_shape_line`: the one column whose storage startup sets."
  [line]
  (when (= line "column blob_bytes.bytes bytea not null") ["blob_bytes" "bytes"]))

(defn- check-shape-line
  "skilj's `check_shape_line`: `[name table]` of a check constraint's line."
  [line]
  (when-let [[_ name table] (re-matches #"constraint (.+) on (.+) \(c\)" line)] [name table]))

(defn- index-line [{:keys [name table]}] (str "index " name " on " table))

(defn- diff-shape
  "skilj's `diff_shape`: the expected lines against the actual ones, as
  `{:missing :outdated :unexpected :drops :lazy}`. Concurrent index work
  (§256) is lazy, but for the open-proposal index, which startup requires;
  a foreign object under a managed index's name is unexpected."
  [expected actual]
  (let [expected-keys (into (sorted-map) (map (juxt shape-key identity)) expected)
        actual-keys (into (sorted-map) (map (juxt shape-key identity)) actual)
        foreign? (fn [spec] (some #(and (str/starts-with? % (str "index " (:name spec) " on ")) (str/ends-with? % " foreign"))
                                  (keys actual-keys)))
        diff (atom {:missing [] :outdated [] :unexpected [] :drops [] :lazy []})
        add! (fn [k line] (swap! diff update k conj line))
        handled (atom #{})]
    (doseq [[managed replaced] @#'upgrade/managed-indexes
            :let [line (index-line managed)]
            :when (contains? expected-keys line)]
      (swap! handled conj line)
      (let [work (if (= "command_proposals_open_idempotency" (:name managed)) :missing :lazy)
            invalid (str line " invalid")]
        (cond
          (contains? actual-keys line) nil
          (contains? actual-keys invalid) (do (add! work invalid) (swap! handled conj invalid))
          (not (foreign? managed)) (add! work line))
        (when replaced
          (let [old (index-line replaced)]
            (doseq [key [old (str old " invalid")]
                    :when (and (contains? actual-keys key) (not (foreign? managed)))]
              (add! :lazy key)
              (swap! handled conj key))))))
    (doseq [[key line] expected-keys
            :when (not (contains? @handled key))]
      (let [actual (get actual-keys key)]
        (cond
          (and (nil? actual) (lazy? line)) (add! :lazy key)
          (nil? actual) (add! :missing key)
          (and (not= actual line) (str/starts-with? line "column ") (nil? (storage-shape-line key))) (add! :unexpected actual)
          (not= actual line) (add! :outdated key))))
    (doseq [key (keys actual-keys)
            :when (not (or (contains? expected-keys key) (contains? @handled key)))]
      (add! (if (known-drop? key) :drops :unexpected) key))
    @diff))

;; --- rewrites and locks -------------------------------------------------------------------

(defn- row-count
  "`{:value :exact}`: an exact count, or the table's `reltuples` estimate
  (nil until it was first vacuumed or analyzed)."
  [conn name table exact?]
  (if exact?
    {:value (:n (db/query-one conn [(str "SELECT count(*) AS n FROM " (db/schema-ident name) ".\""
                                         (str/replace table "\"" "\"\"") "\"")]))
     :exact true}
    (let [estimate (:reltuples (db/query-one conn ["SELECT c.reltuples FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                                                     WHERE n.nspname = ? AND c.relname = ?" (str "bc_" name) table]))]
      {:value (when (and estimate (>= (double estimate) 0.0)) (long estimate)) :exact false})))

(defn- issue? [diff key] (boolean (some #{key} (concat (:missing diff) (:outdated diff)))))

(defn- rewrites
  "skilj's `rewrites`: the patches that rewrite or delete rows, or lock
  writes out while they work through a table, with the lock and the rows."
  [conn name tables diff exact?]
  (let [raw (str "bc_" name)
        rewrite (fn [rewrite-name table lock blocks]
                  {:name rewrite-name :table table :lock lock :blocks blocks :rows (row-count conn name table exact?)})]
    (vec
     (concat
      (when (tables "events")
        (concat
         (when (not= "v" (:k (db/query-one conn ["SELECT c.relkind::text AS k FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                                                   WHERE n.nspname = ? AND c.relname = 'event_tags'" raw])))
           [(rewrite "tag_dictionary" "events" "SHARE ROW EXCLUSIVE" "event writes, while every event's tags are indexed")])
         (when (not= 2 (:n (db/query-one conn ["SELECT count(*) AS n FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                                                JOIN pg_namespace n ON n.oid = c.relnamespace
                                                WHERE n.nspname = ? AND NOT t.tgisinternal AND
                                                ((c.relname = 'events' AND t.tgname = 'protect_external_source') OR
                                                 (c.relname = 'event_types' AND t.tgname = 'protect_existing_external_sources'))" raw])))
           [(rewrite "source_content_scrub" "events" "SHARE ROW EXCLUSIVE"
                     (str "event writes and type registration, while protected external "
                          "source content is replaced by [redacted]"))])))
      (when (tables "parked_deliveries")
        (concat
         (when-not (:e (db/query-one conn ["SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = ? AND indexname = ?) AS e"
                                           raw "parked_deliveries_occurrence_key"]))
           [(rewrite "parked_delivery_dedupe" "parked_deliveries" "SHARE"
                     (str "parked-delivery writes, while duplicates are deleted (all but the newest) "
                          "and parked_deliveries_occurrence_key is built"))])
         (when (or (not (tables "parked_delivery_tags"))
                   (issue? diff "column parked_deliveries.tags jsonb not null")
                   (issue? diff "trigger parked_deliveries_sync_tags on parked_deliveries")
                   (issue? diff "function extract_plain_tags(tag_mappings jsonb, payload_text text)")
                   (issue? diff "function sync_parked_delivery_tags()"))
           [(rewrite "parked_delivery_scoping_tags" "parked_deliveries" "SHARE ROW EXCLUSIVE"
                     "parked-delivery writes, while existing parked deliveries' scoping tags are backfilled and indexed")])))
      (when (and (tables "command_proposals")
                 (or (not (tables "command_proposal_tags"))
                     (issue? diff "column command_proposals.tags jsonb not null")
                     (issue? diff "trigger command_proposals_sync_tags on command_proposals")
                     (issue? diff "function extract_plain_tags(tag_mappings jsonb, payload_text text)")))
        [(rewrite "command_proposal_scoping_tags" "command_proposals" "SHARE ROW EXCLUSIVE"
                  "proposal writes, while existing proposals' scoping tags are backfilled and indexed")])
      (when (and (tables "idempotency_keys")
                 (not (:e (db/query-one conn ["SELECT EXISTS (SELECT 1 FROM information_schema.key_column_usage
                                              WHERE table_schema = ? AND table_name = 'idempotency_keys'
                                              AND constraint_name = 'idempotency_keys_pkey' AND column_name = 'client_id') AS e"
                                             raw]))))
        [(rewrite "idempotency_key_rescope" "idempotency_keys" "ACCESS EXCLUSIVE"
                  "commands with an idempotency key, while the primary key is rebuilt")])))))

(defn concurrent-index-work
  "skilj's `concurrent_index_work`: `[table what]` of a shape line naming
  an index built (or rebuilt) concurrently, or one it replaces."
  [line]
  (let [invalid? (str/ends-with? line " invalid")
        line (cond-> line invalid? (subs 0 (- (count line) (count " invalid"))))]
    (some (fn [[managed replaced]]
            (cond
              (= line (index-line managed))
              [(:table managed) (if invalid?
                                  (str "rebuilds index " (:name managed) " concurrently (a build was interrupted)")
                                  (str "builds index " (:name managed) " concurrently"))]
              (and replaced (= line (index-line replaced)))
              [(:table replaced) (str "drops index " (:name replaced) " concurrently")]))
          @#'upgrade/managed-indexes)))

(defn- lock-rank [mode] (case mode "ACCESS EXCLUSIVE" 3 "SHARE" 2 1))

(defn- ddl-locks
  "skilj's `ddl_locks`: per table, the strongest lock the missing columns,
  indexes and constraints take, what they add, and the concurrent work."
  [conn name diff tables exact?]
  (let [by-table (atom (sorted-map))
        note! (fn [table mode add work]
                (when (tables table)
                  (swap! by-table update table
                         (fn [[m adds works]]
                           (let [m (or m mode)]
                             [(if (> (lock-rank mode) (lock-rank m)) mode m)
                              (cond-> (or adds []) add (conj add))
                              (cond-> (or works []) work (conj work))])))))
        status-check? (fn [table cname] (some (fn [[t n]] (and (= t table) (= n cname))) @#'upgrade/status-checks))]
    (doseq [line (:missing diff)]
      (if (= line "replica identity full on event_tag_refs")
        (note! "event_tag_refs" "ACCESS EXCLUSIVE" nil "sets replica identity FULL")
        (if-let [[table what] (concurrent-index-work line)]
          (note! table "SHARE UPDATE EXCLUSIVE" nil what)
          (condp #(str/starts-with? %2 %1) line
            "column " (let [column (first (str/split (subs line 7) #" "))
                            [table cname] (str/split column #"\." 2)]
                        (when cname (note! table "ACCESS EXCLUSIVE" (str "column " cname) nil)))
            "index " (when-let [[_ iname table] (re-matches #"index (.+?) on (.+)" line)]
                       (note! table "SHARE" (str "index " iname) nil))
            "constraint " (when-let [[_ cname rest] (re-matches #"constraint (.+?) on (.+)" line)]
                            (let [table (first (str/split rest #" "))]
                              (note! table "ACCESS EXCLUSIVE" (str "constraint " cname)
                                     (when (status-check? table cname)
                                       (str "validates constraint " cname " under SHARE UPDATE EXCLUSIVE")))))
            nil))))
    (doseq [line (:outdated diff)]
      (if-let [[cname table] (check-shape-line line)]
        (note! table (if (= table "sequence") "ACCESS EXCLUSIVE" "SHARE UPDATE EXCLUSIVE") nil
               (str "validates constraint " cname))
        (when-let [[table column] (storage-shape-line line)]
          (note! table "ACCESS EXCLUSIVE" nil (str "sets storage external on column " column)))))
    (doseq [line (:lazy diff)]
      (when-let [[table what] (concurrent-index-work line)]
        (note! table "SHARE UPDATE EXCLUSIVE" nil what)))
    (vec (for [[table [mode adds works]] @by-table]
           {:table table :mode mode
            :reason (cond-> (str/join "; " (concat (when (seq adds) [(str "adds " (str/join ", " adds))]) works))
                      (= mode "SHARE UPDATE EXCLUSIVE") (str "; writes go on"))
            :rows (row-count conn name table exact?)}))))

(defn needs-upgrade?
  "Whether startup would change the bounded context the `report` is of."
  [{:keys [missing outdated drops rewrites]}]
  (boolean (or (seq missing) (seq outdated) (seq drops) (seq rewrites))))

(defn context-index-work
  "skilj's `concurrent_index_work` of a bounded context's report."
  [{:keys [missing lazy]}]
  (vec (keep concurrent-index-work (concat missing lazy))))

(defn- inspect-context [conn name expected exact?]
  (let [actual (upgrade/shape conn name)
        tables (set (keep #(when (str/starts-with? % "table ") (subs % 6)) actual))
        diff (diff-shape expected actual)
        missing-schema? (empty? actual)]
    (merge {:name name :schema-missing missing-schema?}
           (select-keys diff [:missing :outdated :unexpected :drops :lazy])
           (if missing-schema?
             {:rewrites [] :locks []}
             {:rewrites (rewrites conn name tables diff exact?)
              :locks (ddl-locks conn name diff tables exact?)}))))

;; --- the admin context -----------------------------------------------------------------

(def ^:private access-event-types
  "skilj's `AccessEventKind::ALL`, by name, in its order."
  ["AccessGranted" "AccessRevoked" "CapabilityGranted" "CapabilityRevoked" "DelegableCapabilitiesSet"
   "AccessBaselined" "PrivateFieldAccessGranted" "PrivateFieldAccessRevoked"])

(def ^:private master-key-event-types
  "skilj's `MasterKeyEventKind::ALL`, by name, in its order."
  ["EncryptionMasterKeyRotated" "EncryptionDataKeysRewrapped" "EncryptionMasterKeyRetired"
   "EncryptionKeyAssigned" "EncryptionKeyDeleted"])

(defn- inspect-admin
  "skilj's `inspect_admin`: whether the admin context exists, its events may
  be `skilj_recorded`, which of its event types startup registers, and how
  many grants get a baseline - unknown while its tag index is patched."
  [conn admin-report unknown]
  (if (or (nil? admin-report) (:schema-missing admin-report))
    {:exists false :origin-kind-widened false :event-types-to-register [] :grants-to-baseline nil}
    (let [widened (boolean (some #(and (str/includes? % "origin_kind") (str/includes? % "skilj_recorded"))
                                 (map :def (db/query conn ["SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
                                                            WHERE conrelid = to_regclass('\"bc_admin\".events') AND contype = 'c'"]))))
          wanted-schemas (into {} (map (juxt first second)) (@#'access/admin-event-types))
          stored (fn [n] (:schema (db/query-one conn ["SELECT schema FROM \"bc_admin\".event_types WHERE name = ?" n])))
          parse #(try (json/read-str %) (catch Exception _ ::unparsable))
          checked (for [n (concat access-event-types master-key-event-types)
                        :let [s (stored n)]]
                    {:name n :stored? (some? s)
                     :up-to-date? (boolean (and s (not= ::unparsable (parse s)) (= (parse s) (parse (wanted-schemas n)))))})
          access-registered (count (filter #(and (:stored? %) (some #{(:name %)} access-event-types)) checked))
          active (db/query conn ["SELECT role_id, bounded_context FROM role_access_mappings WHERE status = 'active'
                                  ORDER BY role_id, bounded_context"])
          baseline (cond
                     (zero? access-registered) (count active)
                     (or (some #(str/includes? % "event_tag") (:missing admin-report))
                         (some #(= "tag_dictionary" (:name %)) (:rewrites admin-report)))
                     (do (swap! unknown conj {:check "access_trail_baseline"
                                              :reason (str "the admin context's tag index is patched first; the grants to baseline "
                                                           "can't be read until then")})
                         nil)
                     :else (count (remove #(access/history-held? conn (:role_id %) (:bounded_context %)) active)))]
      {:exists true :origin-kind-widened widened
       :event-types-to-register (vec (for [c checked :when (not (:up-to-date? c))] (:name c)))
       :grants-to-baseline baseline})))

;; --- the inspection ------------------------------------------------------------------------

(defn- global-migrations
  "`[global refusals]`: the global migrations against the files, as
  skilj's `GlobalMigrations`, and the refusals they give."
  [conn]
  (let [embedded (into (sorted-map) (map (juxt :version identity)) (migrate/migrations))
        applied (migrate/applied-migrations conn)
        global (reduce (fn [g {:keys [version success checksum]}]
                         (let [m (get embedded version)]
                           (cond
                             (nil? m) (update g :unknown conj version)
                             (not success) (update g :failed conj version)
                             (not (java.util.Arrays/equals ^bytes (:checksum m) ^bytes checksum)) (update g :checksum-mismatch conj version)
                             :else (update g :applied conj version))))
                       {:applied [] :pending [] :unknown [] :checksum-mismatch [] :failed []}
                       applied)
        done (set (map :version applied))
        global (assoc global :pending (vec (for [[v m] embedded :when (not (done v))]
                                             {:version v :description (:description m)})))]
    [global
     (vec (concat (for [v (:failed global)]
                    {:code "migration_failed" :detail (str "global migration " v " is recorded as failed; inspect it before rerunning")})
                  (for [v (:checksum-mismatch global)]
                    {:code "migration_checksum_mismatch" :detail (str "global migration " v " differs from the one that was applied")})))]))

(defn- approval-refusal [conn name]
  (let [[state detail] (@#'upgrade/approval-index-status conn name)]
    (when detail
      {:code (if (= :foreign state) "approval_index_foreign" "duplicate_open_proposals") :detail detail})))

(defn- inspect-once
  "One attempt, in one REPEATABLE READ, READ ONLY transaction. A failure
  reading a bounded context comes back as `{::failed e ::context [name
  xmin]}`."
  [ds exact?]
  (with-open [^Connection conn (jdbc/get-connection ds)]
    (.setAutoCommit conn false)
    (try
      (db/execute-script! conn "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
      (let [major (db/server-major conn)
            [global refusals] (global-migrations conn)
            recorded (migrate/recorded-level conn)
            too-new (migrate/compatibility-refusal recorded (:unknown global))
            refusals (cond-> refusals too-new (conj {:code "schema_too_new" :detail (ex-message too-new)}))
            compatibility {:binary-level migrate/schema-level :binary-min-compatible-level migrate/schema-level
                           :recorded (when recorded
                                       {:level (:level recorded) :min-compatible-level (:min_compatible_level recorded)
                                        :upgraded-by (:upgraded_by recorded) :upgraded-at (db/->instant (:upgraded_at recorded))})}
            epoch (if (migrate/relation-exists? conn "skilj_epoch")
                    (let [stored (:epoch (db/query-one conn ["SELECT epoch FROM skilj_epoch WHERE id = 1"]))]
                      {:recorded (some? stored) :changed (boolean (and stored (not= stored (reads/current-epoch conn))))})
                    {:recorded false :changed false})
            names (if (migrate/relation-exists? conn "bounded_contexts")
                    (db/query conn ["SELECT name, xmin::text AS xmin FROM bounded_contexts ORDER BY name"])
                    [])
            expected (upgrade/expected-shape major)
            result (reduce (fn [[reports refusals] {:keys [name xmin]}]
                             (try
                               (let [report (inspect-context conn name expected exact?)
                                     refusals (cond-> refusals
                                                (:schema-missing report)
                                                (conj {:code "bounded_context_schema_missing"
                                                       :detail (str "bounded context " name " is registered but its schema is gone")}))
                                     approval (approval-refusal conn name)]
                                 [(conj reports report) (cond-> refusals approval (conj approval))])
                               (catch Exception e
                                 (reduced {::failed e ::context [name xmin]}))))
                           [[] refusals]
                           names)]
        (if (::failed result)
          result
          (let [[contexts refusals] result
                unknown (atom [])
                admin (inspect-admin conn (first (filter #(= "admin" (:name %)) contexts)) unknown)
                key-assignments (if (migrate/relation-exists? conn "encryption_key_assignments")
                                  (mapv :bounded_context (db/query conn ["SELECT a.bounded_context FROM encryption_key_assignments a
                                                                          JOIN bounded_contexts c ON c.name = a.bounded_context
                                                                          WHERE a.assigned_at < c.created_at ORDER BY a.bounded_context"]))
                                  [])
                upgrade? (or (seq (:pending global))
                             (nil? recorded)
                             (< (:level recorded) migrate/schema-level)
                             (and (= (:level recorded) migrate/schema-level)
                                  (< (:min_compatible_level recorded) migrate/schema-level))
                             (not (:exists admin)) (not (:origin-kind-widened admin))
                             (seq (:event-types-to-register admin))
                             (some needs-upgrade? contexts))]
            {:format report-format :skilj-version migrate/release :server-major major
             :verdict (cond (seq refusals) :refused upgrade? :upgrade-needed :else :up-to-date)
             :refusals refusals :compatibility compatibility :global global :epoch epoch
             :admin-context admin :bounded-contexts contexts :registrations [] :unknown @unknown
             :key-assignments-to-check key-assignments})))
      (finally (.rollback conn) (.setAutoCommit conn true)))))

(def ^:private inspect-attempts "skilj's `INSPECT_ATTEMPTS`." 5)

(defn inspect
  "skilj's `preflight::inspect`: what startup would change in the database
  `ds`, reading only, as a report laid out as skilj's `PreflightReport`
  (kebab-case keys). An attempt that fails on a bounded context deleted, or
  deleted and created again, during it runs again on a fresh snapshot, at
  most five times (§256). `:exact-counts?` counts rows instead of reading
  the planner's estimates."
  ([ds] (inspect ds {}))
  ([ds {:keys [exact-counts?]}]
   (loop [attempt 1]
     (let [result (inspect-once ds exact-counts?)]
       (if-not (::failed result)
         result
         (let [[name xmin] (::context result)
               current (:xmin (db/query-one ds ["SELECT xmin::text AS xmin FROM bounded_contexts WHERE name = ?" name]))]
           (if (or (>= attempt inspect-attempts) (= current xmin))
             (throw (::failed result))
             (recur (inc attempt)))))))))

;; --- what it says ---------------------------------------------------------------------------

(defn summary
  "skilj's `PreflightReport::summary`: what an upgrade would do, in brief."
  [{:keys [refusals global compatibility admin-context bounded-contexts]}]
  (let [{:keys [binary-level binary-min-compatible-level recorded]} compatibility
        patched (map :name (filter needs-upgrade? bounded-contexts))
        indexing (map :name (filter #(seq (context-index-work %)) bounded-contexts))
        parts (concat
               (for [{:keys [code detail]} refusals]
                 (if (#{"duplicate_open_proposals" "approval_index_foreign"} code)
                   (str "refused: " code " (" detail ")")
                   (str "refused: " code)))
               (when (seq (:pending global)) [(str (count (:pending global)) " global migration(s) pending")])
               (when (or (nil? recorded) (< (:level recorded) binary-level))
                 [(str "schema level " binary-level " not recorded yet")])
               (when (and recorded (< (:min-compatible-level recorded) binary-min-compatible-level))
                 [(str "minimum compatible schema level " binary-min-compatible-level " not recorded yet")])
               (cond
                 (not (:exists admin-context)) ["admin bounded context missing"]
                 (or (not (:origin-kind-widened admin-context)) (seq (:event-types-to-register admin-context)))
                 ["admin access trail to set up"])
               (when (seq patched)
                 [(str (count patched) " bounded context(s) to patch: " (str/join ", " patched))])
               (when (seq indexing)
                 [(str (count indexing) " bounded context(s) with indexes to build or drop concurrently: "
                       (str/join ", " indexing))]))]
    (if (seq parts) (str/join "; " parts) "nothing")))

(defn- wire-time
  "skilj's `wire_time::rfc3339_z`: UTC, `Z`, the fraction in threes."
  [^Instant t]
  (let [dt (.atOffset t ZoneOffset/UTC)
        nanos (.getNano dt)]
    (format "%04d-%02d-%02dT%02d:%02d:%02d%sZ" (.getYear dt) (.getMonthValue dt) (.getDayOfMonth dt)
            (.getHour dt) (.getMinute dt) (.getSecond dt)
            (cond (zero? nanos) ""
                  (zero? (mod nanos 1000000)) (format ".%03d" (quot nanos 1000000))
                  (zero? (mod nanos 1000)) (format ".%06d" (quot nanos 1000))
                  :else (format ".%09d" nanos)))))

(defn- rows-json [{:keys [value exact]}] (array-map "value" value "exact" exact))

(defn report->json-value
  "The report as skilj serializes its `PreflightReport`: its fields, in
  their order, snake_case."
  [{:keys [skilj-version server-major verdict refusals compatibility global epoch admin-context
           bounded-contexts registrations unknown key-assignments-to-check] :as report}]
  (let [{:keys [binary-level binary-min-compatible-level recorded]} compatibility]
    (array-map
     "format" (:format report)
     "skilj_version" skilj-version
     "server_major" server-major
     "verdict" (str/replace (name verdict) "-" "_")
     "refusals" (mapv (fn [{:keys [code detail]}] (array-map "code" code "detail" detail)) refusals)
     "compatibility" (array-map "binary_level" binary-level
                                "binary_min_compatible_level" binary-min-compatible-level
                                "recorded" (when recorded
                                             (array-map "level" (:level recorded)
                                                        "min_compatible_level" (:min-compatible-level recorded)
                                                        "upgraded_by" (:upgraded-by recorded)
                                                        "upgraded_at" (wire-time (:upgraded-at recorded)))))
     "global" (array-map "applied" (:applied global)
                         "pending" (mapv (fn [{:keys [version description]}] (array-map "version" version "description" description))
                                         (:pending global))
                         "unknown" (:unknown global)
                         "checksum_mismatch" (:checksum-mismatch global)
                         "failed" (:failed global))
     "epoch" (array-map "recorded" (:recorded epoch) "changed" (:changed epoch))
     "admin_context" (array-map "exists" (:exists admin-context)
                                "origin_kind_widened" (:origin-kind-widened admin-context)
                                "event_types_to_register" (:event-types-to-register admin-context)
                                "grants_to_baseline" (:grants-to-baseline admin-context))
     "bounded_contexts" (mapv (fn [bc]
                                (array-map "name" (:name bc) "schema_missing" (:schema-missing bc)
                                           "missing" (:missing bc) "outdated" (:outdated bc) "unexpected" (:unexpected bc)
                                           "drops" (:drops bc) "lazy" (:lazy bc)
                                           "rewrites" (mapv (fn [r] (array-map "name" (:name r) "table" (:table r) "lock" (:lock r)
                                                                               "blocks" (:blocks r) "rows" (rows-json (:rows r))))
                                                            (:rewrites bc))
                                           "locks" (mapv (fn [l] (array-map "table" (:table l) "mode" (:mode l) "reason" (:reason l)
                                                                            "rows" (rows-json (:rows l))))
                                                         (:locks bc))))
                              bounded-contexts)
     "registrations" (vec registrations)
     "unknown" (mapv (fn [{:keys [check reason]}] (array-map "check" check "reason" reason)) unknown)
     "key_assignments_to_check" key-assignments-to-check)))

(defn report-json
  "The report as pretty JSON, as `serde_json::to_string_pretty` writes skilj's."
  [report]
  (json/write-pretty (report->json-value report) ""))

(defn- rows-text [{:keys [value exact]}]
  (cond (nil? value) "rows unknown (never analyzed)" exact (str value " rows") :else (str "~" value " rows")))

(defn report-text
  "The report as skilj's `PreflightReport` displays itself."
  [{:keys [skilj-version server-major verdict refusals compatibility global epoch admin-context
           bounded-contexts unknown key-assignments-to-check]}]
  (let [out (StringBuilder.)
        line! (fn [& parts] (.append out (str (apply str parts) "\n")))
        {:keys [binary-level recorded]} compatibility]
    (line! "skilj " skilj-version " preflight (PostgreSQL " server-major "): "
           ({:up-to-date "up to date" :upgrade-needed "upgrade needed" :refused "refused"} verdict))
    (doseq [{:keys [code detail]} refusals] (line! "  refused: " code " - " detail))
    (if recorded
      (line! "  schema level " (:level recorded) " (oldest compatible " (:min-compatible-level recorded) "), recorded by "
             (:upgraded-by recorded) "; this release: " binary-level)
      (line! "  no schema level recorded; this release records " binary-level))
    (doseq [{:keys [version description]} (:pending global)] (line! "  global migration " version " pending: " description))
    (when (seq (:unknown global))
      (line! "  global migrations from a newer release: [" (str/join ", " (:unknown global)) "]"))
    (when (:changed epoch) (line! "  the database epoch changed since an instance last ran"))
    (if-not (:exists admin-context)
      (line! "  admin bounded context: created at startup")
      (do (when-not (:origin-kind-widened admin-context) (line! "  admin events: origin_kind check widened"))
          (when (seq (:event-types-to-register admin-context))
            (line! "  admin event types registered: " (str/join ", " (:event-types-to-register admin-context))))
          (when-let [n (:grants-to-baseline admin-context)]
            (when (pos? n) (line! "  access trail: " n " grants get a baseline event")))))
    (doseq [bc bounded-contexts
            :let [index-work (context-index-work bc)]
            :when (or (needs-upgrade? bc) (seq (:unexpected bc)) (:schema-missing bc) (seq index-work))]
      (line! "  bounded context " (:name bc) ":")
      (when (:schema-missing bc) (line! "    schema missing"))
      (doseq [l (:missing bc)]
        (if (= l "replica identity full on event_tag_refs")
          (line! "    sets replica identity FULL on event_tag_refs")
          (line! "    adds " l)))
      (doseq [l (:outdated bc)]
        (if-let [[cname table] (check-shape-line l)]
          (line! "    validates constraint " cname " on " table)
          (if-let [[table column] (storage-shape-line l)]
            (line! "    sets storage external on " table "." column)
            (line! "    replaces " l))))
      (doseq [l (:drops bc)] (line! "    drops " l))
      (doseq [l (:unexpected bc)] (line! "    not known to this release: " l))
      (doseq [[table what] index-work] (line! "    " what " on " table))
      (doseq [r (:rewrites bc)]
        (line! "    " (:name r) " on " (:table r) " (" (rows-text (:rows r)) "): " (:lock r) " lock, blocks " (:blocks r)))
      (doseq [l (:locks bc)]
        (line! "    " (:mode l) " lock on " (:table l) " (" (rows-text (:rows l)) "): " (:reason l))))
    (doseq [{:keys [check reason]} unknown] (line! "  not checked: " check " - " reason))
    (doseq [n key-assignments-to-check]
      (line! "  bounded context " n ": its encryption key assignment is older than it; "
             "check it against EncryptionKeyAssigned, and assign a key again to clear this"))
    (str out)))

;; --- refusing and migrating -----------------------------------------------------------------

(defn check-compatibility!
  "skilj's `preflight::check_compatibility`: throws `schema_too_new` for a
  database a newer release declared this one too old for."
  [ds]
  (with-open [^Connection conn (jdbc/get-connection ds)]
    (let [known (set (map :version (migrate/migrations)))]
      (when-let [e (migrate/compatibility-refusal (migrate/recorded-level conn)
                                                  (remove known (map :version (migrate/applied-migrations conn))))]
        (throw e)))))

(defn refuse-unless-up-to-date!
  "skilj's `SchemaChanges::Refuse` at startup: the compatibility check, then
  `schema_upgrade_required` with the report's summary unless the inspection
  finds nothing to upgrade - concurrent index work aside, which the
  background builds."
  [ds]
  (check-compatibility! ds)
  (let [report (inspect ds)]
    (when (not= :up-to-date (:verdict report))
      (throw (upgrade/schema-upgrade-required (summary report))))))

(defn- with-lock-timeout
  "The datasource spec of `url` (a postgres:// or jdbc: URL, or a spec
  map) whose every session waits at most `lock-timeout` for a lock, set as a
  connection option so it covers every statement and advisory lock."
  [url lock-timeout]
  (let [spec (if (string? url) (db/parse-url url) url)]
    (cond-> (assoc spec :maximum-pool-size 2)
      lock-timeout
      (update :jdbc-url (fn [u] (str u (if (str/includes? u "?") "&" "?") "options=-c%20lock_timeout%3D"
                                     (max 1 (.toMillis ^java.time.Duration lock-timeout)) "ms"))))))

(defn migrate!
  "skilj's `preflight::migrate`: what startup does to the schema and nothing
  else - the global migrations, the admin context, every bounded context's
  patches, the indexes built concurrently, the access trail and the level
  recorded - for a deploy job to run before instances that start with
  `:schema-changes :refuse`. `url` is a database URL or spec map.
  `:lock-timeout` (a `java.time.Duration`) bounds every lock wait: on a
  timeout the waiting step rolls back, those before it stay committed, and
  a rerun completes - but for a concurrent index build cut short, which
  leaves an invalid index the rerun rebuilds. Returns `{:before :after}`,
  the inspection before and after."
  ([url] (migrate! url {}))
  ([url {:keys [lock-timeout]}]
   (let [ds (db/datasource (with-lock-timeout url lock-timeout))]
     (try
       (let [before (inspect ds)]
         (migrate/migrate! ds)
         (access/ensure-admin-context! ds)
         (upgrade/upgrade-contexts! ds)
         (access/ensure-trail! ds)
         (migrate/record-schema-level! ds)
         {:before before :after (inspect ds)})
       (finally (db/close-datasource ds))))))
