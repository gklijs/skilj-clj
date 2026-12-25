(ns skilj.upgrade-test
  "skilj.upgrade, after skilj's skilj/tests/startup_bounded_contexts.rs: a
  bounded context as skilj v0.0.1 provisioned it (skilj's own fixture)
  reaches the shape a fresh one has, its rows rewritten as skilj's patches
  rewrite them, and an up-to-date context is left alone."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.graphql-test :as gt]
            [skilj.preflight :as preflight]
            [skilj.upgrade :as upgrade]
            [wallet.core :as wallet]))

(use-fixtures :each gt/fresh-database)

(defn- outdated?
  "Whether the inspection finds `name` in need of an upgrade."
  [ds name]
  (preflight/needs-upgrade? (first (filter #(= name (:name %)) (:bounded-contexts (preflight/inspect ds))))))

(defn- start! [contexts]
  (skilj/stop! (skilj/start! {:database-url gt/*url* :contexts contexts :background? false})))

(defn- v0-0-1!
  "Replaces `name`'s schema with skilj v0.0.1's."
  [ds name]
  (let [schema (db/schema-ident name)]
    (with-open [c (jdbc/get-connection ds)]
      (db/execute-script! c (str "DROP SCHEMA " schema " CASCADE"))
      (db/execute-script! c (str/replace (slurp (io/resource "skilj/fixtures/v0_0_1_bounded_context.sql"))
                                         "{schema}" schema)))))

(defn- seed-v0-0-1-events!
  "Two event types, one with a sensitive field, and events of both with
  tags, one externally triggered with its source content kept."
  [ds]
  (db/execute! ds ["INSERT INTO bc_old.event_types (name, schema, schema_version, tag_mappings, sensitive_fields,
                     external_creation_allowed, direct_creation_allowed, system_triggered_allowed, event_read_allowed)
                    VALUES ('Plain', '{}', 1, '[]', '[]', true, false, false, false),
                           ('Secret', '{}', 1, '[]', '[{\"field\": \"email\", \"subject_key\": \"person\", \"subject_field\": \"person_id\"}]',
                            true, false, false, false)"])
  (db/execute! ds ["INSERT INTO bc_old.events (sequence, event_type_name, payload, metadata_type, metadata_version,
                     metadata_client_id, metadata_created_at, tags, origin_kind, origin_source_content)
                    VALUES (0, 'Plain', '{}', 'Plain', 1, 'c', now(),
                            '[{\"key\": \"account\", \"value\": \"a\"}, {\"key\": \"region\", \"value\": null}]',
                            'external_triggered', 'plain source'),
                           (1, 'Secret', '{}', 'Secret', 1, 'c', now(),
                            '[{\"key\": \"account\", \"value\": \"a\"}, {\"key\": \"account\", \"value\": \"b\"}]',
                            'external_triggered', 'secret source')"])
  (db/execute! ds ["UPDATE bc_old.sequence SET next_value = 1"]))

(deftest a-v0-0-1-bounded-context-is-upgraded-to-the-current-shape
  (let [ds (db/datasource gt/*url*)]
    (try
      (start! {"wallet" wallet/context "old" wallet/context})
      (v0-0-1! ds "old")
      (seed-v0-0-1-events! ds)
      (is (outdated? ds "old"))
      (start! {})
      ;; `registered_by_version` comes with the first registration there (§104).
      (upgrade/ensure-registration-version-columns! ds "old")
      (let [expected (upgrade/shape ds "wallet")
            upgraded (upgrade/shape ds "old")]
        (is (= [] (remove (set upgraded) expected)) "nothing a fresh context has is missing")
        (is (= [] (remove (set expected) upgraded)) "and nothing is left over"))
      (is (not (outdated? ds "old")))
      (testing "the tag dictionary holds every event's tags"
        (is (= [{:tag_key "account" :tag_value "a" :sequence 0}
                {:tag_key "region" :tag_value nil :sequence 0}
                {:tag_key "account" :tag_value "a" :sequence 1}
                {:tag_key "account" :tag_value "b" :sequence 1}]
               (db/query ds ["SELECT tag_key, tag_value, sequence FROM bc_old.event_tags
                              ORDER BY sequence, tag_key, tag_value NULLS FIRST"]))))
      (testing "the source of an external event of a protected type is scrubbed, the other kept"
        (is (= [{:origin_source_content "plain source"} {:origin_source_content "[redacted]"}]
               (db/query ds ["SELECT origin_source_content FROM bc_old.events ORDER BY sequence"]))))
      (testing "the old GIN index is gone"
        (is (nil? (:r (db/query-one ds ["SELECT to_regclass('bc_old.events_by_tags')::text AS r"])))))
      (testing "the upgraded context takes commands and events again"
        (let [app (skilj/start! {:database-url gt/*url* :contexts {"old" wallet/context} :background? false})]
          (try
            (is (= :accepted (:outcome (skilj/submit! app "old" "Deposit" {:wallet_id "w1" :amount 5}))))
            (finally (skilj/stop! app)))))
      (finally (db/close-datasource ds)))))

(deftest an-up-to-date-context-is-left-alone
  (let [ds (db/datasource gt/*url*)]
    (try
      (start! {"wallet" wallet/context})
      (let [before (upgrade/shape ds "wallet")
            writes #(:n (db/query-one ds ["SELECT sum(n_tup_ins + n_tup_upd + n_tup_del) AS n FROM pg_stat_user_tables
                                           WHERE schemaname = 'bc_wallet'"]))]
        (Thread/sleep 600)
        (let [w (writes)]
          (upgrade/upgrade-context! ds (first (filter #(= "wallet" (:name %)) (upgrade/contexts ds))))
          (Thread/sleep 600)
          (is (= w (writes)) "nothing is written")
          (is (= before (upgrade/shape ds "wallet")))
          (is (= [] (upgrade/pending-concurrent-index-work ds)))))
      (finally (db/close-datasource ds)))))

(defn- index-of
  "`[valid? unique?]` of index `index` in `name`'s schema, nil when there's none."
  [ds name index]
  (some-> (db/query-one ds ["SELECT x.indisvalid AS valid, x.indisunique AS is_unique FROM pg_index x
                             JOIN pg_class i ON i.oid = x.indexrelid JOIN pg_namespace n ON n.oid = i.relnamespace
                             WHERE n.nspname = ? AND i.relname = ?" (str "bc_" name) index])
          ((juxt :valid :is_unique))))

(defn- start-error [contexts]
  (try (start! contexts) nil
       (catch clojure.lang.ExceptionInfo e [(:skilj/error (ex-data e)) (ex-message e)])))

(deftest duplicate-open-proposals-block-the-required-index-until-settled
  ;; skilj's required_proposal_index_refuses_duplicates_and_recovers (§256).
  (let [ds (db/datasource gt/*url*)]
    (try
      (start! {"wallet" wallet/context})
      (with-open [c (jdbc/get-connection ds)]
        (db/execute-script! c "DROP INDEX bc_wallet.command_proposals_open_idempotency;
             CREATE UNIQUE INDEX command_proposals_pending_idempotency ON bc_wallet.command_proposals
              (command_type_name, metadata_client_id, idempotency_key)
              WHERE status = 'pending' AND idempotency_key IS NOT NULL;
             INSERT INTO bc_wallet.command_proposals
              (id, command_type_name, payload, metadata_version, metadata_client_id, metadata_created_at,
               status, idempotency_key, created_at)
              VALUES ('first', 'Deposit', '{}', 1, 'caller', now(), 'approving', 'shared', now()),
                     ('second', 'Deposit', '{}', 1, 'caller', now(), 'pending', 'shared', now()),
                     ('other', 'Deposit', '{}', 1, 'caller', now(), 'pending', 'separate', now())"))
      (let [[code message] (start-error {"wallet" wallet/context})]
        (is (= :schema-upgrade-required code))
        (is (str/includes? message "duplicate open proposals block the upgrade: [first (approving), second (pending)]") message)
        (is (not (str/includes? message "other")) message))
      (is (= [true true] (index-of ds "wallet" "command_proposals_pending_idempotency")) "the old index is kept")
      (is (nil? (index-of ds "wallet" "command_proposals_open_idempotency")))
      (testing "a concurrent build fails with the same, leaving an invalid index"
        (let [e (try (upgrade/build-concurrent-indexes! ds "wallet") nil (catch clojure.lang.ExceptionInfo e e))]
          (is (str/includes? (ex-message e) "first (approving)") (ex-message e)))
        (is (= [false true] (index-of ds "wallet" "command_proposals_open_idempotency"))))
      (db/execute! ds ["UPDATE bc_wallet.command_proposals SET status = 'rejected' WHERE id = 'second'"])
      (start! {"wallet" wallet/context})
      (is (= [true true] (index-of ds "wallet" "command_proposals_open_idempotency")) "rebuilt, valid")
      (is (nil? (index-of ds "wallet" "command_proposals_pending_idempotency")) "and the old one dropped")
      (testing "an index of another definition under its name refuses the start"
        (with-open [c (jdbc/get-connection ds)]
          (db/execute-script! c "DROP INDEX bc_wallet.command_proposals_open_idempotency;
             CREATE UNIQUE INDEX command_proposals_open_idempotency ON bc_wallet.command_proposals
                 (command_type_name, metadata_client_id, idempotency_key)
              WHERE status = 'pending' AND idempotency_key IS NOT NULL"))
        (let [[code message] (start-error {"wallet" wallet/context})]
          (is (= :schema-upgrade-required code))
          (is (str/includes? message "command_proposals_open_idempotency has an unexpected definition") message)))
      (finally (db/close-datasource ds)))))

(deftest a-foreign-index-is-left-alone-and-an-invalid-one-rebuilt
  ;; skilj's a_foreign_index_is_left_alone and an_interrupted_build_is_repaired.
  (let [ds (db/datasource gt/*url*)]
    (try
      (start! {"full" wallet/context "uniq" wallet/context "broken" wallet/context})
      (with-open [c (jdbc/get-connection ds)]
        (db/execute-script! c "DROP INDEX bc_full.deadlines_claimable;
             CREATE INDEX deadlines_claimable ON bc_full.deadlines (fire_at);
             CREATE UNIQUE INDEX deadlines_due ON bc_uniq.deadlines (id);
             DROP INDEX bc_broken.encryption_keys_by_subject;
             CREATE INDEX encryption_keys_by_subject ON bc_broken.encryption_keys (subject_key, subject_value);
             UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'bc_broken.encryption_keys_by_subject'::regclass"))
      (let [before [(index-of ds "full" "deadlines_claimable") (index-of ds "uniq" "deadlines_due")]
            shape-line #(some (fn [l] (when (str/starts-with? l (str "index " %2 " ")) l)) (upgrade/shape ds %1))]
        (is (= "index deadlines_claimable on deadlines foreign" (shape-line "full" "deadlines_claimable")))
        (is (= "index encryption_keys_by_subject on encryption_keys invalid" (shape-line "broken" "encryption_keys_by_subject")))
        (is (= ["broken"] (upgrade/pending-concurrent-index-work ds)))
        (start! {})
        (is (= before [(index-of ds "full" "deadlines_claimable") (index-of ds "uniq" "deadlines_due")]) "left as they were")
        (is (= [true false] (index-of ds "broken" "encryption_keys_by_subject")) "rebuilt")
        (is (= [] (upgrade/pending-concurrent-index-work ds))))
      (finally (db/close-datasource ds)))))

(deftest two-upgrades-of-one-context-at-once-both-finish
  ;; skilj's concurrent_migrations_both_finish (§249): the loser of a race
  ;; to create an object runs the sequence again under the context's lock.
  (let [ds (db/datasource gt/*url*)]
    (try
      (start! {"wallet" wallet/context})
      (dotimes [round 3]
        (let [name (str "race" round)]
          (start! {name wallet/context})
          (v0-0-1! ds name)
          (let [context (first (filter #(= name (:name %)) (upgrade/contexts ds)))
                ;; Each upgrade on a pool of its own, as two processes would.
                pools (repeatedly 2 #(db/datasource (assoc gt/*url* :maximum-pool-size 2)))
                results (mapv deref (mapv #(future (try (upgrade/upgrade-context! % context) :done
                                                        (catch Exception e e)))
                                          pools))]
            (run! db/close-datasource pools)
            (is (= [:done :done] results) (str "round " round))
            (upgrade/ensure-registration-version-columns! ds name)
            (is (= [] (remove (set (upgrade/shape ds name))
                              (remove #(re-find #"^index (deadlines_claimable|encryption_keys_by_subject|command_proposal|parked_deliver)" %)
                                      (upgrade/shape ds "wallet"))))))))
      (finally (db/close-datasource ds)))))

;; --- the preflight -------------------------------------------------------------------------

(defn- persistent-state
  "What an inspection must leave as it found it: the context's shape, the
  migrations and the recorded level."
  [ds name]
  (concat (upgrade/shape ds name)
          (map :l (db/query ds ["SELECT format('%s %s %s', version, success, encode(checksum, 'hex')) AS l
                                 FROM _sqlx_migrations ORDER BY version"]))
          (map :l (db/query ds ["SELECT format('%s %s %s', level, min_compatible_level, upgraded_at) AS l
                                 FROM skilj_schema_compatibility"]))))

(defn- report-for [report name] (first (filter #(= name (:name %)) (:bounded-contexts report))))

(defn- old-context!
  "A bounded context `name` with skilj v0.0.1's schema, beside an up-to-date wallet."
  [ds name]
  (start! {"wallet" wallet/context name wallet/context})
  (v0-0-1! ds name))

(deftest inspect-reports-a-v0-0-1-context-and-changes-nothing
  ;; skilj's inspect_reports_a_v0_0_1_bounded_context_and_changes_nothing.
  (let [ds (db/datasource gt/*url*)]
    (try
      (old-context! ds "old")
      (let [before (persistent-state ds "old")
            report (preflight/inspect ds)
            bc (report-for report "old")]
        (is (= :upgrade-needed (:verdict report)) (preflight/report-text report))
        (is (some #{"column events.metadata_causation_id text null"} (:missing bc)))
        (is (some #(str/starts-with? % "table deadlines") (:missing bc)))
        (is (= #{"tag_dictionary" "source_content_scrub"} (set (map :name (:rewrites bc)))))
        (is (some #(= "events" (:table %)) (:locks bc)))
        (is (empty? (:unexpected bc)))
        (is (= ["index events_by_tags on events"] (:drops bc)))
        (is (every? #(false? (get-in % [:rows :exact])) (:rewrites bc)))
        (is (= {:value 0 :exact true}
               (:rows (first (filter #(= "tag_dictionary" (:name %))
                                     (:rewrites (report-for (preflight/inspect ds {:exact-counts? true}) "old")))))))
        (is (= (str "1 bounded context(s) to patch: old; "
                    "1 bounded context(s) with indexes to build or drop concurrently: old")
               (preflight/summary report)))
        (is (str/includes? (preflight/report-text report)
                           "  bounded context old:\n    adds index command_proposals_open_idempotency on command_proposals\n")
            (preflight/report-text report))
        (is (= before (persistent-state ds "old")) "inspect changed nothing"))
      (start! {})
      (let [after (preflight/inspect ds)
            bc (report-for after "old")]
        (is (= :up-to-date (:verdict after)) (preflight/report-text after))
        (is (not (preflight/needs-upgrade? bc)))
        (is (empty? (:unexpected bc)))
        (is (= 3 (count (:lazy bc))) "registered_by_version is added on first use")
        (is (= 2 (get-in after [:compatibility :recorded :level]))))
      (finally (db/close-datasource ds)))))

(deftest refuse-mode-refuses-an-outdated-schema-and-starts-on-a-current-one
  ;; skilj's refuse_mode_refuses_an_outdated_schema_and_starts_on_a_current_one.
  (let [ds (db/datasource gt/*url*)
        refusing #(skilj/stop! (skilj/start! {:database-url gt/*url* :contexts {} :background? false
                                              :schema-changes :refuse}))]
    (try
      (old-context! ds "old")
      (let [before (persistent-state ds "old")
            e (try (refusing) nil (catch clojure.lang.ExceptionInfo e e))]
        (is (= :schema-upgrade-required (:skilj/error (ex-data e))))
        (is (str/includes? (ex-message e) "bounded context(s) to patch: old") (ex-message e))
        (is (= before (persistent-state ds "old")) "nothing was changed"))
      (let [{:keys [before after]} (preflight/migrate! gt/*url*)]
        (is (preflight/needs-upgrade? (report-for before "old")))
        (is (= :up-to-date (:verdict after)) (preflight/report-text after)))
      (refusing)
      (testing "an unknown mode is refused before anything connects"
        (is (= :invalid-config (try (skilj/start! {:database-url "postgres://nowhere:1/x" :schema-changes :maybe}) nil
                                    (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))))
      (finally (db/close-datasource ds)))))

(deftest migrate-stops-at-its-lock-timeout-and-a-rerun-completes
  ;; skilj's migrate_stops_at_its_lock_timeout_and_a_rerun_completes.
  (let [ds (db/datasource gt/*url*)
        options {:lock-timeout (java.time.Duration/ofMillis 200)}]
    (try
      (old-context! ds "old")
      (let [writer (jdbc/get-connection ds)]
        (try
          (.setAutoCommit writer false)
          (db/execute-script! writer "LOCK TABLE bc_old.events IN ROW EXCLUSIVE MODE")
          (let [e (try (preflight/migrate! gt/*url* options) nil (catch Exception e e))
                state (loop [e e] (cond (instance? java.sql.SQLException e) (.getSQLState ^java.sql.SQLException e)
                                        (and e (.getCause ^Throwable e)) (recur (.getCause ^Throwable e))))]
            (is (= "55P03" state) (str e)))
          (finally (.rollback writer) (.close writer))))
      (is (some #(str/starts-with? % "table idempotency_keys") (upgrade/shape ds "old"))
          "the steps before the lock stay committed")
      (let [{:keys [before after]} (preflight/migrate! gt/*url* options)]
        (is (preflight/needs-upgrade? (report-for before "old")))
        (is (= :up-to-date (:verdict after)) (preflight/report-text after)))
      (finally (db/close-datasource ds)))))
