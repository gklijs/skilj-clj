(ns interop.upgrade-conformance
  "Checks skilj-clj's bounded-context upgrade and preflight against skilj's
  own (docs/architecture.md §249). Run by scripts/upgrade-conformance.sh.

    clojure -M:test -m interop.upgrade-conformance <postgres admin url> <rust demo server> <preflight probe>

  Each check runs on fresh databases it drops again:

  - inspect: skilj's `preflight::inspect` (scripts/preflight-probe) and
    `skilj.preflight/inspect` report alike, as JSON, with exact counts and as
    text, on an empty database; on one with a v0.0.1 context (skilj's fixture,
    with events) and a context downgraded into the states older releases left,
    with rows for each rewriting patch (fixtures/upgrade_downgraded.sql); and
    on one with what a preflight refuses (fixtures/upgrade_refusals.sql).
  - upgrade: the old contexts upgraded once by the Rust demo server and once
    by skilj-clj dump alike, schema and rows (pg_dump), and both inspect as up
    to date.
  - race: the Rust demo server and skilj-clj starting at once on three v0.0.1
    contexts both start, and leave them up to date."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.preflight :as preflight]
            [wallet.core :as wallet])
  (:import (java.io BufferedReader InputStreamReader)
           (java.lang ProcessBuilder$Redirect)
           (java.util.concurrent TimeUnit)))

;; --- databases ---------------------------------------------------------------------------

(defn- url-of [admin db] (str (subs admin 0 (inc (str/last-index-of admin "/"))) db))

(defn- admin! [admin sql]
  (let [ds (db/datasource admin)]
    (try (with-open [c (jdbc/get-connection ds)] (db/execute-script! c sql))
         (finally (db/close-datasource ds)))))

(defn- with-database
  "Calls `f` with the URL of a fresh database `name`, dropped after."
  [admin name f]
  (admin! admin (str "DROP DATABASE IF EXISTS " name " WITH (FORCE)"))
  (admin! admin (str "CREATE DATABASE " name))
  (try (f (url-of admin name))
       (finally (admin! admin (str "DROP DATABASE IF EXISTS " name " WITH (FORCE)")))))

(defn- script! [url sql]
  (let [ds (db/datasource url)]
    (try (with-open [c (jdbc/get-connection ds)] (db/execute-script! c sql))
         (finally (db/close-datasource ds)))))

(defn- fixture [path] (slurp (io/resource path)))

(defn- start! [url contexts]
  (skilj/stop! (skilj/start! {:database-url url :contexts contexts :background? false})))

(defn- v0-0-1! [url name]
  (let [schema (db/schema-ident name)]
    (script! url (str "DROP SCHEMA " schema " CASCADE;\n"
                      (str/replace (fixture "skilj/fixtures/v0_0_1_bounded_context.sql") "{schema}" schema)))))

(defn- old-events! [url name]
  (let [s (db/schema-ident name)]
    (script! url (str "INSERT INTO " s ".event_types (name, schema, schema_version, tag_mappings, sensitive_fields,
                         external_creation_allowed, direct_creation_allowed, system_triggered_allowed, event_read_allowed)
                       VALUES ('Plain', '{}', 1, '[]', '[]', true, false, false, false),
                              ('Secret', '{}', 1, '[]',
                               '[{\"field\": \"email\", \"subject_key\": \"person\", \"subject_field\": \"person_id\"}]',
                               true, false, false, false);
                       INSERT INTO " s ".events (sequence, event_type_name, payload, metadata_type, metadata_version,
                         metadata_client_id, metadata_created_at, tags, origin_kind, origin_source_content)
                       VALUES (0, 'Plain', '{}', 'Plain', 1, 'c', '2026-01-01Z',
                               '[{\"key\": \"account\", \"value\": \"a\"}, {\"key\": \"region\", \"value\": null}]',
                               'external_triggered', 'plain source'),
                              (1, 'Secret', '{}', 'Secret', 1, 'c', '2026-01-01Z',
                               '[{\"key\": \"account\", \"value\": \"b\"}, {\"key\": \"account\", \"value\": \"a\"}]',
                               'external_triggered', 'secret source');
                       UPDATE " s ".sequence SET next_value = 1"))))

(defn- downgraded! [url name]
  (let [s (db/schema-ident name)]
    (script! url (-> (fixture "interop/fixtures/upgrade_downgraded.sql")
                     (str/replace "@SCHEMA@" s) (str/replace "@CONTEXT@" name)))
    (script! url (str/replace (fixture "interop/fixtures/index_event_tags_0_4_0.sql") "@SCHEMA@" s))))

(defn- old-database!
  "A wallet context, `old` as skilj v0.0.1 provisioned it with events, and
  `mid` downgraded."
  [url]
  (start! url {"wallet" wallet/context "old" wallet/context "mid" wallet/context})
  (v0-0-1! url "old")
  (old-events! url "old")
  (downgraded! url "mid"))

;; --- the two sides --------------------------------------------------------------------------

(defn- run-process
  "`[exit output]` of `args`, stderr in the output."
  [args]
  (let [p (-> (ProcessBuilder. ^java.util.List (vec args)) (.redirectErrorStream true) .start)
        out (slurp (.getInputStream p))]
    [(.waitFor p) out]))

(defn- probe [probe-bin url & args]
  (let [[exit out] (run-process (into [probe-bin url] args))]
    (when-not (zero? exit) (throw (ex-info (str "preflight-probe failed:\n" out) {})))
    out))

(defn- masked [s]
  (-> s
      (str/replace #"\"skilj_version\": \"[^\"]*\"" "\"skilj_version\": \"*\"")
      (str/replace #"(?m)^skilj \S+ preflight" "skilj * preflight")
      (str/replace #"\"upgraded_by\": \"[^\"]*\"" "\"upgraded_by\": \"*\"")
      (str/replace #"\"upgraded_at\": \"[^\"]*\"" "\"upgraded_at\": \"*\"")
      (str/replace #"recorded by [^;]*;" "recorded by *;")))

(defn- clj-report [url exact? text?]
  (let [ds (db/datasource url {:read-only? true})]
    (try (let [report (preflight/inspect ds {:exact-counts? exact?})]
           (if text? (preflight/report-text report) (str (preflight/report-json report) "\n")))
         (finally (db/close-datasource ds)))))

(def ^:private failures (atom 0))

(defn- compare! [label rust clj]
  (let [r (str/split-lines (masked rust)) c (str/split-lines (masked clj))]
    (if (= r c)
      (println (format "ok    %s (%d lines)" label (count c)))
      (let [at (count (take-while true? (map = r c)))]
        (swap! failures inc)
        (println (format "DIFF  %s at line %d" label (inc at)))
        (println "  rust:" (str/join "\n        " (take 6 (drop at r))))
        (println "  clj: " (str/join "\n        " (take 6 (drop at c))))))))

(defn- compare-inspect! [label url probe-bin]
  (compare! (str label ": json") (probe probe-bin url) (clj-report url false false))
  (compare! (str label ": json, exact counts") (probe probe-bin url "exact") (clj-report url true false))
  (compare! (str label ": text") (probe probe-bin url "text") (clj-report url false true)))

(defn- server-major [url]
  (let [ds (db/datasource url)] (try (db/server-major ds) (finally (db/close-datasource ds)))))

(defn- pg-dump
  "`pg_dump` of the bounded contexts' schemas, schema and rows."
  [url contexts]
  (let [{:keys [jdbc-url username password]} (db/parse-url url)
        [exit out] (run-process (concat ["docker" "run" "--rm" "--network" "host" (str "postgres:" (server-major url))
                                         "pg_dump" (str "postgresql://" username ":" password "@" (subs jdbc-url (count "jdbc:postgresql://")))
                                         "--no-owner" "--no-privileges"]
                                        (mapcat (fn [c] ["--schema" (str "bc_" c)]) contexts)))]
    (when-not (zero? exit) (throw (ex-info (str "pg_dump failed:\n" out) {})))
    (str/join "\n" (remove #(re-find #"^\\(un)?restrict|^-- Dumped" %) (str/split-lines out)))))

(defn- rust-server!
  "Starts the Rust demo server on `url`; a function stopping it. Its startup
  upgrades every bounded context it lists."
  [server url port]
  (let [log (java.io.File/createTempFile "skilj-upgrade-rust" ".log")
        p (-> (ProcessBuilder. [server])
              (doto (-> .environment (doto (.put "DATABASE_URL" url) (.put "PORT" (str port)))))
              (.redirectErrorStream true)
              (.redirectOutput (ProcessBuilder$Redirect/to log))
              .start)]
    (loop [n 0]
      (let [out (slurp log)]
        (cond
          (str/includes? out "listening") nil
          (or (not (.isAlive p)) (> n 480)) (do (.destroy p) (throw (ex-info (str "the Rust server didn't start:\n" out) {})))
          :else (do (Thread/sleep 250) (recur (inc n))))))
    (fn [] (.destroy p) (.waitFor p 20 TimeUnit/SECONDS) (.delete log))))

(defn- up-to-date! [label url probe-bin]
  (let [rust (probe probe-bin url) clj (clj-report url false false)]
    (compare! (str label ": json") rust clj)
    (if (str/includes? rust "\"verdict\": \"up_to_date\"")
      (println (format "ok    %s: up to date" label))
      (do (swap! failures inc) (println (format "FAIL  %s: not up to date" label))))))

;; --- the checks -------------------------------------------------------------------------------

(defn- inspect-checks [admin probe-bin]
  (with-database admin "skilj_upgrade_empty"
    #(compare-inspect! "inspect, empty database" % probe-bin))
  (with-database admin "skilj_upgrade_old"
    (fn [url] (old-database! url) (compare-inspect! "inspect, old contexts" url probe-bin)))
  (with-database admin "skilj_upgrade_refusals"
    (fn [url]
      (start! url {"wallet" wallet/context "gone" wallet/context "dup" wallet/context "foreign" wallet/context})
      (script! url (-> (fixture "interop/fixtures/upgrade_refusals.sql")
                       (str/replace "@WALLET@" "bc_wallet") (str/replace "@GONE@" "bc_gone")
                       (str/replace "@DUP@" "bc_dup") (str/replace "@FOREIGN@" "bc_foreign")))
      (compare-inspect! "inspect, refusals" url probe-bin)
      (script! url "UPDATE skilj_schema_compatibility SET level = 99, min_compatible_level = 99")
      (compare-inspect! "inspect, a newer release's level" url probe-bin))))

(defn- upgrade-checks [admin server probe-bin]
  (with-database admin "skilj_upgrade_by_rust"
    (fn [rust-url]
      (with-database admin "skilj_upgrade_by_clj"
        (fn [clj-url]
          (old-database! rust-url)
          (old-database! clj-url)
          ((rust-server! server rust-url (+ 21000 (rand-int 5000))))
          (start! clj-url {})
          (compare! "upgrade: the old contexts' schema and rows" (pg-dump rust-url ["old" "mid"]) (pg-dump clj-url ["old" "mid"]))
          (up-to-date! "upgrade, by Rust" rust-url probe-bin)
          (up-to-date! "upgrade, by skilj-clj" clj-url probe-bin))))))

(defn- race-check [admin server probe-bin]
  (with-database admin "skilj_upgrade_race"
    (fn [url]
      (start! url {"a" wallet/context "b" wallet/context "c" wallet/context})
      (doseq [n ["a" "b" "c"]] (v0-0-1! url n))
      (let [rust (future ((rust-server! server url (+ 26000 (rand-int 5000)))) :started)
            clj (future (start! url {}) :started)]
        (if (= [:started :started] [@rust @clj])
          (println "ok    race: both started")
          (do (swap! failures inc) (println "FAIL  race"))))
      (up-to-date! "race, after" url probe-bin))))

(defn -main [admin server probe-bin]
  (inspect-checks admin probe-bin)
  (upgrade-checks admin server probe-bin)
  (race-check admin server probe-bin)
  (println (if (zero? @failures) "upgrade-conformance: all checks passed"
               (str "upgrade-conformance: " @failures " check(s) failed")))
  (shutdown-agents)
  (System/exit (if (zero? @failures) 0 1)))
