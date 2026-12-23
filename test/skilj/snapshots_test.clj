(ns skilj.snapshots-test
  "Snapshots (skilj.snapshots) against a real Postgres: set
  SKILJ_TEST_DATABASE_URL as for skilj.integration-test."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.query :as q]
            [skilj.snapshots :as snapshots]))

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn- with-url-db [url db-name]
  (let [{:keys [jdbc-url] :as spec} (db/parse-url url)
        [base query] (str/split jdbc-url #"\?" 2)]
    (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) db-name
                               (when query (str "?" query))))))

(defn- fresh-database [f]
  (if-not admin-url
    (println "SKILJ_TEST_DATABASE_URL not set; skipping database tests")
    (let [name (str "skilj_clj_" (subs (ids/token-id) 0 12))
          admin (jdbc/get-datasource (let [{:keys [jdbc-url username password]} (db/parse-url admin-url)]
                                       {:jdbcUrl jdbc-url :user username :password password}))]
      (jdbc/execute! admin [(str "CREATE DATABASE " name)])
      (try
        (binding [*url* (with-url-db admin-url name)]
          (f))
        (finally
          (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")]))))))

(use-fixtures :each fresh-database)

(defmacro ^:private when-db [& body] `(when *url* ~@body))

(defn- start [contexts & {:as opts}]
  (skilj/start! (merge {:database-url *url* :contexts contexts :background? false} opts)))

(defn- q [app sql & params] (db/query (:ds app) (into [sql] params)))

;; --- a ledger of accounts ----------------------------------------------------------

(def ^:private move-schema
  {"type" "object"
   "properties" {"from" {"type" "string"} "to" {"type" "string"} "amount" {"type" "integer"}
                 "company" {"type" "string"} "accounts" {"type" "array" "items" {"type" "string"}}}})

(def ^:private stance-schema
  {"type" "object" "properties" {"from" {"type" "string"} "position" {"type" "integer"} "kind" {"type" "string"}}
   "required" ["from" "position" "kind"]})

(def ^:private folds (atom 0))

(def balance
  "Every event carrying an account folds into that account's balance: a
  Moved debits `from` and credits `to`."
  {:name "Balance" :tag-key "account" :version 1 :initial {:balance 0} :owner-tag-key "company"
   :fold-for (fn [state account {:keys [event-type payload]}]
               (swap! folds inc)
               (case event-type
                 "Moved" (update state :balance + (cond (= account (:to payload)) (:amount payload)
                                                        (= account (:from payload)) (- (:amount payload))
                                                        :else 0))
                 "Fee" (update state :balance - (:amount payload))
                 state))})

(def ^:private account-tags
  [{:key "account" :field "from"} {:key "account" :field "to"} {:key "company" :field "company"}])

(defn- ledger [& {:keys [hook version partition-count]}]
  {:retractions true
   :doubts true
   :snapshots [(cond-> balance
                 version (assoc :version version)
                 partition-count (assoc :partition-count partition-count))]
   :event-types [{:name "Moved" :schema move-schema :tag-mappings account-tags}
                 {:name "Fee" :schema move-schema :tag-mappings [{:key "account" :field "from"}]}]
   :command-types
   [{:name "Move" :schema move-schema :tag-mappings account-tags
     :decide (fn [p _ _] (skilj/accept (skilj/event "Moved" p)))}
    {:name "Charge" :schema move-schema :tag-mappings [{:key "account" :field "from"}]
     :decide (fn [p _ _] (skilj/accept (skilj/event "Fee" p)))}
    ;; Refuses to overdraw `from`, reading its balance through the snapshot.
    {:name "Spend" :schema move-schema :tag-mappings [{:key "account" :field "from"}]
     :consistency-query [(skilj/snapshot-item balance "from")]
     :decide (fn [p events ctx]
               (when hook (hook p))
               (let [b (:balance (skilj/snapshot-state ctx "Balance" (:from p)))]
                 (if (< b (:amount p))
                   (skilj/reject "insufficient_funds" (str (:from p) " has " b " (" (count events) " events)"))
                   (skilj/accept (skilj/event "Fee" (select-keys p [:from :amount]))))))}
    ;; Every listed account's balance, as decide sees them.
    {:name "Audit" :schema move-schema :tag-mappings [{:key "account" :field "accounts"}]
     :consistency-query [(skilj/snapshot-item balance "accounts")]
     :decide (fn [p _ ctx]
               (skilj/reject "audit" (pr-str (into (sorted-map)
                                                   (map (fn [a] [a (:balance (skilj/snapshot-state ctx "Balance" a))]))
                                                   (:accounts p)))))}
    {:name "Judge" :schema stance-schema :tag-mappings [{:key "account" :field "from"}]
     :decide (fn [{:keys [position kind]} _ _]
               (skilj/accept (case kind
                               "retract" (skilj/retract position :wrong-data-submitted "typo")
                               "doubt" (skilj/doubt position "looks odd"))))}]})

(defn- balance-seen
  "What Spend's decide sees as `account`'s balance."
  [app account]
  (let [r (skilj/dry-run app "ledger" "Spend" {:from account :amount Long/MAX_VALUE})]
    (parse-long (second (re-find #" has (-?\d+) " (:reason r))))))

(defn- rows [app]
  (q app "SELECT tag_key, tag_value, snapshot_version, as_of_sequence, state::text AS state, owner
          FROM bc_ledger.snapshots ORDER BY tag_value"))

(deftest a-command-reads-a-snapshot
  (when-db
    (let [app (start {"ledger" (ledger)})]
      (try
        (skilj/submit! app "ledger" "Move" {:to "a" :amount 100 :company "acme"})          ; 0
        (skilj/submit! app "ledger" "Move" {:from "a" :to "b" :amount 30 :company "acme"}) ; 1
        (testing "cold: nothing stored, so the whole history is folded"
          (is (= [] (rows app)))
          (is (= 70 (balance-seen app "a")))
          (is (= 30 (balance-seen app "b"))))
        (testing "a rejection hands decide no events, only the state"
          (let [r (skilj/submit! app "ledger" "Spend" {:from "a" :amount 1000})]
            (is (= :rejected (:outcome r)))
            (is (= "a has 70 (0 events)" (:reason r)))
            (is (= [] (:matching-events r)))))
        (testing "accepted, with the snapshot item recorded and the state's position as its boundary"
          (let [r (skilj/submit! app "ledger" "Spend" {:from "a" :amount 20})               ; 2
                [c] (q app "SELECT consistency_query::text AS query, consistency_boundary
                            FROM bc_ledger.commands WHERE command_type_name = 'Spend'")]
            (is (= :accepted (:outcome r)))
            (is (= [{"event_types" [] "tags" [{"key" "account" "value" "a"}] "latest" nil "snapshot" "Balance"}]
                   (json/read-str (:query c))))
            (is (= 1 (:consistency_boundary c)))))
        (testing "the catch-up writes skilj's rows"
          (skilj/catch-up! app)
          (is (= [{:tag_key "account" :tag_value "a" :snapshot_version (+ (bit-shift-left 1 40) 1)
                   :as_of_sequence 2 :state "{\"balance\": 50}" :owner "acme"}
                  {:tag_key "account" :tag_value "b" :snapshot_version (+ (bit-shift-left 1 40) 1)
                   :as_of_sequence 1 :state "{\"balance\": 30}" :owner "acme"}]
                 (rows app)))
          (is (= [{:snapshot_name "Balance" :caught_up_to 2}]
                 (q app "SELECT snapshot_name, caught_up_to FROM bc_ledger.snapshot_progress")))
          (is (= {:state {:balance 50} :as-of-sequence 2 :version 1 :owner "acme"}
                 (dissoc (skilj/snapshot app "ledger" "Balance" "a") :updated-at))))
        (testing "a warm read folds only what came after the row"
          (skilj/submit! app "ledger" "Charge" {:from "a" :amount 5})                        ; 3
          (reset! folds 0)
          (is (= 45 (balance-seen app "a")))
          (is (= 1 @folds) "the row, and one event on top"))
        (testing "an event without the owner tag keeps the row's owner"
          (skilj/catch-up! app)
          (is (= "acme" (:owner (skilj/snapshot app "ledger" "Balance" "a")))))
        (testing "a list field gives each value its own state"
          (is (= "{\"a\" 45, \"b\" 30, \"c\" 0}"
                 (:reason (skilj/dry-run app "ledger" "Audit" {:accounts ["a" "b" "c" "a"]})))))
        (finally (skilj/stop! app))))))

(deftest a-row-at-another-version-is-not-trusted
  (when-db
    (let [app (start {"ledger" (ledger)})]
      (try
        (skilj/submit! app "ledger" "Move" {:to "a" :amount 10})
        (skilj/catch-up! app)
        ;; A row folded wrongly, at version 1: trusted by version 1, not by 2.
        (db/execute! (:ds app) ["UPDATE bc_ledger.snapshots SET state = '{\"balance\": 999}'"])
        (is (= 999 (balance-seen app "a")))
        (skilj/stop! app)
        (let [app (start {"ledger" (ledger :version 2)})]
          (try
            (is (= 10 (balance-seen app "a")) "refolded from the history")
            (skilj/submit! app "ledger" "Move" {:to "a" :amount 1})
            (skilj/catch-up! app)
            (is (= [[(+ (bit-shift-left 1 40) 2) "{\"balance\": 11}"]]
                   (map (juxt :snapshot_version :state) (rows app)))
                "the catch-up resets it and folds the value's whole history")
            (finally (skilj/stop! app))))
        (testing "a row from before every-value folds counts as version 0"
          (is (= 0 (snapshots/reported-version 1)))
          (is (= 3 (snapshots/reported-version (snapshots/stored-version 3)))))
        (finally (skilj/stop! app))))))

(deftest retractions-and-doubts-leave-a-state-of-standing-events
  (when-db
    (let [app (start {"ledger" (ledger)})]
      (try
        (skilj/submit! app "ledger" "Move" {:to "a" :amount 100 :company "acme"})  ; 0
        (skilj/submit! app "ledger" "Move" {:to "a" :amount 7})                    ; 1
        (skilj/catch-up! app)
        (is (= 107 (balance-seen app "a")))
        (is (= :accepted (:outcome (skilj/submit! app "ledger" "Judge" {:from "a" :position 0 :kind "retract"})))) ; 2
        (testing "a read refolds a stored state that holds a retracted event"
          (is (= 7 (balance-seen app "a"))))
        (testing "the catch-up does too, and the owner comes from what stands"
          (skilj/catch-up! app)
          (is (= [{:tag_value "a" :as_of_sequence 2 :state "{\"balance\": 7}" :owner nil}]
                 (map #(select-keys % [:tag_value :as_of_sequence :state :owner]) (rows app)))))
        (testing "a doubt leaves the state as it is"
          (skilj/submit! app "ledger" "Judge" {:from "a" :position 1 :kind "doubt"})  ; 3
          (is (= 7 (balance-seen app "a")))
          (skilj/catch-up! app)
          (is (= [3 "{\"balance\": 7}"] ((juxt :as_of_sequence :state) (first (rows app))))))
        (testing "a cold read passes over a retraction and what it retracts"
          (db/execute! (:ds app) ["DELETE FROM bc_ledger.snapshots"])
          (is (= 7 (balance-seen app "a"))))
        (finally (skilj/stop! app))))))

(deftest a-conflict-folds-the-new-events-into-the-state
  (when-db
    (let [app (promise)
          once (atom true)
          context (ledger :hook (fn [{:keys [amount]}]
                                  (when (and (= 60 amount) (compare-and-set! once true false))
                                    (skilj/submit! @app "ledger" "Charge" {:from "a" :amount 50}))))]
      (deliver app (start {"ledger" context}))
      (try
        (skilj/submit! @app "ledger" "Move" {:to "a" :amount 100})
        (skilj/catch-up! @app)
        (let [r (skilj/submit! @app "ledger" "Spend" {:from "a" :amount 60})]
          (is (= :rejected (:outcome r)) "decided again on 50, not 100")
          (is (= "a has 50 (0 events)" (:reason r))))
        (finally (skilj/stop! @app))))))

(deftest a-retraction-meanwhile-sends-the-command-back-to-its-read
  (when-db
    (let [app (promise)
          once (atom true)
          seen (atom [])
          context (update (ledger :hook (fn [{:keys [amount]}]
                                          (when (and (= 60 amount) (compare-and-set! once true false))
                                            (skilj/submit! @app "ledger" "Judge" {:from "a" :position 0 :kind "retract"}))))
                          :command-types
                          (fn [cts] (mapv (fn [ct] (if (= "Spend" (:name ct))
                                                     (update ct :decide (fn [d] (fn [p e ctx]
                                                                                  (swap! seen conj (skilj/snapshot-state ctx "Balance" "a"))
                                                                                  (d p e ctx))))
                                                     ct))
                                          cts)))]
      (deliver app (start {"ledger" context}))
      (try
        (skilj/submit! @app "ledger" "Move" {:to "a" :amount 100})  ; 0
        (skilj/submit! @app "ledger" "Move" {:to "a" :amount 10})   ; 1
        (skilj/catch-up! @app)
        (let [r (skilj/submit! @app "ledger" "Spend" {:from "a" :amount 60})]
          (is (= :rejected (:outcome r)))
          (is (= "a has 10 (0 events)" (:reason r)))
          (is (= [{:balance 110} {:balance 10}] @seen) "read again, refolded without the retracted event"))
        (finally (skilj/stop! @app))))))

(deftest partitioned-catch-up-writes-the-same-rows
  (when-db
    (let [app (start {"ledger" (ledger :partition-count 3)})]
      (try
        (doseq [[i a] (map-indexed vector ["a" "b" "c" "d" "e" "f"])]
          (skilj/submit! app "ledger" "Move" {:to a :amount (inc i) :company "acme"}))
        (skilj/submit! app "ledger" "Move" {:from "a" :to "f" :amount 1})
        (skilj/catch-up! app)
        (is (= [["a" 0] ["b" 2] ["c" 3] ["d" 4] ["e" 5] ["f" 7]]
               (map (fn [r] [(:tag_value r) (get (json/read-str (:state r)) "balance")]) (rows app))))
        (is (= [[0 6 3] [1 6 3] [2 6 3]]
               (map (juxt :partition_index :caught_up_to :partition_count)
                    (q app "SELECT * FROM bc_ledger.snapshot_partition_progress ORDER BY partition_index"))))
        (is (= 6 (:caught_up_to (first (q app "SELECT caught_up_to FROM bc_ledger.snapshot_progress")))))
        (finally (skilj/stop! app))))))

(deftest a-failing-fold-keeps-the-events-before-it
  (when-db
    (let [broken (assoc balance :fold-for (fn [state _ {:keys [payload]}]
                                            (when (= 13 (:amount payload)) (throw (ex-info "unlucky" {})))
                                            (update state :balance + (:amount payload))))
          app (start {"ledger" (assoc (ledger) :snapshots [broken])})]
      (try
        (doseq [amount [1 2 13 4]] (skilj/submit! app "ledger" "Move" {:to "a" :amount amount}))
        (is (thrown-with-msg? Exception #"unlucky" (skilj/catch-up-snapshots! app)))
        (is (= [[1 "{\"balance\": 3}"]] (map (juxt :as_of_sequence :state) (rows app))))
        (is (= 1 (:caught_up_to (first (q app "SELECT caught_up_to FROM bc_ledger.snapshot_progress")))))
        (finally (skilj/stop! app))))))

(defn- refusal
  "How starting with `contexts` is refused, or nil when it starts."
  [contexts]
  (try (skilj/stop! (start contexts)) nil
       (catch clojure.lang.ExceptionInfo e [(:skilj/error (ex-data e)) (ex-message e)])))

(deftest startup-refuses-ill-formed-queries-and-snapshots
  (when-db
    (let [with-query (fn [query] (update (ledger) :command-types conj
                                         {:name "Q" :schema move-schema :tag-mappings [{:key "account" :field "from"}]
                                          :consistency-query query :decide (fn [_ _ _] (skilj/accept))}))]
      (is (= [:invalid-consistency-query
              "command type Q in bounded context ledger: consistency_query() names snapshot Nope, which isn't registered in this bounded context"]
             (refusal {"ledger" (with-query [(skilj/snapshot-item "Nope" "account" "from")])})))
      (is (= [:invalid-consistency-query
              "command type Q in bounded context ledger: a consistency_query() item for snapshot Balance maps tag company, but the snapshot is keyed by account"]
             (refusal {"ledger" (with-query [(skilj/snapshot-item "Balance" "company" "from")])})))
      (is (= [:invalid-consistency-query
              "command type Q in bounded context ledger: a consistency_query() item for snapshot Balance folds every event carrying its tag, so it takes neither event types nor latest"]
             (refusal {"ledger" (with-query [(assoc (skilj/snapshot-item balance "from") :latest 1)])})))
      (is (= [:invalid-consistency-query
              "command type Q in bounded context ledger: consistency_query() tag account (field to) isn't one of its tag_mappings()"]
             (refusal {"ledger" (with-query [(skilj/snapshot-item balance "to")])})))
      (is (= [:invalid-consistency-query
              "command type Q in bounded context ledger: consistency_query() names event type Gone, which isn't registered in this bounded context"]
             (refusal {"ledger" (with-query [{:event-types ["Gone"] :tag-mappings [] :latest nil}])})))
      (is (nil? (refusal {"ledger" (with-query [{:event-types ["EventRetracted"] :tag-mappings [] :latest 1}])}))
          "a reserved type the bounded context registers is known")
      (is (= :invalid-consistency-query
             (first (refusal {"ledger" (with-query [(skilj/nothing) {:event-types ["Moved"] :tag-mappings [] :latest nil}])}))))
      (is (= :invalid-consistency-query
             (first (refusal {"ledger" (with-query [{:event-types ["Moved"] :tag-mappings [] :latest 0}])}))))
      (is (= [:invalid-config "bounded context ledger declares snapshot Balance twice"]
             (refusal {"ledger" (update (ledger) :snapshots conj balance)})))
      (is (= :invalid-config (first (refusal {"ledger" (update (ledger) :snapshots conj (dissoc balance :fold-for))})))))))

(deftest snapshot-items-derive-one-item-per-value
  (let [m [(q/snapshot-item "Balance" "account" "accounts")]]
    (is (= [{:event-types [] :tags [{:key "account" :value "a"}] :latest nil :snapshot "Balance"}
            {:event-types [] :tags [{:key "account" :value "b"}] :latest nil :snapshot "Balance"}]
           (q/derive-query m {"accounts" ["a" "b" "a"]})))
    (is (= [{:event-types [] :tags [] :latest nil :snapshot "Balance"}]
           (q/derive-query m {}))
        "no value, no state: an item matching nothing")
    (is (= {"event_types" [] "tags" [{"key" "account" "value" "a"}] "latest" nil "snapshot" "Balance"}
           (q/item->json (first (q/derive-query m {"accounts" ["a"]})))))))

(deftest a-snapshot-may-not-be-keyed-by-a-blind-tag-erased-with-its-subject
  (is (= [:blind-snapshot-conflict
          "snapshot Balance in bounded context c is keyed by blind tag account, which is erased with its subject: the snapshot's rows would keep the hash"]
         (try (snapshots/check-config! {"c" {:snapshots [balance]
                                              :blind-tags [{:tag-key "account" :erasure {:subject-key "who" :subject-tag "who"}}]}})
              nil
              (catch clojure.lang.ExceptionInfo e [(:skilj/error (ex-data e)) (ex-message e)]))))
  (is (nil? (snapshots/check-config! {"c" {:snapshots [balance] :blind-tags [{:tag-key "account" :erasure :keep}]}}))
      "a hash kept with the subject is fine"))
