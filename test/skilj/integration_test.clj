(ns skilj.integration-test
  "Runs against a real Postgres: set SKILJ_TEST_DATABASE_URL to a URL whose
  user may create databases (e.g. postgres://postgres:postgres@localhost:5432/postgres).
  Every test gets a fresh database, dropped afterwards."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [wallet.core :as wallet]))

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
  (skilj/start! (merge {:database-url *url* :contexts contexts :poll-interval-ms 100} opts)))

(defn- q [app sql & params] (db/query (:ds app) (into [sql] params)))

(deftest wallet-accepts-rejects-and-projects
  (when-db
    (let [app (start {"wallet" wallet/context})]
      (try
        (let [d (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 100})
              w (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 30})
              r (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 300})]
          (is (= :accepted (:outcome d)))
          (is (= [0] (map :sequence (:events d))))
          (is (= [1] (map :sequence (:events w))))
          (is (= :rejected (:outcome r)))
          (is (= "insufficient_funds" (:kind r)))
          (is (= "wallet w1 has balance 70, cannot withdraw 300" (:reason r)))
          (is (= [0 1] (map :sequence (:matching-events r))))
          (is (= {:balance 70} (:state (skilj/projection app "wallet" "Balance" "w1"))))
          (testing "rows as skilj writes them"
            (let [[c1 c2] (q app "SELECT id, external_id, payload, consistency_tags::text AS tags,
                                  consistency_boundary, consistency_query::text AS query,
                                  metadata_version FROM bc_wallet.commands ORDER BY id")
                  [e0 e1] (q app "SELECT * , tags::text AS t FROM bc_wallet.events ORDER BY sequence")]
              (is (= 2 (count (q app "SELECT 1 FROM bc_wallet.commands"))) "a rejection writes nothing")
              (is (re-matches #"[0-9a-f]{32}" (:external_id c1)))
              (is (= "{\"amount\":100,\"wallet_id\":\"w1\"}" (:payload c1)))
              (is (= [{"key" "wallet" "value" "w1"}] (json/read-str (:tags c1))))
              (is (nil? (:consistency_boundary c1)))
              (is (= 0 (:consistency_boundary c2)))
              (is (= [] (json/read-str (:query c2))))
              (is (= 1 (:metadata_version c1)))
              (is (= "command_triggered" (:origin_kind e0)))
              (is (= (:id c2) (:origin_command_id e1)))
              (is (= (:external_id c1) (:metadata_causation_id e0)))
              (is (= "Withdrawn" (:metadata_type e1)))
              (is (= 1 (:next_value (first (q app "SELECT next_value FROM bc_wallet.sequence")))))
              (is (= [{:tag_key "wallet" :tag_value "w1" :sequence 0} {:tag_key "wallet" :tag_value "w1" :sequence 1}]
                     (q app "SELECT tag_key, tag_value, sequence FROM bc_wallet.event_tags ORDER BY sequence"))
                  "skilj's trigger indexed the tags")
              (is (= 1 (:caught_up_to (first (q app "SELECT caught_up_to FROM bc_wallet.projections
                                                    WHERE name = 'Balance'"))))))))
        (finally (skilj/stop! app))))))

(deftest idempotency-keys
  (when-db
    (let [app (start {"wallet" wallet/context})]
      (try
        (let [a (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5} {:idempotency-key "k1"})
              b (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5} {:idempotency-key "k1"})
              c (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5}
                               {:idempotency-key "k1" :client-id "someone-else"})]
          (is (= :accepted (:outcome a)))
          (is (= {:outcome :deduplicated :sequences [0]} b))
          (is (= :accepted (:outcome c)) "keys are per client")
          (is (= 2 (count (skilj/events app "wallet")))))
        (finally (skilj/stop! app))))))

(defn- wallet-with-hook
  "The wallet context, its Withdraw decide calling `hook` before deciding."
  [hook]
  (update wallet/context :command-types
          (fn [cts] (mapv #(if (= "Withdraw" (:name %))
                             (assoc % :decide (fn [p evs ctx] (hook p) (wallet/decide-withdraw p evs ctx)))
                             %)
                          cts))))

(deftest a-conflicting-event-forces-a-new-decision
  (when-db
    (let [app (promise)
          calls (atom 0)
          context (wallet-with-hook
                   (fn [{:keys [amount]}]
                     (swap! calls inc)
                     (when (= 80 amount)
                       (when (= 1 @calls)
                         ;; another writer withdraws from the same wallet between the
                         ;; optimistic read and the lock
                         @(future (skilj/submit! @app "wallet" "Withdraw" {:wallet_id "w1" :amount 50}))))))
          a (start {"wallet" context})]
      (deliver app a)
      (try
        (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 100})
        (let [outcome (skilj/submit! a "wallet" "Withdraw" {:wallet_id "w1" :amount 80})]
          (is (= :rejected (:outcome outcome)))
          (is (= "wallet w1 has balance 50, cannot withdraw 80" (:reason outcome)))
          (is (= 3 @calls) "decided optimistically, by the other writer, and again under the lock")
          (is (= {:balance 50} (:state (skilj/projection a "wallet" "Balance" "w1")))))
        (finally (skilj/stop! a))))))

(deftest an-unrelated-event-is-no-conflict
  (when-db
    (let [app (promise)
          calls (atom 0)
          context (wallet-with-hook
                   (fn [{:keys [wallet_id]}]
                     (when (= "w1" wallet_id)
                       (when (= 1 (swap! calls inc))
                         @(future (skilj/submit! @app "wallet" "Deposit" {:wallet_id "w2" :amount 1}))))))
          a (start {"wallet" context})]
      (deliver app a)
      (try
        (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 100})
        (let [outcome (skilj/submit! a "wallet" "Withdraw" {:wallet_id "w1" :amount 80})]
          (is (= :accepted (:outcome outcome)))
          (is (= [2] (map :sequence (:events outcome))))
          (is (= 1 @calls) "no new decision for another wallet's event"))
        (finally (skilj/stop! a))))))

(def ^:private open-schema "{\"type\":\"object\"}")

(def courses
  {:event-types [{:name "CourseOpened" :schema open-schema :tag-mappings [{:key "course" :field "course_id"}]}
                 {:name "StudentEnrolled" :schema open-schema
                  :tag-mappings [{:key "student" :field "student_id"} {:key "course" :field "course_id"}]}]
   :command-types [{:name "OpenCourse" :schema open-schema :tag-mappings [{:key "course" :field "course_id"}]
                    :consistency-query [{:event-types ["CourseOpened"]
                                         :tag-mappings [{:key "course" :field "course_id"}] :latest 1}]
                    :decide (fn [{:keys [course_id capacity]} events _]
                              (if (seq events)
                                (skilj/reject "course_exists" "already open")
                                (skilj/accept (skilj/event "CourseOpened" {:course_id course_id :capacity capacity}))))}
                   {:name "Enroll" :schema open-schema
                    :tag-mappings [{:key "student" :field "student_id"} {:key "course" :field "course_id"}]
                    :decide (fn [{:keys [course_id student_id]} events _]
                              (let [capacity (some #(when (= "CourseOpened" (:event-type %)) (-> % :payload :capacity)) events)
                                    enrolled (count (filter #(and (= "StudentEnrolled" (:event-type %))
                                                                  (= course_id (-> % :payload :course_id))) events))]
                                (cond
                                  (nil? capacity) (skilj/reject "no_course" "no such course")
                                  (>= enrolled capacity) (skilj/reject "course_full" "full")
                                  :else (skilj/accept (skilj/event "StudentEnrolled"
                                                                   {:course_id course_id :student_id student_id})))))}
                   {:name "Note" :schema open-schema :tag-mappings [{:key "course" :field "course_id"}]
                    :consistency-query [(skilj/nothing)]
                    :decide (fn [_ events _] (if (seq events) (skilj/reject "saw_events" "") (skilj/accept)))}]
   :projections [{:name "Enrollments" :sync false :schema open-schema
                  :consumes #{"StudentEnrolled"} :initial {:count 0}
                  :project (fn [s _] (update s :count inc))}]})

(deftest two-entities-in-one-decision
  (when-db
    (let [app (start {"courses" courses})]
      (try
        (is (= :accepted (:outcome (skilj/submit! app "courses" "OpenCourse" {:course_id "c1" :capacity 1}))))
        (is (= "course_exists" (:kind (skilj/submit! app "courses" "OpenCourse" {:course_id "c1" :capacity 9}))))
        (is (= :accepted (:outcome (skilj/submit! app "courses" "Enroll" {:course_id "c1" :student_id "s1"}))))
        (is (= "course_full" (:kind (skilj/submit! app "courses" "Enroll" {:course_id "c1" :student_id "s2"}))))
        (is (= :accepted (:outcome (skilj/submit! app "courses" "Note" {:course_id "c1"})))
            "a query of nothing hands decide no events")
        (testing "consistency queries stored as skilj stores them"
          (is (= [[{"tags" [{"key" "course" "value" "c1"}] "latest" 1 "event_types" ["CourseOpened"]}]
                  [{"tags" [] "latest" nil "event_types" []}]]
                 (map #(json/read-str (:q %))
                      (q app "SELECT consistency_query::text AS q FROM bc_courses.commands
                              WHERE command_type_name IN ('OpenCourse', 'Note') ORDER BY id")))))
        (testing "async projection, caught up"
          (skilj/catch-up! app)
          (is (= {:count 1} (:state (skilj/projection app "courses" "Enrollments"))))
          (is (= 1 (:caught_up_to (first (q app "SELECT caught_up_to FROM bc_courses.projections"))))
              "the latest event; the Note command appended none"))
        (finally (skilj/stop! app))))))

(deftest subscriptions-see-every-event
  (when-db
    (let [app (start {"wallet" wallet/context})
          seen (atom [])]
      (try
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1})
        (let [unsubscribe (skilj/subscribe! app "wallet" #(swap! seen conj (:sequence %)) {:from :beginning})]
          (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 2})
          (loop [n 0] (when (and (< (count @seen) 2) (< n 100)) (Thread/sleep 50) (recur (inc n))))
          (is (= [0 1] @seen))
          (unsubscribe))
        (finally (skilj/stop! app))))))

(deftest restarting-changes-nothing
  (when-db
    (let [generation #(-> (q % "SELECT generation FROM bc_wallet.registrations_generation") first :generation)
          a (start {"wallet" wallet/context} :background? false)
          g1 (generation a)]
      (skilj/stop! a)
      (let [b (start {"wallet" wallet/context} :background? false)]
        (try
          (is (= g1 (generation b)) "an unchanged registration writes nothing")
          (is (= 12 (count (q b "SELECT version FROM _sqlx_migrations"))))
          (is (= [{:level 2 :min_compatible_level 2}]
                 (q b "SELECT level, min_compatible_level FROM skilj_schema_compatibility")))
          (finally (skilj/stop! b)))))))

(deftest an-undeclared-sync-projection-refuses-the-write
  (when-db
    (let [with-projection (start {"wallet" wallet/context} :background? false)
          without (start {"wallet" (dissoc wallet/context :projections)} :background? false)]
      (try
        (let [e (try (skilj/submit! without "wallet" "Deposit" {:wallet_id "w1" :amount 1}) nil
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (= :sync-projection-not-declared (:skilj/error (ex-data e))))
          (is (empty? (skilj/events without "wallet")) "nothing was written"))
        (finally (skilj/stop! with-projection) (skilj/stop! without))))))

(deftest refuses-what-it-cannot-honour
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (testing "an invalid payload"
          (is (= :invalid-payload
                 (:skilj/error (ex-data (try (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1"})
                                             (catch clojure.lang.ExceptionInfo e e)))))))
        (testing "an event type with encrypted fields"
          (q app "UPDATE bc_wallet.event_types SET sensitive_fields =
                  '[{\"field\":\"amount\",\"subject_key\":\"w\",\"subject_field\":\"wallet_id\"}]'
                  WHERE name = 'Deposited' RETURNING name")
          (is (= :protected-type
                 (:skilj/error (ex-data (try (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1})
                                             (catch clojure.lang.ExceptionInfo e e)))))))
        (finally (skilj/stop! app))))))

(deftest concurrent-withdrawals-never-overdraw
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 100})
        (let [outcomes (->> (range 30)
                            (mapv (fn [_] (future (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 10}))))
                            (mapv deref))]
          (is (= 10 (count (filter #(= :accepted (:outcome %)) outcomes))))
          (is (= 20 (count (filter #(= "insufficient_funds" (:kind %)) outcomes))))
          (is (= (range 11) (map :sequence (skilj/events app "wallet"))) "gapless")
          (is (= {:balance 0} (:state (skilj/projection app "wallet" "Balance" "w1")))))
        (finally (skilj/stop! app))))))

(deftest decide-gets-the-submission-instant
  (when-db
    (let [seen (atom nil)
          context (update wallet/context :command-types
                          (fn [cts] (mapv #(if (= "Deposit" (:name %))
                                             (assoc % :decide (fn [p evs ctx] (reset! seen ctx)
                                                                (wallet/decide-deposit p evs ctx)))
                                             %)
                                          cts)))
          app (start {"wallet" context} :background? false)]
      (try
        (let [{:keys [command events]} (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1})]
          (is (instance? java.time.Instant (:now @seen)))
          (is (= (:now @seen) (get-in command [:metadata :created-at]) (get-in (first events) [:metadata :created-at])))
          (is (= (:now @seen)
                 (db/->instant (:metadata_created_at (first (q app "SELECT metadata_created_at FROM bc_wallet.commands"))))))
          (is (= {:bounded-context "wallet" :command-type "Deposit"} (dissoc @seen :now))))
        (finally (skilj/stop! app))))))

;; --- projection rebuilds ------------------------------------------------------

(defn- state-schema
  "A projection state schema with integer `fields`, the first required."
  [& fields]
  (json/write-str {"type" "object"
                   "properties" (into {} (map (fn [f] [f {"type" "integer"}])) fields)
                   "required" [(first fields)]}))

(defn- activity
  "An async projection counting a wallet's events of the types it consumes."
  [schema consumes & {:as more}]
  (merge {:name "Activity" :schema schema :consumes consumes :initial {:count 0}
          :keys (fn [e] [(-> e :payload :wallet_id)])
          :project (fn [state _] (update state :count inc))}
         more))

(defn- with-projections [projections]
  (update wallet/context :projections into projections))

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))

(deftest a-changed-projection-is-staged-and-rebuilt
  (when-db
    (let [v1 (with-projections [(activity (state-schema "count") #{"Deposited"})])
          v2 (with-projections [(activity (state-schema "count" "extra") #{"Deposited" "Withdrawn"})])
          live #(first (q % "SELECT schema_version, sync, caught_up_to FROM bc_wallet.projections WHERE name = 'Activity'"))
          consumed #(set (map :event_type_name (q % "SELECT event_type_name FROM bc_wallet.projection_consumed_event_types WHERE projection_name = 'Activity'")))
          a (start {"wallet" v1} :background? false)]
      (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 50})
      (skilj/submit! a "wallet" "Withdraw" {:wallet_id "w1" :amount 20})
      (skilj/catch-up! a)
      (is (= {:count 1} (:state (skilj/projection a "wallet" "Activity" "w1"))))
      (skilj/stop! a)
      (let [b (start {"wallet" v2} :background? false)]
        (try
          (testing "the registration stages a rebuild and leaves the live projection alone"
            (is (= {:schema_version 1 :sync false :caught_up_to 1} (live b)))
            (is (= #{"Deposited"} (consumed b)))
            (is (= {:pending {:status :pending :schema (state-schema "count" "extra") :schema-version 2
                              :sync false :caught-up-to nil :consumes #{"Deposited" "Withdrawn"}}
                    :building nil}
                   (skilj/projection-rebuilds b "wallet" "Activity"))))
          (testing "the live fold pauses while it is staged"
            (skilj/submit! b "wallet" "Deposit" {:wallet_id "w1" :amount 5})
            (skilj/catch-up! b)
            (is (= {:count 1} (:state (skilj/projection b "wallet" "Activity" "w1"))))
            (is (= 1 (:caught_up_to (live b)))))
          (testing "restarting with the same definition stages nothing new"
            (let [generation #(-> (q % "SELECT generation FROM bc_wallet.registrations_generation") first :generation)
                  g (generation b)
                  c (start {"wallet" v2} :background? false)]
              (skilj/stop! c)
              (is (= g (generation b)))))
          (testing "triggered, it replays the stream and is promoted once caught up"
            (skilj/rebuild-projection! b "wallet" "Activity")
            (is (= :building (-> (skilj/projection-rebuilds b "wallet" "Activity") :building :status)))
            (skilj/catch-up! b)
            (is (= {:pending nil :building nil} (skilj/projection-rebuilds b "wallet" "Activity")))
            (is (= {:schema_version 2 :sync false :caught_up_to 2} (live b)))
            (is (= #{"Deposited" "Withdrawn"} (consumed b)))
            (is (= (state-schema "count" "extra")
                   (:schema (first (q b "SELECT schema FROM bc_wallet.projections WHERE name = 'Activity'")))))
            (is (= {:state {:count 3} :as-of-sequence 2}
                   (select-keys (skilj/projection b "wallet" "Activity" "w1") [:state :as-of-sequence])))
            (is (empty? (q b "SELECT 1 FROM bc_wallet.projection_rebuild_state"))))
          (testing "and folds live again"
            (skilj/submit! b "wallet" "Withdraw" {:wallet_id "w1" :amount 1})
            (skilj/catch-up! b)
            (is (= {:count 4} (:state (skilj/projection b "wallet" "Activity" "w1")))))
          (testing "nothing staged is refused"
            (is (= :no-projection-rebuild-staged (error-of #(skilj/rebuild-projection! b "wallet" "Activity"))))
            (is (= :no-projection-rebuild-staged (error-of #(skilj/discard-projection-rebuild! b "wallet" "Activity")))))
          (finally (skilj/stop! b)))))))

(deftest trivial-projection-changes-apply-in-place
  (when-db
    (let [sync-v1 (with-projections [(activity (state-schema "count") #{"Deposited"} :sync true)])
          ;; async now, and consuming a type with no events yet
          async-v2 (with-projections [(activity (state-schema "count") #{"Deposited" "Withdrawn"})])
          a (start {"wallet" sync-v1} :background? false)]
      (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 50})
      (skilj/stop! a)
      (let [b (start {"wallet" async-v2} :background? false)]
        (try
          (is (= {:pending nil :building nil} (skilj/projection-rebuilds b "wallet" "Activity")))
          (is (= [{:sync false :schema_version 1 :caught_up_to 0}]
                 (q b "SELECT sync, schema_version, caught_up_to FROM bc_wallet.projections WHERE name = 'Activity'")))
          (is (= #{"Deposited" "Withdrawn"}
                 (set (map :event_type_name (q b "SELECT event_type_name FROM bc_wallet.projection_consumed_event_types WHERE projection_name = 'Activity'")))))
          (skilj/submit! b "wallet" "Withdraw" {:wallet_id "w1" :amount 5})
          (skilj/catch-up! b)
          (is (= {:count 2} (:state (skilj/projection b "wallet" "Activity" "w1"))))
          (finally (skilj/stop! b)))))
    (testing "but dropping a consumed type that has events stages a rebuild, as does turning sync"
      (let [app (start {"wallet" (with-projections [(activity (state-schema "count") #{"Deposited" "Withdrawn"})])}
                       :background? false)]
        (skilj/stop! app)
        (let [b (start {"wallet" (with-projections [(activity (state-schema "count") #{"Withdrawn"} :sync true)])}
                       :background? false)]
          (try
            (is (= {:sync true :consumes #{"Withdrawn"} :schema-version 1}
                   (-> (skilj/projection-rebuilds b "wallet" "Activity") :pending
                       (select-keys [:sync :consumes :schema-version]))))
            (finally (skilj/stop! b))))))))

(defn- balance-v2
  "The wallet's Balance with an optional `deposits` field added to its state."
  [& {:as more}]
  (update wallet/context :projections
          (fn [ps] (mapv #(merge (assoc % :schema (state-schema "balance" "deposits")
                                        :project (fn [state {:keys [event-type payload]}]
                                                   (case event-type
                                                     "Deposited" (-> state (update :balance + (:amount payload))
                                                                     (update :deposits (fnil inc 0)))
                                                     "Withdrawn" (update state :balance - (:amount payload)))))
                                 more)
                         ps))))

(deftest a-sync-projection-being-rebuilt-pauses-writes
  (when-db
    (let [a (start {"wallet" wallet/context} :background? false)]
      (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 50})
      (skilj/stop! a))
    (let [b (start {"wallet" (balance-v2)} :background? false)]
      (try
        (is (= 2 (-> (skilj/projection-rebuilds b "wallet" "Balance") :pending :schema-version)))
        (testing "a write is refused while a rebuild is staged"
          (is (= :live-fold-paused (error-of #(skilj/submit! b "wallet" "Deposit" {:wallet_id "w1" :amount 1}))))
          (is (= 1 (count (skilj/events b "wallet"))) "nothing was written"))
        (testing "and after it is discarded, while this instance declares another schema than the live one"
          (skilj/discard-projection-rebuild! b "wallet" "Balance")
          (is (= {:pending nil :building nil} (skilj/projection-rebuilds b "wallet" "Balance")))
          (is (= :live-fold-paused (error-of #(skilj/submit! b "wallet" "Deposit" {:wallet_id "w1" :amount 1})))))
        (finally (skilj/stop! b))))
    (testing ":live-fold-compatible lets the live projection keep folding"
      (let [c (start {"wallet" (balance-v2 :live-fold-compatible true)} :background? false)]
        (try
          (is (some? (:pending (skilj/projection-rebuilds c "wallet" "Balance"))) "restaged")
          (skilj/submit! c "wallet" "Deposit" {:wallet_id "w1" :amount 1})
          (is (= {:balance 51 :deposits 1} (:state (skilj/projection c "wallet" "Balance" "w1"))))
          (testing "and a rebuild of it is promoted as sync"
            (skilj/rebuild-projection! c "wallet" "Balance")
            (skilj/catch-up! c)
            (is (= {:pending nil :building nil} (skilj/projection-rebuilds c "wallet" "Balance")))
            (is (= [{:sync true :schema_version 2 :caught_up_to 1}]
                   (q c "SELECT sync, schema_version, caught_up_to FROM bc_wallet.projections WHERE name = 'Balance'")))
            (is (= {:balance 51 :deposits 2} (:state (skilj/projection c "wallet" "Balance" "w1")))))
          (finally (skilj/stop! c)))))
    (testing "without it, writes go through again once the rebuild is promoted"
      (let [d (start {"wallet" (balance-v2)} :background? false)]
        (try
          (is (= {:pending nil :building nil} (skilj/projection-rebuilds d "wallet" "Balance")))
          (skilj/submit! d "wallet" "Deposit" {:wallet_id "w1" :amount 4})
          (is (= {:balance 55 :deposits 3} (:state (skilj/projection d "wallet" "Balance" "w1"))))
          (finally (skilj/stop! d)))))))

(deftest schemas-only-evolve-backwards-compatibly
  (when-db
    (let [a (start {"wallet" (balance-v2)} :background? false)]
      (skilj/stop! a))
    (testing "a projection whose schema drops a field is refused"
      (let [narrowed (update wallet/context :projections
                             (fn [ps] (mapv #(assoc % :schema (state-schema "deposits")) ps)))]
        (is (= :schema-incompatible (error-of #(start {"wallet" narrowed} :background? false))))))
    (testing "an instance declaring an older schema leaves the newer one alone"
      (let [b (start {"wallet" wallet/context} :background? false)]
        (try
          (is (= {:pending nil :building nil} (skilj/projection-rebuilds b "wallet" "Balance")))
          (is (= (state-schema "balance" "deposits")
                 (:schema (first (q b "SELECT schema FROM bc_wallet.projections WHERE name = 'Balance'")))))
          (finally (skilj/stop! b)))))
    (testing "an event type whose schema gains a required field is refused"
      (let [stricter (update wallet/context :event-types
                             (fn [ets] (mapv #(if (= "Deposited" (:name %))
                                                (assoc % :schema (json/write-str
                                                                  {"type" "object"
                                                                   "properties" {"wallet_id" {"type" "string"}
                                                                                 "amount" {"type" "integer"}
                                                                                 "note" {"type" "string"}}
                                                                   "required" ["wallet_id" "amount" "note"]}))
                                                %)
                                             ets)))]
        (is (= :schema-incompatible (error-of #(start {"wallet" stricter} :background? false))))))
    (testing "and one that swaps a tag mapping key for another"
      (let [retagged (update wallet/context :event-types
                             (fn [ets] (mapv #(if (= "Deposited" (:name %))
                                                (assoc % :tag-mappings [{:key "account" :field "wallet_id"}])
                                                %)
                                             ets)))]
        (is (= :tag-mapping-key-dropped (error-of #(start {"wallet" retagged} :background? false))))))
    (testing "where only dropping one reads as an older instance, and leaves the type alone"
      (let [untagged (update wallet/context :event-types
                             (fn [ets] (mapv #(if (= "Deposited" (:name %)) (assoc % :tag-mappings []) %) ets)))
            b (start {"wallet" untagged} :background? false)]
        (try
          (is (= [{"key" "wallet" "field" "wallet_id"}]
                 (json/read-str (:t (first (q b "SELECT tag_mappings::text AS t FROM bc_wallet.event_types WHERE name = 'Deposited'"))))))
          (finally (skilj/stop! b)))))))

(deftest a-type-schema-version-counts-schema-changes
  (when-db
    (let [loosened (update wallet/context :event-types
                           (fn [ets] (mapv #(if (= "Deposited" (:name %))
                                              (assoc % :schema (json/write-str
                                                                {"type" "object"
                                                                 "properties" {"wallet_id" {"type" "string"}
                                                                               "amount" {"type" "integer"}
                                                                               "note" {"type" "string"}}
                                                                 "required" ["wallet_id" "amount"]}))
                                              %)
                                           ets)))
          version #(:schema_version (first (q % "SELECT schema_version FROM bc_wallet.event_types WHERE name = 'Deposited'")))
          a (start {"wallet" wallet/context} :background? false)]
      (is (= 1 (version a)))
      (skilj/stop! a)
      (let [b (start {"wallet" loosened} :background? false)]
        (is (= 2 (version b)))
        (skilj/stop! b))
      (let [c (start {"wallet" loosened} :background? false)]
        (try
          (is (= 2 (version c)) "an unchanged schema keeps its version")
          (skilj/submit! c "wallet" "Deposit" {:wallet_id "w1" :amount 1})
          (is (= 2 (:metadata_version (first (q c "SELECT metadata_version FROM bc_wallet.events")))))
          (finally (skilj/stop! c)))))))

;; --- partitioned projections ---------------------------------------------------

(def ^:private wallets (mapv #(str "w" %) (range 12)))

(defn- deposit-to-every-wallet! [app times]
  (dotimes [_ times]
    (doseq [w wallets]
      (skilj/submit! app "wallet" "Deposit" {:wallet_id w :amount 1}))))

(defn- activity-counts [app]
  (into {} (map (fn [w] [w (-> (skilj/projection app "wallet" "Activity" w) :state :count)])) wallets))

(defn- partition-progress [app]
  (into (sorted-map) (map (juxt :partition_index :caught_up_to))
        (q app "SELECT partition_index, caught_up_to FROM bc_wallet.projection_partition_progress
                WHERE projection_name = 'Activity'")))

(defn- activity-caught-up-to [app]
  (:caught_up_to (first (q app "SELECT caught_up_to FROM bc_wallet.projections WHERE name = 'Activity'"))))

(deftest a-partitioned-projection-folds-every-key-once
  (when-db
    (let [context (with-projections [(activity (state-schema "count") #{"Deposited"} :partition-count 4)])
          app (start {"wallet" context} :background? false)]
      (try
        (deposit-to-every-wallet! app 3)
        (skilj/catch-up! app)
        (is (= (zipmap wallets (repeat 3)) (activity-counts app)))
        (testing "each partition's progress is recorded, and caught_up_to is the lowest"
          (is (= (zipmap (range 4) (repeat 35)) (partition-progress app)))
          (is (= 35 (activity-caught-up-to app))))
        (testing "the keys spread over the partitions"
          (is (< 1 (count (set (map #(projections/partition-for-key % 4) wallets))))))
        (testing "an event of a type it doesn't consume moves only the positions"
          (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w0" :amount 1})
          (skilj/catch-up! app)
          (is (= 36 (activity-caught-up-to app)))
          (is (= (zipmap wallets (repeat 3)) (activity-counts app))))
        (finally (skilj/stop! app))))))

(deftest concurrent-instances-share-a-partitioned-projection
  (when-db
    (let [context (with-projections [(activity (state-schema "count") #{"Deposited"} :partition-count 4)])
          apps (vec (repeatedly 3 #(start {"wallet" context} :background? false)))]
      (try
        (deposit-to-every-wallet! (first apps) 5)
        (run! deref (mapv #(future (skilj/catch-up! %)) apps))
        (run! skilj/catch-up! apps)
        (is (= (zipmap wallets (repeat 5)) (activity-counts (first apps))))
        (is (= 59 (activity-caught-up-to (first apps))))
        (finally (run! skilj/stop! apps))))))

(deftest changing-the-partition-count-needs-no-rebuild
  (when-db
    (let [declare #(with-projections [(activity (state-schema "count") #{"Deposited"} :partition-count %)])
          a (start {"wallet" (declare 1)} :background? false)]
      (deposit-to-every-wallet! a 1)
      (skilj/catch-up! a)
      (is (empty? (partition-progress a)) "an unpartitioned projection has no partition rows")
      (skilj/stop! a)
      (let [b (start {"wallet" (declare 3)} :background? false)]
        (try
          (is (= {:pending nil :building nil} (skilj/projection-rebuilds b "wallet" "Activity")))
          (deposit-to-every-wallet! b 1)
          (skilj/catch-up! b)
          (testing "new partitions start where the projection was, so nothing is folded twice"
            (is (= (zipmap wallets (repeat 2)) (activity-counts b)))
            (is (= (zipmap (range 3) (repeat 23)) (partition-progress b))))
          (finally (skilj/stop! b))))
      (let [c (start {"wallet" (declare 2)} :background? false)]
        (try
          (deposit-to-every-wallet! c 1)
          (skilj/catch-up! c)
          (testing "fewer partitions: a leftover partition row doesn't hold caught_up_to back"
            (is (= (zipmap wallets (repeat 3)) (activity-counts c)))
            (is (= 35 (activity-caught-up-to c)))
            (is (= {0 35 1 35 2 23} (partition-progress c))))
          (finally (skilj/stop! c)))))))

(deftest a-partitioned-projection-pauses-while-a-rebuild-is-staged
  (when-db
    (let [a (start {"wallet" (with-projections [(activity (state-schema "count") #{"Deposited"} :partition-count 2)])}
                   :background? false)]
      (deposit-to-every-wallet! a 1)
      (skilj/catch-up! a)
      (skilj/stop! a)
      (let [b (start {"wallet" (with-projections [(activity (state-schema "count" "extra") #{"Deposited"}
                                                            :partition-count 2)])}
                     :background? false)]
        (try
          (deposit-to-every-wallet! b 1)
          (skilj/catch-up! b)
          (is (= (zipmap wallets (repeat 1)) (activity-counts b)))
          (is (= 11 (activity-caught-up-to b)))
          (testing "promoted, it folds live again per partition"
            (skilj/rebuild-projection! b "wallet" "Activity")
            (skilj/catch-up! b)
            (is (= (zipmap wallets (repeat 2)) (activity-counts b)))
            (deposit-to-every-wallet! b 1)
            (skilj/catch-up! b)
            (is (= (zipmap wallets (repeat 3)) (activity-counts b)))
            (is (= 35 (activity-caught-up-to b))))
          (finally (skilj/stop! b)))))))

(deftest a-partition-count-must-be-positive
  (when-db
    (is (= :invalid-registration
           (error-of #(start {"wallet" (with-projections [(activity (state-schema "count") #{"Deposited"}
                                                                    :partition-count 0)])}))))))
