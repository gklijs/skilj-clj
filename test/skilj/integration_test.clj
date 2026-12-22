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
            [skilj.scheduler]
            [skilj.tokens]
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

;; --- scheduled event types ----------------------------------------------------

(def ^:private tick-schema
  {"type" "object" "properties" {"zone" {"type" "string"}} "required" ["zone"]})

(defn- clock
  "A context with an hourly scheduled event type, Ticked, and a sync
  projection counting its events."
  [policy & {:keys [schedule payload] :or {schedule "0 0 * * * *"}}]
  {:event-types [(cond-> {:name "Ticked" :schema tick-schema
                          :tag-mappings [{:key "zone" :field "zone"}]}
                   schedule (assoc :schedule schedule :missed-occurrence-policy policy
                                   :scheduled-payload (or payload (fn [_] {:zone "eu"}))))]
   :projections [{:name "Ticks" :sync true
                  :schema {"type" "object" "properties" {"count" {"type" "integer"}}}
                  :consumes #{"Ticked"} :initial {:count 0}
                  :project (fn [state _] (update state :count inc))}]})

(defn- at [s] (java.time.Instant/parse s))

(defn- schedule-row [app]
  (let [row (first (q app "SELECT system_triggered_allowed, system_triggered_schedule,
                           missed_occurrence_policy, schedule_position, last_fired_at
                           FROM bc_clock.event_types WHERE name = 'Ticked'"))]
    (-> row
        (update :schedule_position #(some-> % db/->instant str))
        (update :last_fired_at #(some-> % db/->instant str)))))

(defn- set-position! [app instant]
  (db/execute! (:ds app) ["UPDATE bc_clock.event_types SET schedule_position = ? WHERE name = 'Ticked'"
                          (java.time.OffsetDateTime/ofInstant (at instant) java.time.ZoneOffset/UTC)]))

(deftest registering-a-schedule-anchors-its-position
  (when-db
    (let [before (java.time.Instant/now)
          app (start {"clock" (clock :replay-backlog)} :background? false)]
      (try
        (let [row (schedule-row app)]
          (is (= {:system_triggered_allowed true :system_triggered_schedule "0 0 * * * *"
                  :missed_occurrence_policy "replay_backlog" :last_fired_at nil}
                 (dissoc row :schedule_position)))
          (is (not (.isBefore (at (:schedule_position row)) (.truncatedTo before java.time.temporal.ChronoUnit/MICROS)))))
        (testing "registering again leaves the position where the scheduler left it"
          (set-position! app "2026-01-01T00:00:00Z")
          (skilj/stop! app)
          (let [again (start {"clock" (clock :fire-once)} :background? false)]
            (try
              (is (= {:system_triggered_allowed true :system_triggered_schedule "0 0 * * * *"
                      :missed_occurrence_policy "fire_once" :last_fired_at nil
                      :schedule_position "2026-01-01T00:00:00Z"}
                     (schedule-row again)))
              (finally (skilj/stop! again)))))
        (testing "declared without a schedule, scheduling is switched off; switched on again, re-anchored"
          (let [off (start {"clock" (clock nil :schedule nil)} :background? false)]
            (is (= {:system_triggered_allowed false :system_triggered_schedule nil
                    :missed_occurrence_policy nil :last_fired_at nil
                    :schedule_position "2026-01-01T00:00:00Z"}
                   (schedule-row off)))
            (skilj/stop! off))
          (let [on (start {"clock" (clock :skip)} :background? false)]
            (try
              (is (.isAfter (at (:schedule_position (schedule-row on))) (at "2026-12-01T00:00:00Z")))
              (finally (skilj/stop! on)))))
        (finally (skilj/stop! app))))))

(deftest replay-backlog-fires-every-missed-occurrence
  (when-db
    (let [app (start {"clock" (clock :replay-backlog)} :background? false)]
      (try
        (set-position! app "2026-01-01T00:00:00Z")
        (let [written (skilj/run-scheduler! app (at "2026-01-01T03:30:00Z"))]
          (is (= [0 1 2] (map :sequence written)))
          (is (= {:system_triggered_allowed true :system_triggered_schedule "0 0 * * * *"
                  :missed_occurrence_policy "replay_backlog"
                  :schedule_position "2026-01-01T03:00:00Z" :last_fired_at "2026-01-01T03:00:00Z"}
                 (schedule-row app)))
          (testing "rows as skilj writes them"
            (let [rows (q app "SELECT *, tags::text AS t FROM bc_clock.events ORDER BY sequence")]
              (is (= ["system_triggered"] (distinct (map :origin_kind rows))))
              (is (= ["system"] (distinct (map :metadata_client_id rows))))
              (is (= [nil] (distinct (map :metadata_causation_id rows))))
              (is (every? #(re-matches #"[0-9a-f]{32}" %) (map :metadata_correlation_id rows)))
              (is (= 3 (count (distinct (map :metadata_correlation_id rows)))) "every occurrence is a root")
              (is (= ["Ticked"] (distinct (map :metadata_type rows))))
              (is (= [1] (distinct (map :metadata_version rows))))
              (is (= ["{\"zone\":\"eu\"}"] (distinct (map :payload rows))))
              (is (= [[{"key" "zone" "value" "eu"}]] (distinct (map #(json/read-str (:t %)) rows))))
              (is (= [(at "2026-01-01T03:30:00Z")] (distinct (map #(db/->instant (:metadata_created_at %)) rows)))
                  "created_at is the write's clock, not the occurrence")
              (is (nil? (:origin_command_id (first rows))))))
          (is (= {:count 3} (:state (skilj/projection app "clock" "Ticks"))) "sync projections fold them"))
        (testing "nothing more is due"
          (is (= [] (skilj/run-scheduler! app (at "2026-01-01T03:59:59Z")))))
        (testing "the next occurrence fires once it is due"
          (is (= [3] (map :sequence (skilj/run-scheduler! app (at "2026-01-01T04:00:00Z"))))))
        (finally (skilj/stop! app))))))

(deftest fire-once-collapses-a-backlog-into-its-last-occurrence
  (when-db
    (let [app (start {"clock" (clock :fire-once)} :background? false)]
      (try
        (set-position! app "2026-01-01T00:00:00Z")
        (is (= [0] (map :sequence (skilj/run-scheduler! app (at "2026-01-01T05:10:00Z")))))
        (is (= "2026-01-01T05:00:00Z" (:schedule_position (schedule-row app))))
        (is (= "2026-01-01T05:00:00Z" (:last_fired_at (schedule-row app))))
        (is (= [] (skilj/run-scheduler! app (at "2026-01-01T05:59:00Z"))))
        (finally (skilj/stop! app))))))

(deftest skip-closes-a-gap-without-firing
  (when-db
    (let [app (start {"clock" (clock :skip)} :background? false)]
      (try
        (set-position! app "2026-01-01T00:00:00Z")
        (testing "a backlog of more than one occurrence is a gap"
          (is (= [] (skilj/run-scheduler! app (at "2026-01-01T05:10:00Z"))))
          (is (= "2026-01-01T05:10:00Z" (:schedule_position (schedule-row app))))
          (is (nil? (:last_fired_at (schedule-row app)))))
        (testing "with no gap, the next occurrence fires"
          (is (= [0] (map :sequence (skilj/run-scheduler! app (at "2026-01-01T06:00:01Z")))))
          (is (= "2026-01-01T06:00:00Z" (:last_fired_at (schedule-row app)))))
        (testing "one missed occurrence with nothing later due isn't a gap"
          (is (= [1] (map :sequence (skilj/run-scheduler! app (at "2026-01-01T07:59:00Z"))))))
        (finally (skilj/stop! app))))))

(deftest an-occurrence-fires-once-across-instances
  (when-db
    (let [a (start {"clock" (clock :replay-backlog)} :background? false)
          b (start {"clock" (clock :replay-backlog)} :background? false)
          definition (first (:event-types (clock :replay-backlog)))
          sync {"Ticks" (first (:projections (clock :replay-backlog)))}]
      (try
        (set-position! a "2026-01-01T00:00:00Z")
        (let [opts {:now (at "2026-01-01T01:00:30Z") :sync-projections sync}
              results (pmap (fn [app] (skilj.scheduler/fire! (:ds app) "clock" definition
                                                            (at "2026-01-01T01:00:00Z") opts))
                            [a b a b])]
          (is (= 1 (count (remove nil? results))))
          (is (= 1 (count (q a "SELECT 1 FROM bc_clock.events")))))
        (testing "an occurrence that isn't due yet, or isn't one, doesn't fire"
          (is (nil? (skilj.scheduler/fire! (:ds a) "clock" definition (at "2026-01-01T02:00:00Z")
                                           {:now (at "2026-01-01T01:59:59Z") :sync-projections sync}))))
        (finally (skilj/stop! a) (skilj/stop! b))))))

(deftest a-failing-scheduled-payload-holds-the-occurrence-back
  (when-db
    (let [bad (atom true)
          app (start {"clock" (clock :replay-backlog
                                     :payload (fn [_] (if @bad {:zone 7} {:zone "eu"})))}
                     :background? false)]
      (try
        (set-position! app "2026-01-01T00:00:00Z")
        (is (= :invalid-event-payload (error-of #(skilj/run-scheduler! app (at "2026-01-01T02:30:00Z")))))
        (is (= "2026-01-01T00:00:00Z" (:schedule_position (schedule-row app))))
        (is (= 0 (count (q app "SELECT 1 FROM bc_clock.events"))))
        (reset! bad false)
        (is (= [0 1] (map :sequence (skilj/run-scheduler! app (at "2026-01-01T02:30:00Z")))))
        (finally (skilj/stop! app))))))

(deftest the-worker-raises-scheduled-event-types
  (when-db
    (let [app (start {"clock" (clock :replay-backlog :schedule "* * * * * *")} :scheduler-interval-ms 100)]
      (try
        (Thread/sleep 2500)
        (is (<= 1 (count (q app "SELECT 1 FROM bc_clock.events"))))
        (finally (skilj/stop! app))))))

(deftest a-schedule-must-be-complete-and-valid
  (when-db
    (is (= :invalid-registration
           (error-of #(start {"clock" (update-in (clock :skip) [:event-types 0] dissoc :missed-occurrence-policy)}))))
    (is (= :invalid-registration
           (error-of #(start {"clock" (update-in (clock :skip) [:event-types 0] dissoc :scheduled-payload)}))))
    (is (= :invalid-registration (error-of #(start {"clock" (clock :skip :schedule "0 0 3 * *")}))))
    (is (= :invalid-registration (error-of #(start {"clock" (clock :sometimes)}))))))

;; --- access tokens ------------------------------------------------------------

(deftest tokens-are-minted-and-revoked-in-skiljs-rows
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (let [t (skilj/create-external-event-token! app "wallet" "Deposited" {:scope "w1"})
              row (first (q app "SELECT * FROM bc_wallet.access_tokens WHERE id = ?" (:id t)))]
          (is (re-matches #"[0-9a-f]{32}" (:id t)))
          (is (re-matches #"[0-9a-f]{64}" (:secret t)))
          (is (= (str (:id t) "." (:secret t)) (:credential t)))
          (is (= {:kind "external_event" :status "active" :event_type_name "Deposited"
                  :command_type_name nil :scope "w1" :start_from "beginning" :revoked_at nil
                  :start_at_sequence nil :start_at_time nil}
                 (select-keys row [:kind :status :event_type_name :command_type_name :scope :start_from
                                   :revoked_at :start_at_sequence :start_at_time])))
          (is (= (skilj.tokens/hash-secret (:secret t)) (:secret row)) "only the hash is stored")
          (is (= [{:bounded_context "wallet"}]
                 (q app "SELECT bounded_context FROM access_token_index WHERE id = ?" (:id t))))
          (is (= (dissoc t :secret :credential) (skilj/token app (:id t))))
          (testing "the credential authenticates; a wrong secret doesn't"
            (is (= (:id t) (:id (skilj.tokens/authenticate (:ds app) (:credential t)))))
            (is (nil? (skilj.tokens/authenticate (:ds app) (str (:id t) "." (apply str (repeat 64 "0"))))))
            (is (nil? (skilj.tokens/authenticate (:ds app) (:id t)))))
          (testing "every kind"
            (let [d (skilj/create-direct-creation-token! app "wallet" "Withdrawn")
                  c (skilj/create-command-token! app "wallet" "Withdraw")
                  r (skilj/create-event-read-token! app "wallet" "Deposited"
                                                    {:start-from :at-sequence :start-at-sequence 5})]
              (is (= [:external-event :direct-creation :command :event-read]
                     (map :kind (skilj/tokens app "wallet"))))
              (is (= "Withdraw" (:command-type (skilj/token app (:id c)))))
              (is (nil? (:scope (skilj/token app (:id d)))))
              (is (= {:start-from :at-sequence :start-at-sequence 5 :start-at-time nil}
                     (select-keys (skilj/token app (:id r)) [:start-from :start-at-sequence :start-at-time])))))
          (testing "revoked once"
            (let [revoked (skilj/revoke-token! app (:id t))]
              (is (= :revoked (:status revoked)))
              (is (some? (:revoked-at revoked)))
              (is (= revoked (skilj/token app (:id t))))
              (is (= :revoked (:status (skilj.tokens/authenticate (:ds app) (:credential t))))))
            (is (= :token-not-active (error-of #(skilj/revoke-token! app (:id t)))))
            (is (= :unknown-token (error-of #(skilj/revoke-token! app "nope"))))))
        (finally (skilj/stop! app))))))

(deftest a-token-needs-a-registered-type-and-a-coherent-start
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (is (= :unregistered-event-type (error-of #(skilj/create-external-event-token! app "wallet" "Nope"))))
        (is (= :unregistered-command-type (error-of #(skilj/create-command-token! app "wallet" "Deposited"))))
        (is (= :unknown-bounded-context (error-of #(skilj/create-command-token! app "nowhere" "Withdraw"))))
        (is (= :start-at-sequence-mismatch
               (error-of #(skilj/create-event-read-token! app "wallet" "Deposited" {:start-from :at-sequence}))))
        (is (= :start-at-time-mismatch
               (error-of #(skilj/create-event-read-token! app "wallet" "Deposited"
                                                          {:start-from :at-time :start-at-sequence 1}))))
        (is (= :start-at-value-not-allowed
               (error-of #(skilj/create-event-read-token! app "wallet" "Deposited" {:start-at-sequence 1}))))
        (is (= :start-at-value-not-allowed
               (error-of #(skilj/create-command-token! app "wallet" "Withdraw" {:start-from :latest}))))
        (is (empty? (skilj/tokens app "wallet")) "nothing refused is written")
        (finally (skilj/stop! app))))))

;; --- events created by adapters -----------------------------------------------

(defn- sensors
  "A context whose Reading events adapters create, owned by their sensor, and
  a sync projection counting them per sensor. Calibrated takes neither kind."
  [& {:keys [external direct] :or {external true direct true}}]
  {:event-types [{:name "Reading"
                  :schema {"type" "object" "properties" {"sensor_id" {"type" "string"}
                                                          "value" {"type" "number"}}
                           "required" ["sensor_id" "value"]}
                  :tag-mappings [{:key "sensor" :field "sensor_id"}]
                  :owner-tag-key "sensor"
                  :external-creation-allowed external
                  :direct-creation-allowed direct}
                 {:name "Calibrated" :schema {"type" "object"}}]
   :projections [{:name "Readings" :sync true
                  :schema {"type" "object" "properties" {"count" {"type" "integer"}}}
                  :consumes #{"Reading"} :initial {:count 0}
                  :keys (fn [e] [(-> e :payload :sensor_id)])
                  :project (fn [state _] (update state :count inc))}]})

(defn- reading [sensor value & {:as more}]
  (merge {:payload {:sensor_id sensor :value value}
          :source-content (str "{\"s\":\"" sensor "\",\"v\":" value "}")}
         more))

(defn- event-count [app] (count (q app "SELECT 1 FROM bc_sensors.events")))

(deftest an-external-event-is-written-as-skilj-writes-it
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false)]
      (try
        (let [t (skilj/create-external-event-token! app "sensors" "Reading")
              {:keys [outcome event]} (skilj/submit-external-event!
                                       app (:credential t)
                                       (reading "s1" 21.5 :source-context "topic-a:0:17" :causation-id "msg-17"))
              row (first (q app "SELECT * FROM bc_sensors.events"))]
          (is (= :created outcome))
          (is (= 0 (:sequence event)))
          (is (= {:kind "external_triggered" :source-content "{\"s\":\"s1\",\"v\":21.5}"
                  :source-context "topic-a:0:17"}
                 (:origin event)))
          (is (= {:origin_kind "external_triggered" :metadata_client_id (:id t) :metadata_causation_id "msg-17"
                  :origin_source_content "{\"s\":\"s1\",\"v\":21.5}" :origin_source_context "topic-a:0:17"
                  :payload "{\"sensor_id\":\"s1\",\"value\":21.5}" :metadata_type "Reading" :origin_command_id nil}
                 (select-keys row [:origin_kind :metadata_client_id :metadata_causation_id :origin_source_content
                                   :origin_source_context :payload :metadata_type :origin_command_id])))
          (is (re-matches #"[0-9a-f]{32}" (:metadata_correlation_id row)))
          (is (= (:origin event) (:origin (first (skilj/events app "sensors")))) "read back the same")
          (is (= {:count 1} (:state (skilj/projection app "sensors" "Readings" "s1"))) "sync projections fold it"))
        (finally (skilj/stop! app))))))

(deftest a-watermark-recognises-redeliveries-per-adapter-and-partition
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false)]
      (try
        (let [{a :credential a-id :id} (skilj/create-external-event-token! app "sensors" "Reading")
              {b :credential} (skilj/create-external-event-token! app "sensors" "Reading")
              send (fn [cred partition n]
                     (skilj/submit-external-event! app cred (reading "s1" n :dedupe {:partition-key partition :sequence n})))]
          (is (= :created (:outcome (send a "p0" 5))))
          (is (= {:outcome :redelivered :sequence nil} (send a "p0" 5)))
          (is (= {:outcome :redelivered :sequence nil} (send a "p0" 4)))
          (is (= :created (:outcome (send a "p0" 6))))
          (is (= :created (:outcome (send a "p1" 1))) "another partition has its own watermark")
          (is (= :created (:outcome (send b "p0" 1))) "another adapter has its own watermark")
          (is (= 4 (event-count app)))
          (is (= [{:partition_key "p0" :last_sequence 6} {:partition_key "p1" :last_sequence 1}]
                 (q app "SELECT partition_key, last_sequence FROM bc_sensors.external_message_cursors
                         WHERE adapter_id = ? ORDER BY partition_key" a-id))))
        (finally (skilj/stop! app))))))

(deftest an-idempotency-key-recognises-a-redelivery-in-any-order
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false)]
      (try
        (let [{c :credential id :id} (skilj/create-external-event-token! app "sensors" "Reading")
              send (fn [k] (skilj/submit-external-event! app c (reading "s1" 1 :idempotency-key k)))]
          (is (= :created (:outcome (send "m1"))))
          (is (= :created (:outcome (send "m2"))))
          (is (= {:outcome :redelivered :sequence 0} (send "m1")) "the key's record names its event")
          (is (= 2 (event-count app)))
          (is (= [{:message_key "m1" :event_sequence 0} {:message_key "m2" :event_sequence 1}]
                 (q app "SELECT message_key, event_sequence FROM bc_sensors.external_message_keys
                         WHERE adapter_id = ? ORDER BY message_key" id))))
        (finally (skilj/stop! app))))))

(deftest adapters-are-refused-what-the-spec-refuses
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false)]
      (try
        (let [ext (skilj/create-external-event-token! app "sensors" "Reading")
              scoped (skilj/create-external-event-token! app "sensors" "Reading" {:scope "s1"})
              direct (skilj/create-direct-creation-token! app "sensors" "Reading")
              calibrated (skilj/create-external-event-token! app "sensors" "Calibrated")
              revoked (skilj/create-external-event-token! app "sensors" "Reading")
              submit #(skilj/submit-external-event! app (:credential %1) %2)]
          (skilj/revoke-token! app (:id revoked))
          (is (= :invalid-credential (error-of #(skilj/submit-external-event! app "nope.nope" (reading "s1" 1)))))
          (is (= :invalid-credential
                 (error-of #(skilj/submit-external-event! app (str (:id ext) ".wrong") (reading "s1" 1)))))
          (is (= :wrong-token-kind (error-of #(submit direct (reading "s1" 1)))))
          (is (= :wrong-token-kind (error-of #(skilj/create-direct-event! app (:credential ext) (reading "s1" 1)))))
          (is (= :token-not-active (error-of #(submit revoked (reading "s1" 1)))))
          (is (= :external-creation-not-allowed (error-of #(submit calibrated {:payload {} :source-content ""}))))
          (is (= :invalid-event-payload (error-of #(submit ext (reading "s1" "warm")))))
          (is (= :invalid-request (error-of #(submit ext {:payload {:sensor_id "s1" :value 1}}))))
          (is (= :correlation-id-too-long
                 (error-of #(submit ext (reading "s1" 1 :correlation-id (apply str (repeat 201 "x")))))))
          (is (= :grant-scope-mismatch (error-of #(submit scoped (reading "s2" 1)))))
          (is (= :malformed-dedupe
                 (error-of #(submit ext (reading "s1" 1 :idempotency-key "k" :dedupe {:partition-key "p" :sequence 1})))))
          (is (= :malformed-dedupe (error-of #(submit ext (reading "s1" 1 :dedupe {:partition-key "p"})))))
          (is (= 0 (event-count app)) "nothing refused is written")
          (is (= -1 (skilj/latest-sequence app "sensors")) "and no sequence is used")
          (testing "a scoped token creates its own owner's events; 200 characters is fine"
            (is (= :created (:outcome (submit scoped (reading "s1" 1 :correlation-id (apply str (repeat 200 "é"))))))))
          (testing "switched off at the next registration"
            (skilj/stop! app)
            (let [off (start {"sensors" (sensors :external false)} :background? false)]
              (try
                (is (= :external-creation-not-allowed
                       (error-of #(skilj/submit-external-event! off (:credential ext) (reading "s1" 1)))))
                (finally (skilj/stop! off))))))
        (finally (skilj/stop! app))))))

(deftest a-direct-event-is-written-as-skilj-writes-it
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false)]
      (try
        (let [t (skilj/create-direct-creation-token! app "sensors" "Reading")
              {:keys [outcome event]} (skilj/create-direct-event! app (:credential t)
                                                                  {:payload {:sensor_id "s1" :value 3}
                                                                   :correlation-id "flow-1" :causation-id ""})
              row (first (q app "SELECT * FROM bc_sensors.events"))]
          (is (= :created outcome))
          (is (= {:kind "directly_created"} (:origin event)))
          (is (= {:origin_kind "directly_created" :metadata_client_id (:id t) :metadata_correlation_id "flow-1"
                  :metadata_causation_id nil :origin_source_content nil}
                 (select-keys row [:origin_kind :metadata_client_id :metadata_correlation_id
                                   :metadata_causation_id :origin_source_content])))
          (is (re-matches #"[0-9a-f]{32}"
                          (get-in (skilj/create-direct-event! app (:credential t)
                                                              {:payload {:sensor_id "s1" :value 4} :correlation-id ""})
                                  [:event :metadata :correlation-id]))
              "an empty correlation id is none, so one is generated")
          (is (= {:count 2} (:state (skilj/projection app "sensors" "Readings" "s1"))))
          (skilj/stop! app)
          (let [off (start {"sensors" (sensors :direct false)} :background? false)]
            (try
              (is (= :direct-creation-not-allowed
                     (error-of #(skilj/create-direct-event! off (:credential t) {:payload {:sensor_id "s1" :value 1}}))))
              (finally (skilj/stop! off)))))
        (finally (skilj/stop! app))))))

(deftest a-batch-answers-each-item-as-if-sent-alone
  (when-db
    (let [app (start {"sensors" (sensors)} :background? false :max-items-per-batch 5)]
      (try
        (let [{c :credential} (skilj/create-external-event-token! app "sensors" "Reading")
              outcomes (skilj/submit-external-events!
                        app c [(reading "s1" 1 :dedupe {:partition-key "p" :sequence 1})
                               (reading "s1" 1 :dedupe {:partition-key "p" :sequence 1})
                               (reading "s1" "bad")
                               (reading "s2" 2 :idempotency-key "k")
                               (reading "s2" 2 :idempotency-key "k")])]
          (is (= [:created :redelivered :failed :created :redelivered] (map :outcome outcomes)))
          (is (= [0 1] (keep #(get-in % [:event :sequence]) outcomes)) "a failed item uses no sequence")
          (is (= :invalid-event-payload (:error (nth outcomes 2))))
          (is (= 1 (:sequence (nth outcomes 4))) "the repeat of an earlier item's key names its event")
          (is (= {:count 1} (:state (skilj/projection app "sensors" "Readings" "s2"))))
          (testing "stopping at the first failure"
            (is (= [:created :failed :not-processed :not-processed]
                   (map :outcome (skilj/submit-external-events!
                                  app c [(reading "s3" 1) (reading "s3" "bad") (reading "s3" 2) (reading "s3" 3)]
                                  {:stop-at-first-failure true}))))
            (is (= 3 (event-count app))))
          (testing "a failure while writing is undone alone"
            (let [outcomes (skilj/submit-external-events!
                            app c [(reading "s4" 1 :idempotency-key "k2")
                                   (assoc (reading "s4" 2) :source-content "x\u0000y")
                                   (reading "s4" 3)])]
              (is (= [:created :failed :created] (map :outcome outcomes)))
              (is (= [3 4] (keep #(get-in % [:event :sequence]) outcomes)))))
          (is (= [] (skilj/submit-external-events! app c [])))
          (is (= :too-many-items (error-of #(skilj/submit-external-events! app c (repeat 6 (reading "s1" 1))))))
          (is (= 5 (event-count app))))
        (finally (skilj/stop! app))))))

(deftest a-command-refuses-an-overlong-correlation-id
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (is (= :correlation-id-too-long
               (error-of #(skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1}
                                         {:correlation-id (apply str (repeat 201 "x"))}))))
        (let [{:keys [command events]} (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1}
                                                      {:correlation-id "" :causation-id ""})]
          (is (re-matches #"[0-9a-f]{32}" (get-in command [:metadata :correlation-id])))
          (is (nil? (get-in command [:metadata :causation-id])))
          (is (= (get-in command [:metadata :correlation-id]) (get-in (first events) [:metadata :correlation-id]))))
        (finally (skilj/stop! app))))))

;; --- dry runs, triggers and command batches -------------------------------------

(defn- owned-wallet
  "The wallet, with Withdraw owned by its wallet and Deposit not triggerable."
  []
  (-> wallet/context
      (assoc-in [:command-types 0 :rest-trigger-allowed] false)
      (assoc-in [:command-types 1 :owner-tag-key] "wallet")))

(deftest a-dry-run-decides-without-writing
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)]
      (try
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 100})
        (let [before (q app "SELECT (SELECT count(*) FROM bc_wallet.commands) AS c,
                                    (SELECT next_value FROM bc_wallet.sequence) AS s")
              ok (skilj/dry-run app "wallet" "Withdraw" {:wallet_id "w1" :amount 30})
              no (skilj/dry-run app "wallet" "Withdraw" {:wallet_id "w1" :amount 300})]
          (is (= {:accepted true
                  :events [{:bounded-context "wallet" :event-type "Withdrawn"
                            :payload {:wallet_id "w1" :amount 30}
                            :payload-json "{\"amount\":30,\"wallet_id\":\"w1\"}"
                            :tags [{:key "wallet" :value "w1"}]}]}
                 (dissoc ok :matching-events)))
          (is (= [0] (map :sequence (:matching-events ok))) "matching events on an acceptance too")
          (is (= {:accepted false :kind "insufficient_funds"
                  :reason "wallet w1 has balance 100, cannot withdraw 300"}
                 (dissoc no :matching-events)))
          (is (= before (q app "SELECT (SELECT count(*) FROM bc_wallet.commands) AS c,
                                       (SELECT next_value FROM bc_wallet.sequence) AS s"))
              "nothing is written and no sequence taken")
          (is (= {:balance 100} (:state (skilj/projection app "wallet" "Balance" "w1"))))
          (is (= :invalid-payload (error-of #(skilj/dry-run app "wallet" "Withdraw" {:wallet_id "w1"})))))
        (finally (skilj/stop! app))))))

(deftest a-command-token-triggers-commands
  (when-db
    (let [app (start {"wallet" (owned-wallet)} :background? false)]
      (try
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 100})
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w2" :amount 100})
        (let [t (skilj/create-command-token! app "wallet" "Withdraw")
              scoped (skilj/create-command-token! app "wallet" "Withdraw" {:scope "w1"})
              deposit (skilj/create-command-token! app "wallet" "Deposit")
              r (skilj/trigger! app (:credential t) {:wallet_id "w1" :amount 10} {:idempotency-key "k1"})]
          (is (= :accepted (:outcome r)))
          (is (= (:id t) (get-in r [:command :metadata :client-id])) "the token is the client")
          (is (= [(:id t)] (map :metadata_client_id (q app "SELECT metadata_client_id FROM bc_wallet.commands
                                                             ORDER BY id DESC LIMIT 1"))))
          (is (= :deduplicated
                 (:outcome (skilj/trigger! app (:credential t) {:wallet_id "w1" :amount 10} {:idempotency-key "k1"})))
              "an idempotency key is per token")
          (is (= :rejected (:outcome (skilj/trigger! app (:credential t) {:wallet_id "w1" :amount 1000}))))
          (testing "a scoped token triggers only its own owner's commands"
            (is (= :accepted (:outcome (skilj/trigger! app (:credential scoped) {:wallet_id "w1" :amount 1}))))
            (is (= :grant-scope-mismatch
                   (error-of #(skilj/trigger! app (:credential scoped) {:wallet_id "w2" :amount 1})))))
          (is (= :rest-trigger-not-allowed
                 (error-of #(skilj/trigger! app (:credential deposit) {:wallet_id "w1" :amount 1}))))
          (is (= :invalid-payload (error-of #(skilj/trigger! app (:credential t) {:wallet_id "w1"}))))
          (is (= :wrong-token-kind
                 (error-of #(skilj/trigger! app (:credential (skilj/create-direct-creation-token! app "wallet" "Deposited"))
                                            {:wallet_id "w1" :amount 1}))))
          (testing "a dry run tells the token only the decision"
            (is (= {:accepted true} (skilj/dry-run-trigger app (:credential t) {:wallet_id "w2" :amount 5})))
            (is (= {:accepted false :kind "insufficient_funds" :reason "wallet w2 has balance 100, cannot withdraw 500"}
                   (skilj/dry-run-trigger app (:credential t) {:wallet_id "w2" :amount 500})))
            (is (= :grant-scope-mismatch
                   (error-of #(skilj/dry-run-trigger app (:credential scoped) {:wallet_id "w2" :amount 5})))))
          (skilj/revoke-token! app (:id t))
          (is (= :token-not-active (error-of #(skilj/trigger! app (:credential t) {:wallet_id "w1" :amount 1}))))
          (is (= :token-not-active (error-of #(skilj/dry-run-trigger app (:credential t) {:wallet_id "w1" :amount 1}))))
          (is (= {:balance 89} (:state (skilj/projection app "wallet" "Balance" "w1"))))
          (is (= {:balance 100} (:state (skilj/projection app "wallet" "Balance" "w2")))))
        (finally (skilj/stop! app))))))

(deftest command-batches-answer-each-command-as-if-sent-alone
  (when-db
    (let [app (start {"wallet" (owned-wallet)} :background? false :max-items-per-batch 4)]
      (try
        (testing "submitted: a refusal doesn't stop the batch"
          (is (= [:accepted :rejected :failed :accepted]
                 (map :outcome (skilj/submit-batch! app "wallet"
                                                    [{:command-type "Deposit" :payload {:wallet_id "w1" :amount 10}}
                                                     {:command-type "Withdraw" :payload {:wallet_id "w1" :amount 50}}
                                                     {:command-type "Nope" :payload {}}
                                                     {:command-type "Withdraw" :payload {:wallet_id "w1" :amount 10}
                                                      :idempotency-key "b1"}]))))
          (is (= :unknown-command-type
                 (:error (nth (skilj/submit-batch! app "wallet" [{:command-type "Nope" :payload {}}]) 0))))
          (is (= [:deduplicated]
                 (map :outcome (skilj/submit-batch! app "wallet" [{:command-type "Withdraw" :idempotency-key "b1"
                                                                    :payload {:wallet_id "w1" :amount 10}}])))))
        (testing "each command sees the ones before it"
          (is (= [:accepted :accepted :rejected]
                 (map :outcome (skilj/submit-batch! app "wallet"
                                                    [{:command-type "Deposit" :payload {:wallet_id "w2" :amount 5}}
                                                     {:command-type "Withdraw" :payload {:wallet_id "w2" :amount 5}}
                                                     {:command-type "Withdraw" :payload {:wallet_id "w2" :amount 1}}])))))
        (let [{c :credential} (skilj/create-command-token! app "wallet" "Withdraw" {:scope "w1"})]
          (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 100})
          (testing "triggered, stopping at the first refusal but not at a rejection"
            (is (= [:rejected :accepted :failed :not-processed]
                   (map :outcome (skilj/trigger-batch! app c [{:payload {:wallet_id "w1" :amount 1000}}
                                                              {:payload {:wallet_id "w1" :amount 1}}
                                                              {:payload {:wallet_id "w2" :amount 1}}
                                                              {:payload {:wallet_id "w1" :amount 1}}]
                                                       {:stop-at-first-failure true}))))
            (is (= [:failed :accepted]
                   (map :outcome (skilj/trigger-batch! app c [{:payload {:wallet_id "w2" :amount 1}}
                                                              {:payload {:wallet_id "w1" :amount 1}}])))))
          (is (= [] (skilj/trigger-batch! app c [])))
          (is (= :too-many-items (error-of #(skilj/trigger-batch! app c (repeat 5 {:payload {:wallet_id "w1" :amount 1}})))))
          (is (= :too-many-items (error-of #(skilj/submit-batch! app "wallet" (repeat 5 {:command-type "Deposit"}))))))
        (is (= {:balance 98} (:state (skilj/projection app "wallet" "Balance" "w1"))))
        (finally (skilj/stop! app))))))
