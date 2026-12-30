(ns skilj.integration-test
  "Runs against a real Postgres: set SKILJ_TEST_DATABASE_URL to a URL whose
  user may create databases (e.g. postgres://postgres:postgres@localhost:5432/postgres).
  Every test gets a fresh database, dropped afterwards."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.tools.logging.test :as log-test]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.rest]
            [skilj.rest.body :as rest-body]
            [skilj.scheduler]
            [skilj.tokens]
            [skilj.reads]
            [skilj.encryption]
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

(defn- slow-warnings-logged
  "The slow-command warnings (§203) `f` logs, as `[kind command-type
  under-lock?]`, oldest first."
  [f]
  (log-test/with-log
    (f)
    (vec (for [{:keys [level message]} (log-test/the-log)
               :when (= :warn level)
               :let [[_ kind] (re-find #"a command's (read before the lock|decide) was slow" message)]
               :when kind]
           [(if (= "decide" kind) :decide :read)
            (second (re-find #"\) in [^:]+: (\S+) took" message))
            (str/includes? message "under the lock")]))))

(deftest a-slow-read-or-decide-warns-once-per-command-type-and-interval
  (when-db
    (testing "with both warnings off, nothing is logged"
      (let [app (start {"wallet" wallet/context} :background? false
                       :slow-command-read-warning nil :slow-command-decide-warning nil)]
        (try
          (is (= [] (slow-warnings-logged
                     #(dotimes [_ 2] (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1})))))
          (finally (skilj/stop! app)))))
    (testing "with zero thresholds, one warning of each kind per command type a minute"
      (let [app (start {"wallet" wallet/context} :background? false
                       :slow-command-read-warning java.time.Duration/ZERO
                       :slow-command-decide-warning java.time.Duration/ZERO)]
        (try
          (is (= [[:read "Deposit" false] [:decide "Deposit" false] [:read "Withdraw" false] [:decide "Withdraw" false]]
                 (slow-warnings-logged
                  #(do (dotimes [_ 2] (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1}))
                       (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 1})))))
          (finally (skilj/stop! app)))))))

(deftest a-slow-decide-again-under-the-lock-warns
  (when-db
    (let [app (promise)
          calls (atom 0)
          context (wallet-with-hook
                   (fn [{:keys [amount]}]
                     (when (= 80 amount)
                       (case (swap! calls inc)
                         ;; another writer withdraws from the same wallet between the
                         ;; optimistic read and the lock
                         1 @(future (skilj/submit! @app "wallet" "Withdraw" {:wallet_id "w1" :amount 50}))
                         ;; Under the lock: the other writer's decide used up Withdraw's
                         ;; minute, so it starts over for this one.
                         2 (reset! (:warned (:slow-warnings @app)) {})
                         nil))))
          a (start {"wallet" context} :background? false
                   :slow-command-read-warning nil :slow-command-decide-warning java.time.Duration/ZERO)]
      (deliver app a)
      (try
        (is (= [[:decide "Deposit" false] [:decide "Withdraw" false] [:decide "Withdraw" true]]
               (slow-warnings-logged
                #(do (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 100})
                     (is (= :rejected (:outcome (skilj/submit! a "wallet" "Withdraw" {:wallet_id "w1" :amount 80}))))))))
        (is (= 2 @calls) "decided optimistically and again under the lock")
        (finally (skilj/stop! a))))))

(def ^:private open-schema "{\"type\":\"object\"}")

(def ^:private course-schema
  "{\"type\":\"object\",\"properties\":{\"course_id\":{\"type\":\"string\"},\"student_id\":{\"type\":\"string\"},\"capacity\":{\"type\":\"integer\"}}}")

(def courses
  {:event-types [{:name "CourseOpened" :schema course-schema :tag-mappings [{:key "course" :field "course_id"}]}
                 {:name "StudentEnrolled" :schema course-schema
                  :tag-mappings [{:key "student" :field "student_id"} {:key "course" :field "course_id"}]}]
   :command-types [{:name "OpenCourse" :schema course-schema :tag-mappings [{:key "course" :field "course_id"}]
                    :consistency-query [{:event-types ["CourseOpened"]
                                         :tag-mappings [{:key "course" :field "course_id"}] :latest 1}]
                    :decide (fn [{:keys [course_id capacity]} events _]
                              (if (seq events)
                                (skilj/reject "course_exists" "already open")
                                (skilj/accept (skilj/event "CourseOpened" {:course_id course_id :capacity capacity}))))}
                   {:name "Enroll" :schema course-schema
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
                   {:name "Note" :schema course-schema :tag-mappings [{:key "course" :field "course_id"}]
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
        (finally (skilj/stop! app))))))

(def ^:private noted-context
  {:event-types [{:name "Noted" :schema {"type" "object" "properties" {"who" {"type" "string"} "note" {"type" "string"}
                                                                       "to" {"type" "string"}}}
                  :tag-mappings [{:key "who" :field "who"}]
                  :private-fields [{:field "note" :kind :own}]
                  :external-creation-allowed true :event-read-allowed true}]})

(deftest private-fields-are-written-and-redacted-on-read
  (when-db
    (let [app (start {"notes" noted-context} :background? false)]
      (try
        (is (= [{"field" "note" "kind" "own" "capability" nil "addressee_field" nil}]
               (json/read-str (:p (first (q app "SELECT private_fields::text AS p FROM bc_notes.event_types"))))))
        (let [t (skilj/create-external-event-token! app "notes" "Noted")
              {:keys [outcome event]} (skilj/submit-external-event! app (:credential t)
                                                                    {:payload {:who "a" :note "secret"}
                                                                     :source-content "{\"note\":\"secret\"}"})]
          (is (= :created outcome))
          (is (= "secret" (get-in event [:payload :note])) "stored as written, as skilj stores it")
          (is (= "[redacted]" (:origin_source_content (first (q app "SELECT origin_source_content FROM bc_notes.events"))))
              "the source message would bypass the redaction"))
        (let [r (skilj/create-event-read-token! app "notes" "Noted" {:start-from :beginning})
              body (:body ((skilj/rest-handler app) {:method "GET" :path "/v1/events" :query ""
                                                     :headers {"authorization" (str "Bearer " (:credential r))}}))]
          (is (= {"who" "a" "note" nil} (get-in (json/read-str body) ["events" 0 "payload"])) "REST reads redact it"))
        (testing "a declaration is checked as skilj checks it"
          (is (= :invalid-private-field
                 (:skilj/error (ex-data (try (start {"bad" (assoc-in noted-context [:event-types 0 :private-fields]
                                                                      [{:field "nope" :kind :own}])}
                                                    :background? false)
                                             (catch clojure.lang.ExceptionInfo e e))))))
          (is (= :private-field-overlap
                 (:skilj/error (ex-data (try (start {"bad" (assoc-in noted-context [:event-types 0 :private-fields]
                                                                      [{:field "who" :kind :own}])}
                                                    :background? false)
                                             (catch clojure.lang.ExceptionInfo e e)))))))
        (finally (skilj/stop! app))))))

(deftest startup-reports-a-projection-folding-private-fields
  ;; skilj's ReportPrivateFieldProjections: once per start, changing nothing.
  (when-db
    (let [notes (assoc noted-context :projections
                       [{:name "NotesByWho" :consumes ["Noted"] :initial {:count 0}
                         :schema "{\"type\":\"object\",\"properties\":{\"count\":{\"type\":\"integer\"}}}"
                         :keys (fn [e] [(-> e :payload :who)]) :project (fn [s _] (update s :count inc))
                         :requires-capability "staff"}])
          reported #(vec (for [{:keys [level message]} (log-test/the-log)
                               :when (and (= :warn level) (str/includes? message "consumes event types with private fields"))]
                           message))
          [app logged] (log-test/with-log
                         (let [a (start {"notes" notes "wallet" wallet/context} :background? false)]
                           [a (reported)]))]
      (try
        (is (= 1 (count logged)) "the wallet's Balance folds no private field")
        (is (str/starts-with? (first logged) "skilj: projection notes/NotesByWho consumes event types with private fields (Noted.note)"))
        (is (str/includes? (first logged) "(requires capability: staff)"))
        (is (= ["NotesByWho"] (map :name (q app "SELECT name FROM bc_notes.projections"))))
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

(defn- partition-counts [app]
  (set (map :partition_count (q app "SELECT partition_count FROM bc_wallet.projection_partition_progress
                                      WHERE projection_name = 'Activity'"))))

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
            (is (= (zipmap (range 3) (repeat 23)) (partition-progress b)))
            (is (= #{3} (partition-counts b)) "each row records the count it was written under"))
          (finally (skilj/stop! b))))
      (let [c (start {"wallet" (declare 2)} :background? false)]
        (try
          (deposit-to-every-wallet! c 1)
          (skilj/catch-up! c)
          (testing "fewer partitions: the old count's watermarks are reset, so none is left behind"
            (is (= (zipmap wallets (repeat 3)) (activity-counts c)))
            (is (= 35 (activity-caught-up-to c)))
            (is (= {0 35 1 35} (partition-progress c)))
            (is (= #{2} (partition-counts c))))
          (finally (skilj/stop! c))))
      (let [d (start {"wallet" (declare 3)} :background? false)]
        (try
          (q d "UPDATE bc_wallet.projection_partition_progress SET partition_count = NULL")
          (deposit-to-every-wallet! d 1)
          (skilj/catch-up! d)
          (testing "rows without a recorded count, written before skilj recorded it, are trusted"
            (is (= (zipmap wallets (repeat 4)) (activity-counts d)))
            (is (= 47 (activity-caught-up-to d)))
            (is (= {0 47 1 47 2 47} (partition-progress d)))
            (is (= #{nil 3} (partition-counts d)) "a seeded row records its count, an advanced one keeps its own"))
          (finally (skilj/stop! d)))))))

(deftest a-partition-count-mismatch-resets-the-watermarks
  (when-db
    (let [declare #(with-projections [(activity (state-schema "count") #{"Deposited"} :partition-count %)])
          a (start {"wallet" (declare 2)} :background? false)]
      (try
        (deposit-to-every-wallet! a 1)
        (skilj/catch-up! a)
        (is (= 11 (activity-caught-up-to a)))
        ;; As an instance running another count would have left them: a
        ;; partition ahead of the projection under a different mapping.
        (q a "UPDATE bc_wallet.projection_partition_progress SET caught_up_to = 99, partition_count = 4
              WHERE partition_index = 0")
        (deposit-to-every-wallet! a 1)
        (skilj/catch-up! a)
        (testing "the watermarks start over at caught_up_to, and nothing is skipped"
          (is (= (zipmap wallets (repeat 2)) (activity-counts a)))
          (is (= 23 (activity-caught-up-to a)))
          (is (= {0 23 1 23} (partition-progress a)))
          (is (= #{2} (partition-counts a))))
        (finally (skilj/stop! a))))))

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
    (is (= :missing-schedule-or-policy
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

;; --- the REST surface ------------------------------------------------------------

(defn- rest-call [handler method path token body & {:as headers}]
  (let [r (handler {:method method :path path
                    :headers (merge (when token {"Authorization" (str "Bearer " (:credential token))})
                                    {"Content-Type" "application/json"} headers)
                    :body (when body (json/write-str body))})]
    (cond-> r (= "application/json" (get-in r [:headers "content-type"])) (update :body json/read-str))))

(deftest the-rest-surface-answers-as-skilj-rest-does
  (when-db
    (let [app (start {"sensors" (sensors) "wallet" wallet/context} :background? false)
          h (skilj/rest-handler app)]
      (try
        (let [ext (skilj/create-external-event-token! app "sensors" "Reading")
              direct (skilj/create-direct-creation-token! app "sensors" "Reading")
              cmd (skilj/create-command-token! app "wallet" "Deposit")]
          (testing "external events, with redelivery by watermark and by key"
            (is (= {:status 201 :body {"sequence" 0 "redelivered" false}}
                   (select-keys (rest-call h "POST" "/v1/events/external" ext
                                           {"payload" {"sensor_id" "s1" "value" 1} "sourceContent" "raw"
                                            "dedupe" {"partitionKey" "p" "sequence" 1}})
                                [:status :body])))
            (is (= {"sequence" nil "redelivered" true}
                   (:body (rest-call h "POST" "/v1/events/external" ext
                                     {"payload" {"sensor_id" "s1" "value" 1} "sourceContent" "raw"
                                      "dedupe" {"partitionKey" "p" "sequence" 1}}))))
            (is (= {"sequence" 1 "redelivered" false}
                   (:body (rest-call h "POST" "/v1/events/external" ext
                                     {"payload" {"sensor_id" "s1" "value" 2} "sourceContent" "raw"}
                                     "Idempotency-Key" "m1"))))
            (is (= {"sequence" 1 "redelivered" true}
                   (:body (rest-call h "POST" "/v1/events/external" ext
                                     {"payload" {"sensor_id" "s1" "value" 2} "sourceContent" "raw"}
                                     "Idempotency-Key" "m1")))))
          (testing "a direct event"
            (is (= {:status 201 :body {"sequence" 2}}
                   (select-keys (rest-call h "POST" "/v1/events/direct" direct
                                           {"payload" {"sensor_id" "s1" "value" 3}})
                                [:status :body]))))
          (testing "a trigger, its repeat and a dry run"
            (let [r (rest-call h "POST" "/v1/commands/trigger" cmd {"payload" {"wallet_id" "w1" "amount" 5}}
                               "Idempotency-Key" "t1")]
              (is (= 200 (:status r)))
              (is (= {"accepted" true "triggeredEventSequences" [0] "deduplicated" false}
                     (dissoc (:body r) "correlationId")))
              (is (= {"accepted" true "triggeredEventSequences" [0] "deduplicated" true}
                     (:body (rest-call h "POST" "/v1/commands/trigger" cmd {"payload" {"wallet_id" "w1" "amount" 5}}
                                       "Idempotency-Key" "t1")))))
            (is (= {"accepted" true} (:body (rest-call h "POST" "/v1/commands/dry-run" cmd
                                                       {"payload" {"wallet_id" "w1" "amount" 5}})))))
          (testing "batches"
            (is (= [{"accepted" true "triggeredEventSequences" [1] "deduplicated" false}
                    {"error" {"status" 400 "code" "payload_does_not_match_schema"
                              "message" "this payload does not validate against its type's registered schema"}}
                    {"error" {"status" 409 "code" "not_processed"
                              "message" "not processed: an earlier item of the batch failed"}}]
                   (->> (rest-call h "POST" "/v1/commands/trigger/batch" cmd
                                   {"stopAtFirstFailure" true
                                    "commands" [{"payload" {"wallet_id" "w1" "amount" 1}}
                                                {"payload" {"wallet_id" "w1"}}
                                                {"payload" {"wallet_id" "w1" "amount" 1}}]})
                        :body (#(get % "outcomes"))
                        (mapv #(-> % (dissoc "correlationId") (update "error" (fn [e] (some-> e (dissoc "hint" "guide"))))
                                   (->> (remove (comp nil? val)) (into {}))))))))
          (testing "refusals carry skilj's codes, messages and statuses"
            (let [code (fn [r] [(:status r) (get-in r [:body "code"])])]
              (is (= [401 "missing_credential"] (code (rest-call h "POST" "/v1/commands/trigger" nil {"payload" {}}))))
              (is (= [401 "unrecognised_credential"]
                     (code (rest-call h "POST" "/v1/commands/trigger" (assoc cmd :credential "a.b") {"payload" {}}))))
              (is (= [403 "wrong_token_variant"] (code (rest-call h "POST" "/v1/commands/trigger" ext {"payload" {}}))))
              (is (= [403 "external_creation_not_allowed"]
                     (code (rest-call h "POST" "/v1/events/external"
                                      (skilj/create-external-event-token! app "sensors" "Calibrated")
                                      {"payload" {} "sourceContent" ""}))))
              (is (= [400 "reserved_idempotency_key_prefix"]
                     (code (rest-call h "POST" "/v1/commands/trigger" cmd {"payload" {"wallet_id" "w" "amount" 1}}
                                      "Idempotency-Key" "skilj-approval:x"))))
              (is (= [400 "batch_too_large"]
                     (code (rest-call h "POST" "/v1/commands/trigger/batch" cmd
                                      {"commands" (vec (repeat 101 {"payload" {}}))}))))
              (skilj/revoke-token! app (:id cmd))
              (is (= [403 "token_not_active"] (code (rest-call h "POST" "/v1/commands/trigger" cmd {"payload" {}}))))))
          (testing "malformed requests, as axum answers them"
            (is (= {:status 422 :body "Failed to deserialize the JSON body into the target type: missing field `sourceContent` at line 1 column 40"}
                   (select-keys (rest-call h "POST" "/v1/events/external" ext {"payload" {"sensor_id" "s1" "value" 1}})
                                [:status :body])))
            (is (= 415 (:status (h {:method "POST" :path "/v1/events/direct"
                                    :headers {"Authorization" (str "Bearer " (:credential direct))} :body "{}"}))))
            (is (= 405 (:status (h {:method "GET" :path "/v1/events/direct" :headers {}}))))
            (is (= 404 (:status (h {:method "POST" :path "/v1/nope" :headers {}}))))))
        (finally (skilj/stop! app))))))

(deftest the-rest-server-serves-over-http
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)
          server (skilj/start-rest-server! app {:host "127.0.0.1"})]
      (try
        (let [token (skilj/create-command-token! app "wallet" "Deposit")
              client (java.net.http.HttpClient/newHttpClient)
              request (-> (java.net.http.HttpRequest/newBuilder
                           (java.net.URI/create (str "http://127.0.0.1:" (:port server) "/v1/commands/trigger")))
                          (.header "Authorization" (str "Bearer " (:credential token)))
                          (.header "Content-Type" "application/json")
                          (.POST (java.net.http.HttpRequest$BodyPublishers/ofString
                                  "{\"payload\":{\"wallet_id\":\"w1\",\"amount\":3}}"))
                          .build)
              response (.send client request (java.net.http.HttpResponse$BodyHandlers/ofString))]
          (is (= 200 (.statusCode response)))
          (is (= true (get (json/read-str (.body response)) "accepted")))
          (is (= {:balance 3} (:state (skilj/projection app "wallet" "Balance" "w1")))))
        (finally ((:stop server)) (skilj/stop! app))))))

(defn- counting-stream [^bytes bs]
  (let [bytes-read (atom 0)
        closed (atom false)
        pos (atom 0)
        total (alength bs)]
    {:bytes-read bytes-read
     :closed closed
     :stream (proxy [java.io.InputStream] []
               (read
                 ([]
                  (let [p @pos]
                    (if (>= p total)
                      -1
                      (do (reset! pos (inc p))
                          (swap! bytes-read inc)
                          (bit-and 0xff (aget bs p))))))
                 ([^bytes buf off len]
                  (let [off (int off)
                        len (int len)
                        p @pos]
                    (cond
                      (zero? len) 0
                      (>= p total) -1
                      :else (let [n (int (min len (- total p)))]
                              (System/arraycopy bs p buf off n)
                              (reset! pos (+ p n))
                              (swap! bytes-read + n)
                              n)))))
               (close [] (reset! closed true)))}))

(defn- virtual-stream [^bytes prefix ^long fill-byte ^long total]
  (let [bytes-read (atom 0)
        closed (atom false)
        pos (atom 0)
        plen (alength prefix)
        fill (unchecked-byte fill-byte)]
    {:bytes-read bytes-read
     :closed closed
     :stream (proxy [java.io.InputStream] []
               (read
                 ([]
                  (let [p @pos]
                    (if (>= p total)
                      -1
                      (do (reset! pos (inc p))
                          (swap! bytes-read inc)
                          (if (< p plen) (bit-and 0xff (aget prefix p)) (bit-and 0xff fill))))))
                 ([^bytes buf off len]
                  (let [off (int off)
                        len (int len)
                        p @pos]
                    (cond
                      (zero? len) 0
                      (>= p total) -1
                      :else (let [n (int (min len (- total p)))
                                  from-prefix (int (max 0 (min n (- plen p))))]
                              (when (pos? from-prefix)
                                (System/arraycopy prefix p buf off from-prefix))
                              (when (> n from-prefix)
                                (java.util.Arrays/fill buf (+ off from-prefix) (+ off n) fill))
                              (reset! pos (+ p n))
                              (swap! bytes-read + n)
                              n)))))
               (close [] (reset! closed true)))}))

(deftest rest-body-stream-caps-and-blob-streaming
  (when-db
    (let [ref-schema {"type" "object" "required" ["$blob" "sha256" "size" "media_type"]
                      "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                    "size" {"type" "integer"} "media_type" {"type" "string"}}}
          banking {:event-types [{:name "DocStored"
                                  :schema {"type" "object" "properties" {"id" {"type" "string"} "doc" ref-schema}}
                                  :tag-mappings [{:key "id" :field "id"}]
                                  :blob-fields [{:field "doc"}]
                                  :direct-creation-allowed true}]}
          app (start {"sensors" (assoc-in (sensors) [:event-types 0 :event-read-allowed] true)
                      "wallet" wallet/context
                      "banking" banking}
                     :background? false
                     :max-blob-bytes (* 3 1024 1024))
          h (skilj/rest-handler app)
          max-bytes (* 2 1024 1024)
          ten-mib (* 10 1024 1024)
          prefix (.getBytes "{\"payload\":" java.nio.charset.StandardCharsets/UTF_8)]
      (try
        (let [ext (skilj/create-external-event-token! app "sensors" "Reading")
              direct (skilj/create-direct-creation-token! app "sensors" "Reading")
              reader (skilj/create-event-read-token! app "sensors" "Reading" {})
              cmd (skilj/create-command-token! app "wallet" "Deposit")
              banking-tok (skilj/create-direct-creation-token! app "banking" "DocStored")]
          (testing "all 8 /v1/* JSON POST routes cap :body-stream at 2 MiB"
            (doseq [[path tok] [["/v1/events/external" ext]
                                ["/v1/events/external/batch" ext]
                                ["/v1/events/direct" direct]
                                ["/v1/commands/trigger" cmd]
                                ["/v1/commands/trigger/batch" cmd]
                                ["/v1/commands/dry-run" cmd]
                                ["/v1/events/consume/ack" reader]
                                ["/v1/parked-deliveries" cmd]]]
              (let [{:keys [stream bytes-read closed]} (virtual-stream prefix (int \x) ten-mib)
                    resp (h {:method "POST" :path path
                             :headers {"Authorization" (str "Bearer " (:credential tok))
                                       "Content-Type" "application/json"}
                             :body-stream stream})]
                (is (= {:status 413 :headers {"content-type" "text/plain; charset=utf-8"}
                        :body "Failed to buffer the request body: length limit exceeded"}
                       resp)
                    path)
                (is (<= @bytes-read (+ max-bytes 8192)) path)
                (is (true? @closed) path))))
          (testing "ring->request does not read or close the InputStream"
            (let [{:keys [stream bytes-read closed]} (counting-stream (.getBytes "{}" java.nio.charset.StandardCharsets/UTF_8))
                  req (#'skilj.rest/ring->request {:request-method :post :uri "/v1/commands/trigger"
                                                   :query-string nil :headers {"content-type" "application/json"}
                                                   :body stream})]
              (try
                (is (zero? @bytes-read))
                (is (false? @closed))
                (is (identical? stream (:body-stream req)))
                (is (nil? (:body req)))
                (finally (.close ^java.io.InputStream stream)))))
          (testing "unread streams are closed on 404, 405, 401, and 415"
            (doseq [[label expected-status req]
                    [["404" 404 {:method "POST" :path "/v1/nope" :headers {}}]
                     ["405" 405 {:method "GET" :path "/v1/events/direct" :headers {}}]
                     ["401" 401 {:method "POST" :path "/v1/commands/trigger"
                                 :headers {"Content-Type" "application/json"}}]
                     ["415" 415 {:method "POST" :path "/v1/events/direct"
                                 :headers {"Authorization" (str "Bearer " (:credential direct))}}]]]
              (let [{:keys [stream bytes-read closed]} (virtual-stream prefix (int \x) ten-mib)
                    resp (h (assoc req :body-stream stream))]
                (is (= expected-status (:status resp)) label)
                (is (zero? @bytes-read) label)
                (is (true? @closed) label))))
          (testing "real HTTP server enforces 2 MiB JSON cap and streams blobs above 2 MiB up to :max-blob-bytes"
            (let [server (skilj/start-rest-server! app {:host "127.0.0.1"})
                  base (str "http://127.0.0.1:" (:port server))
                  client (java.net.http.HttpClient/newHttpClient)
                  send-bytes (fn [path token ct ^bytes payload]
                               (let [req (-> (java.net.http.HttpRequest/newBuilder
                                              (java.net.URI/create (str base path)))
                                             (.header "Authorization" (str "Bearer " (:credential token)))
                                             (.header "Content-Type" ct)
                                             (.POST (java.net.http.HttpRequest$BodyPublishers/ofByteArray payload))
                                             .build)]
                                 (.send client req (java.net.http.HttpResponse$BodyHandlers/ofString))))]
              (try
                (let [base-json "{\"payload\":{\"wallet_id\":\"w1\",\"amount\":1}}"
                      exact-2mib (str base-json (apply str (repeat (- max-bytes (count base-json)) " ")))
                      over-2mib (str exact-2mib " ")
                      ok-resp (send-bytes "/v1/commands/trigger" cmd "application/json"
                                          (.getBytes exact-2mib java.nio.charset.StandardCharsets/UTF_8))
                      cap-resp (send-bytes "/v1/commands/trigger" cmd "application/json"
                                           (.getBytes over-2mib java.nio.charset.StandardCharsets/UTF_8))]
                  (is (= 200 (.statusCode ok-resp)))
                  (is (true? (get (json/read-str (.body ok-resp)) "accepted")))
                  (is (= 413 (.statusCode cap-resp)))
                  (is (= "Failed to buffer the request body: length limit exceeded" (.body cap-resp))))
                (let [blob-ok-size (+ max-bytes 65536)
                      blob-ok-resp (send-bytes "/v1/blobs/banking" banking-tok "application/octet-stream"
                                               (byte-array blob-ok-size))
                      blob-big-resp (send-bytes "/v1/blobs/banking" banking-tok "application/octet-stream"
                                                (byte-array (+ (* 3 1024 1024) 100)))]
                  (is (= 201 (.statusCode blob-ok-resp)))
                  (is (= blob-ok-size (get (json/read-str (.body blob-ok-resp)) "size")))
                  (is (= 413 (.statusCode blob-big-resp)))
                  (is (= "blob_too_large" (get (json/read-str (.body blob-big-resp)) "code"))))
                (finally ((:stop server)))))))
        (finally (skilj/stop! app))))))

(deftest rest-batch-and-parked-auth-before-parse
  (when-db
    (let [app (start {"sensors" (assoc-in (sensors) [:event-types 0 :event-read-allowed] true)
                      "wallet" wallet/context}
                     :background? false)
          h (skilj/rest-handler app)
          parse-calls (atom 0)
          orig-parse rest-body/parse]
      (try
        (let [ext (skilj/create-external-event-token! app "sensors" "Reading")
              direct (skilj/create-direct-creation-token! app "sensors" "Reading")
              reader (skilj/create-event-read-token! app "sensors" "Reading" {})
              cmd (skilj/create-command-token! app "wallet" "Deposit")
              revoked-ext (skilj/create-external-event-token! app "sensors" "Reading")
              revoked-cmd (skilj/create-command-token! app "wallet" "Deposit")
              revoked-direct (skilj/create-direct-creation-token! app "sensors" "Reading")
              _ (doseq [t [revoked-ext revoked-cmd revoked-direct]] (skilj/revoke-token! app (:id t)))
              code-of (fn [r]
                        [(:status r)
                         (when (= "application/json" (get-in r [:headers "content-type"]))
                           (get (json/read-str (:body r)) "code"))])
              bad-bodies (fn [batch-key]
                           [["malformed-json" {"Content-Type" "application/json"} "{not json"]
                            ["missing-content-type" {} "{}"]
                            ["too-large-batch" {"Content-Type" "application/json"}
                             (json/write-str {batch-key (vec (repeat 101 {"payload" {}}))})]])]
          (with-redefs [rest-body/parse (fn [s] (swap! parse-calls inc) (orig-parse s))]
            (doseq [[path batch-key expected-auth-failures]
                    [["/v1/events/external/batch" "events"
                      [["missing" nil [401 "missing_credential"]]
                       ["basic" "Basic abc" [401 "malformed_credential"]]
                       ["no-dot" "Bearer nodot" [401 "malformed_credential"]]
                       ["empty-id" "Bearer .secret" [401 "malformed_credential"]]
                       ["empty-secret" "Bearer id." [401 "malformed_credential"]]
                       ["unknown" "Bearer nonexistentid.somesecret" [401 "unrecognised_credential"]]
                       ["wrong-secret" (str "Bearer " (:id ext) ".wrongsecret") [401 "unrecognised_credential"]]
                       ["cmd-kind" (str "Bearer " (:credential cmd)) [403 "wrong_token_variant"]]
                       ["direct-kind" (str "Bearer " (:credential direct)) [403 "wrong_token_variant"]]
                       ["read-kind" (str "Bearer " (:credential reader)) [403 "wrong_token_variant"]]
                       ["revoked-ext" (str "Bearer " (:credential revoked-ext)) [403 "token_not_active"]]]]
                     ["/v1/commands/trigger/batch" "commands"
                      [["missing" nil [401 "missing_credential"]]
                       ["basic" "Basic abc" [401 "malformed_credential"]]
                       ["unknown" "Bearer nonexistentid.somesecret" [401 "unrecognised_credential"]]
                       ["wrong-secret" (str "Bearer " (:id cmd) ".wrongsecret") [401 "unrecognised_credential"]]
                       ["ext-kind" (str "Bearer " (:credential ext)) [403 "wrong_token_variant"]]
                       ["direct-kind" (str "Bearer " (:credential direct)) [403 "wrong_token_variant"]]
                       ["read-kind" (str "Bearer " (:credential reader)) [403 "wrong_token_variant"]]
                       ["revoked-cmd" (str "Bearer " (:credential revoked-cmd)) [403 "token_not_active"]]]]
                     ["/v1/parked-deliveries" "commands"
                      [["missing" nil [401 "missing_credential"]]
                       ["basic" "Basic abc" [401 "malformed_credential"]]
                       ["unknown" "Bearer nonexistentid.somesecret" [401 "unrecognised_credential"]]
                       ["wrong-secret" (str "Bearer " (:id cmd) ".wrongsecret") [401 "unrecognised_credential"]]
                       ["direct-kind" (str "Bearer " (:credential direct)) [403 "wrong_token_variant"]]
                       ["read-kind" (str "Bearer " (:credential reader)) [403 "wrong_token_variant"]]
                       ["revoked-direct" (str "Bearer " (:credential revoked-direct)) [403 "wrong_token_variant"]]
                       ["revoked-ext" (str "Bearer " (:credential revoked-ext)) [403 "token_not_active"]]
                       ["revoked-cmd" (str "Bearer " (:credential revoked-cmd)) [403 "token_not_active"]]]]]]
              (doseq [[auth-label auth-header expected] expected-auth-failures
                      [body-label ct-headers raw-body] (bad-bodies batch-key)]
                (reset! parse-calls 0)
                (let [resp (h {:method "POST" :path path
                               :headers (cond-> ct-headers auth-header (assoc "Authorization" auth-header))
                               :body raw-body})]
                  (is (= expected (code-of resp)) [path auth-label body-label])
                  (is (zero? @parse-calls) [path auth-label body-label]))))
            (testing "parked-deliveries still rejects exact variant mismatch after parsing"
              (doseq [[label tok kind] [["ext-token-with-command-kind" ext "command_trigger"]
                                        ["cmd-token-with-external-kind" cmd "external_event"]]]
                (reset! parse-calls 0)
                (let [resp (h {:method "POST" :path "/v1/parked-deliveries"
                               :headers {"Authorization" (str "Bearer " (:credential tok))
                                         "Content-Type" "application/json"}
                               :body (json/write-str {"source" "adapter" "kind" kind "identifier" "id-1"
                                                      "error" "boom" "attemptCount" 1
                                                      "firstFailedAt" "2025-01-01T00:00:00Z"
                                                      "request" {"payload" {}}})})]
                  (is (= [403 "wrong_token_variant"] (code-of resp)) label)
                  (is (= 1 @parse-calls) label))))))
        (finally (skilj/stop! app))))))

(deftest rest-deeply-nested-json-returns-400
  (when-db
    (let [app (start {"wallet" wallet/context} :background? false)
          h (skilj/rest-handler app)
          nest (fn [n] (str (apply str (repeat n "[")) (apply str (repeat n "]"))))]
      (try
        (let [cmd (skilj/create-command-token! app "wallet" "Deposit")
              raw-post (fn [raw]
                         (try
                           (h {:method "POST" :path "/v1/commands/trigger"
                               :headers {"Authorization" (str "Bearer " (:credential cmd))
                                         "Content-Type" "application/json"}
                               :body raw})
                           (catch StackOverflowError _
                             {:status :stack-overflow :headers {} :body nil})))]
          (is (= 422 (:status (raw-post (nest 127)))))
          (is (= {:status 400 :headers {"content-type" "text/plain; charset=utf-8"}
                  :body (str "Failed to parse the request body as JSON: "
                             (apply str (repeat 127 "[0]"))
                             ": recursion limit exceeded at line 1 column 128")}
                 (raw-post (nest 128))))
          (is (= {:status 400 :headers {"content-type" "text/plain; charset=utf-8"}
                  :body (str "Failed to parse the request body as JSON: "
                             (apply str (repeat 127 "[0]"))
                             ": recursion limit exceeded at line 1 column 128")}
                 (raw-post (nest 50000))))
          (let [r126 (raw-post (str "{\"payload\":" (nest 126) "}"))]
            (is (= 400 (:status r126)))
            (is (= "application/json" (get-in r126 [:headers "content-type"])))
            (is (= "payload_does_not_match_schema" (get (json/read-str (:body r126)) "code"))))
          (is (= {:status 400 :headers {"content-type" "text/plain; charset=utf-8"}
                  :body (str "Failed to parse the request body as JSON: payload"
                             (apply str (repeat 126 "[0]"))
                             ": recursion limit exceeded at line 1 column 138")}
                 (raw-post (str "{\"payload\":" (nest 127) "}")))))
        (finally (skilj/stop! app))))))

(deftest event-read-tokens-fetch-consume-and-acknowledge
  (when-db
    (let [app (start {"sensors" (assoc-in (sensors) [:event-types 0 :event-read-allowed] true)} :background? false)]
      (try
        (let [ext (skilj/create-external-event-token! app "sensors" "Reading")
              read-token #(-> (skilj/create-event-read-token! app "sensors" "Reading" (or % {}))
                              (assoc :status :active))
              ds (:ds app)]
          (doseq [[s v] [["s1" 1] ["s2" 2] ["s1" 3] ["s2" 4]]]
            (skilj/submit-external-event! app (:credential ext) (reading s v)))
          (testing "a fetch, filtered and paged"
            (let [t (read-token nil)
                  {:keys [events next-cursor epoch]} (skilj.reads/fetch ds t {:max 2})]
              (is (= [0 1] (map :sequence events)))
              (is (= (str "1@" epoch) next-cursor))
              (is (= [2 3] (map :sequence (:events (skilj.reads/fetch ds t {:after 1 :cursor-epoch epoch})))))
              (is (= [1 3] (map :sequence (:events (skilj.reads/fetch ds t {:filters [{:field "value" :operator :greater-than
                                                                                       :value "1.5"}
                                                                                      {:field "sensor_id" :operator :in
                                                                                       :value "s2"}]})))))
              (is (= :epoch-changed (error-of #(skilj.reads/fetch ds t {:epoch "elsewhere"}))))
              (is (= :invalid-filter (error-of #(skilj.reads/fetch ds t {:filters [{:field "nope" :operator :equals
                                                                                      :value "x"}]}))))))
          (testing "a scoped token reads only its owner's events"
            (is (= [0 2] (map :sequence (:events (skilj.reads/fetch ds (read-token {:scope "s1"}) {}))))))
          (testing "auto-advance consumes once"
            (let [t (read-token nil)]
              (is (= :cursor-ack-mode-mismatch (error-of #(skilj.reads/consume ds t {}))))
              (is (= [0 1 2 3] (map :sequence (:events (skilj.reads/consume ds t {:mode :auto-advance})))))
              (is (= [] (:events (skilj.reads/consume ds t {}))))
              (is (= :not-manual-ack-cursor (error-of #(skilj.reads/acknowledge ds t 3 nil))))))
          (testing "manual-ack serves again until acknowledged, and claims a batch"
            (let [t (read-token {:start-from :at-sequence :start-at-sequence 1})]
              (is (= :no-read-cursor (error-of #(skilj.reads/acknowledge ds t 1 nil))))
              (is (= [2 3] (map :sequence (:events (skilj.reads/consume ds t {:mode :manual-ack})))))
              (is (= [] (:events (skilj.reads/consume ds t {}))) "claimed by the first caller")
              (is (= [2 3] (map :sequence (:events (skilj.reads/consume ds t {:lease (java.time.Duration/ZERO)}))))
                  "redelivered once the claim lapses")
              (skilj.reads/acknowledge ds t 2 nil)
              (is (= :acknowledgement-regresses (error-of #(skilj.reads/acknowledge ds t 1 nil))))
              (is (= [3] (map :sequence (:events (skilj.reads/consume ds t {})))))))
          (testing "used tags"
            (is (= [{:key "sensor" :value "s1"} {:key "sensor" :value "s2"}]
                   (skilj.reads/search-used-tags ds (read-token nil) "sensor" "" 20)))
            (is (= [{:key "sensor" :value "s1"}] (skilj.reads/search-used-tags ds (read-token {:scope "s1"}) "sensor" "s" 20)))))
        (finally (skilj/stop! app))))))

;; --- sensitive fields ------------------------------------------------------------

(def ^:private patient-schema
  {"type" "object" "properties" {"patient_id" {"type" "string"} "name" {"type" "string"} "ward" {"type" "string"}}
   "required" ["patient_id" "name"]})

(defn- clinic
  "Patients whose names are sensitive, encrypted under the patient. Register
  refuses a patient registered before under the same name - which decide can
  only tell from the decrypted history."
  [& {:keys [schedule]}]
  (let [name-field [{:field "name" :subject-key "patient" :subject-field "patient_id"}]]
    {:event-types [(cond-> {:name "Registered" :schema patient-schema
                            :tag-mappings [{:key "patient" :field "patient_id"}]
                            :sensitive-fields name-field
                            :external-creation-allowed true}
                     schedule (assoc :schedule "0 0 * * * *" :missed-occurrence-policy :replay-backlog
                                     :scheduled-payload (fn [_] {:patient_id "p-sys" :name "Sys Tem"})))]
     :command-types [{:name "Register" :schema patient-schema
                      :tag-mappings [{:key "patient" :field "patient_id"}]
                      :sensitive-fields name-field
                      :decide (fn [{:keys [patient_id name] :as p} history _]
                                (if (some #(= name (get-in % [:payload :name])) history)
                                  (skilj/reject "already_registered" (str patient_id " is registered as that name"))
                                  (skilj/accept (skilj/event "Registered" p))))}]}))

(defn- key-file [] (str (java.nio.file.Files/createTempDirectory "skilj-keys" (make-array java.nio.file.attribute.FileAttribute 0))
                        "/master.json"))

;; --- what startup keeps -----------------------------------------------------------

(def ^:private customer-schema
  (json/write-str {"type" "object"
                   "properties" {"customer_id" {"type" "string"} "email" {"type" "string"}
                                 "note" {"type" "string"} "company" {"type" "string"}}
                   "required" ["customer_id"]}))

(defn- customers
  "v1 of a customers context, or with `protected?` v2, which adds a sensitive
  field, a private field and an owner tag key to both types."
  [protected?]
  (let [protect #(cond-> %
                   protected? (assoc :sensitive-fields [{:field "email" :subject-key "customer" :subject-field "customer_id"}]
                                     :private-fields [{:field "note" :kind :own}]
                                     :owner-tag-key "company"))
        mappings [{:key "customer" :field "customer_id"} {:key "company" :field "company"}]]
    {:event-types [(protect {:name "Signed" :schema customer-schema :tag-mappings mappings})]
     :command-types [(protect {:name "Sign" :schema customer-schema :tag-mappings mappings
                               :decide (fn [p _ _] (skilj/accept (skilj/event "Signed" p)))})]}))

(deftest an-older-version-never-removes-a-newer-versions-protections
  (when-db
    (let [provider (skilj.encryption/key-file-provider (key-file))
          protections #(first (q % (str "SELECT sensitive_fields::text AS s, private_fields::text AS p, owner_tag_key"
                                        " FROM bc_crm." %2 " WHERE name = ?") %3))]
      (skilj/stop! (start {"crm" (customers true)} :background? false :key-provider provider))
      (let [b (start {"crm" (customers false)} :background? false :key-provider provider)]
        (try
          (doseq [[table name] [["event_types" "Signed"] ["command_types" "Sign"]]]
            (let [row (protections b table name)]
              (is (= [{"field" "email" "subject_key" "customer" "subject_field" "customer_id"}] (json/read-str (:s row)))
                  (str table ": the sensitive field is kept"))
              (is (= [{"field" "note" "kind" "own" "capability" nil "addressee_field" nil}] (json/read-str (:p row)))
                  (str table ": the private field is kept"))
              (is (= "company" (:owner_tag_key row)) (str table ": the owner tag key is kept"))))
          (testing "and the older instance's writes keep honouring them"
            (skilj/submit! b "crm" "Sign" {:customer_id "c1" :email "ada@example.com" :note "vip" :company "acme"})
            (let [[ev] (q b "SELECT payload FROM bc_crm.events")]
              (is (not (str/includes? (str (:payload ev)) "ada@example.com")) "the email is stored encrypted")))
          (finally (skilj/stop! b))))
      (testing "a path declared differently is a change, registered as declared"
        (let [changed (assoc-in (customers true) [:event-types 0 :sensitive-fields]
                                [{:field "email" :subject-key "company" :subject-field "company"}])
              c (start {"crm" changed} :background? false :key-provider provider)]
          (try
            (is (= [{"field" "email" "subject_key" "company" "subject_field" "company"}]
                   (json/read-str (:s (protections c "event_types" "Signed")))))
            (finally (skilj/stop! c))))))))

(deftest startup-registers-into-an-active-context-only
  (when-db
    (testing "a projection consuming an event type nothing registers is skipped, as skilj skips it"
      (let [app (start {"wallet" (with-projections [(activity (state-schema "count") #{"Haunted"} :name "Ghost")])}
                       :background? false)]
        (try
          (is (empty? (q app "SELECT 1 FROM bc_wallet.projections WHERE name = 'Ghost'")))
          (is (seq (q app "SELECT 1 FROM bc_wallet.projections WHERE name = 'Balance'")) "the others are registered")
          (db/execute! (:ds app) ["UPDATE bounded_contexts SET status = 'archived' WHERE name = 'wallet'"])
          (finally (skilj/stop! app)))))
    (testing "an archived bounded context refuses the start, unchanged declarations too"
      (is (= :bounded-context-archived (error-of #(start {"wallet" wallet/context} :background? false)))))))

(deftest an-approval-policy-declared-in-code
  (when-db
    (let [policy-of #(first (q % "SELECT approver_role, deadline_seconds, allow_self_approval
                                  FROM bc_wallet.command_approval_policies WHERE command_type_name = 'Deposit'"))
          requiring (fn [& {:as policy}]
                      (update wallet/context :command-types
                              (fn [cts] (mapv #(if (= "Deposit" (:name %)) (merge % policy) %) cts))))
          a (start {"wallet" (requiring :requires-approval true :approval-role "treasurer"
                                        :approval-deadline-seconds 3600)}
                   :background? false)]
      (try
        (is (= {:approver_role "treasurer" :deadline_seconds 3600 :allow_self_approval false} (policy-of a))
            "stored as skilj stores it")
        (is (= :pending-approval (:outcome (skilj/submit! a "wallet" "Deposit" {:wallet_id "w1" :amount 10}))))
        (finally (skilj/stop! a)))
      (let [b (start {"wallet" (requiring :requires-approval true :approval-allows-self-approval true)}
                     :background? false)]
        (try
          (is (= {:approver_role nil :deadline_seconds nil :allow_self_approval true} (policy-of b))
              "a changed declaration updates the policy")
          (finally (skilj/stop! b))))
      (let [c (start {"wallet" wallet/context} :background? false)]
        (try
          (is (some? (policy-of c)) "a deploy that stops declaring it doesn't remove it")
          (finally (skilj/stop! c))))
      (is (= :invalid-approval-policy
             (error-of #(start {"wallet" (requiring :requires-approval true :approval-deadline-seconds 0)}
                               :background? false)))))))

(deftest sensitive-fields-are-encrypted-as-skilj-encrypts-them
  (when-db
    (let [path (key-file)
          app (start {"clinic" (clinic)} :background? false :key-provider (skilj.encryption/key-file-provider path))]
      (try
        (let [r (skilj/submit! app "clinic" "Register" {:patient_id "p1" :name "Ada Lovelace" :ward "3"})
              [cmd] (q app "SELECT id, payload FROM bc_clinic.commands")
              [ev] (q app "SELECT sequence, payload FROM bc_clinic.events")
              [k] (q app "SELECT id, subject_key, subject_value, status, key_provider, master_key_version, wrapped_key, wrap_nonce
                          FROM bc_clinic.encryption_keys")]
          (is (= :accepted (:outcome r)))
          (testing "stored encrypted, under one key for the patient, wrapped by the key file"
            (is (= {:subject_key "patient" :subject_value "p1" :status "active" :key_provider "file"
                    :master_key_version 1 :wrap_nonce nil}
                   (dissoc k :id :wrapped_key)))
            (is (= 60 (alength ^bytes (:wrapped_key k))) "nonce, the wrapped 32-byte key and the tag")
            (doseq [stored [(:payload cmd) (:payload ev)]
                    :let [p (json/read-str stored)]]
              (is (= {"patient_id" "p1" "ward" "3"} (dissoc p "name")))
              (is (not= "Ada Lovelace" (get p "name")))
              (is (= "Ada Lovelace"
                     (skilj.encryption/decrypt-leaf
                      ((:unwrap (skilj.encryption/key-file-provider path)) {:version 1 :ciphertext (:wrapped_key k)})
                      (get p "name")))))
            (is (= [{:event_sequence 0 :encryption_key_id (:id k)}]
                   (q app "SELECT * FROM bc_clinic.event_encryption_keys")))
            (is (= [{:command_id (:id cmd) :encryption_key_id (:id k)}]
                   (q app "SELECT * FROM bc_clinic.command_encryption_keys"))))
          (testing "the event handed back is the stored one; reveal decrypts it"
            (is (not= "Ada Lovelace" (get-in r [:events 0 :payload :name])))
            (is (= "Ada Lovelace" (get-in (skilj/reveal app "clinic" (first (skilj/events app "clinic"))) [:payload :name]))))
          (testing "decide sees the history decrypted; a rejection returns it as stored"
            (let [again (skilj/submit! app "clinic" "Register" {:patient_id "p1" :name "Ada Lovelace"})]
              (is (= :rejected (:outcome again)))
              (is (not= "Ada Lovelace" (get-in again [:matching-events 0 :payload :name]))))
            (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient_id "p1" :name "Ada King"})))))
          (testing "another instance on the same key file reads it"
            (let [other (start {"clinic" (clinic)} :background? false
                               :key-provider (skilj.encryption/key-file-provider path))]
              (try
                (is (= "Ada King" (get-in (skilj/reveal other "clinic" (second (skilj/events other "clinic")))
                                          [:payload :name])))
                (finally (skilj/stop! other)))))
          (testing "forgetting the patient destroys the key"
            (skilj/forget-subject! app "clinic" "patient" "p1")
            (is (= [{:status "destroyed" :wrapped_key nil}]
                   (q app "SELECT status, wrapped_key FROM bc_clinic.encryption_keys")))
            (is (= :encryption-key-not-active
                   (error-of #(skilj/reveal app "clinic" (first (skilj/events app "clinic"))))))
            (is (= :sensitive-history-unavailable
                   (error-of #(skilj/submit! app "clinic" "Register" {:patient_id "p1" :name "Ada Byron"}))))
            (is (= :no-encryption-key (error-of #(skilj/forget-subject! app "clinic" "patient" "nobody"))))
            (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient_id "p2" :name "Grace"})))
                "another patient gets a key of their own")))
        (finally (skilj/stop! app))))))

(deftest sensitive-fields-on-every-write-path
  (when-db
    (let [app (start {"clinic" (clinic :schedule true)} :background? false
                     :key-provider (skilj.encryption/in-memory-provider))]
      (try
        (testing "an external event: encrypted, its source redacted"
          (let [t (skilj/create-external-event-token! app "clinic" "Registered")]
            (skilj/submit-external-event! app (:credential t) {:payload {:patient_id "p9" :name "Eve"}
                                                               :source-content "{\"name\":\"Eve\"}"})
            (let [[row] (q app "SELECT payload, origin_source_content FROM bc_clinic.events")]
              (is (= "[redacted]" (:origin_source_content row)))
              (is (not= "Eve" (get (json/read-str (:payload row)) "name"))))))
        (testing "a scheduled event"
          (db/execute! (:ds app) ["UPDATE bc_clinic.event_types SET schedule_position = '2026-01-01T00:00:00Z'"])
          (let [[e] (skilj/run-scheduler! app (java.time.Instant/parse "2026-01-01T01:00:30Z"))]
            (is (not= "Sys Tem" (get-in e [:payload :name])))
            (is (= "Sys Tem" (get-in (skilj/reveal app "clinic" e) [:payload :name])))))
        (testing "forgetting erases the subject's parked deliveries, deadlines and proposals"
          (let [t (skilj/create-external-event-token! app "clinic" "Registered")]
            (db/execute! (:ds app) ["INSERT INTO bc_clinic.parked_deliveries (id, source, kind, identifier, access_token_id,
                                     request_json, error, attempt_count, first_failed_at, last_failed_at) VALUES
                                     ('p9', 's', 'external_event', 'i1', ?, ?::jsonb, 'e', 1, now(), now()),
                                     ('p8', 's', 'external_event', 'i2', ?, ?::jsonb, 'e', 1, now(), now()),
                                     ('raw', 's', 'external_event', 'i3', NULL, '{\"payload\":{\"x\":\"p9\"}}', 'e', 1, now(), now())"
                                    (:id t) (json/write-str {"payload" {"patient_id" "p9" "name" "Eve"}})
                                    (:id t) (json/write-str {"payload" {"patient_id" "p8" "name" "p9"}})]))
          (db/execute! (:ds app) ["INSERT INTO bc_clinic.command_proposals (id, command_type_name, payload, metadata_version,
                                   metadata_client_id, metadata_created_at, status, created_at) VALUES
                                   ('cp1', 'Register', '{\"patient_id\":\"p9\",\"name\":\"x\"}', 1, 'c', now(), 'pending', now()),
                                   ('cp2', 'Register', '{\"patient_id\":\"p1\",\"name\":\"p9\"}', 1, 'c', now(), 'pending', now())"])
          (db/execute! (:ds app) ["INSERT INTO bc_clinic.deadlines (id, schedule_name, fire_at, tags, target_bounded_context,
                                   target_command_type, payload, status, created_at) VALUES
                                   ('d1', 's', now(), '[]', 'clinic', 'Register', '{\"patient_id\":\"p9\",\"name\":\"x\"}', 'pending', now())"])
          (skilj/forget-subject! app "clinic" "patient" "p9")
          ;; p8's payload mentions p9 only in a field that isn't its subject;
          ;; a delivery without rules is matched by any mention.
          (is (= ["p8"] (mapv :id (q app "SELECT id FROM bc_clinic.parked_deliveries ORDER BY id"))))
          (is (= [["cp1" "forgotten"] ["cp2" "pending"]]
                 (mapv (juxt :id :status) (q app "SELECT id, status FROM bc_clinic.command_proposals ORDER BY id"))))
          (is (= [["forgotten" "{}"]] (mapv (juxt :status :payload) (q app "SELECT status, payload FROM bc_clinic.deadlines"))))
          (is (= "destroyed" (:status (first (q app "SELECT status FROM bc_clinic.encryption_keys WHERE subject_value = 'p9'"))))))
        (finally (skilj/stop! app))))
    (testing "without a key provider, a write that needs one is refused"
      (let [app (start {"clinic" (clinic)} :background? false)]
        (try
          (is (= :encryption-master-key-not-configured
                 (error-of #(skilj/submit! app "clinic" "Register" {:patient_id "p1" :name "Ada"}))))
          (finally (skilj/stop! app)))))))

(deftest sensitive-field-declarations-are-checked
  (when-db
    (let [with-fields (fn [fields & [mappings]]
                        {:event-types [{:name "Registered" :schema patient-schema
                                        :tag-mappings (or mappings [{:key "patient" :field "patient_id"}])
                                        :sensitive-fields fields}]})]
      (is (= :invalid-sensitive-field
             (error-of #(start {"clinic" (with-fields [{:field "nope" :subject-key "patient" :subject-field "patient_id"}])}))))
      (is (= :invalid-sensitive-field
             (error-of #(start {"clinic" (with-fields [{:field "name" :subject-key "patient" :subject-field "nope"}])}))))
      (is (= :subject-key-reserved
             (error-of #(start {"clinic" (with-fields [{:field "name" :subject-key "secret" :subject-field "patient_id"}])}))))
      (is (= :sensitive-field-tag-overlap
             (error-of #(start {"clinic" (with-fields [{:field "name" :subject-key "patient" :subject-field "patient_id"}]
                                                       [{:key "name" :field "name"}])}))))
      (testing "a subject field that is a sensitive field, or a field declared twice"
        (doseq [fields [[{:field "ward" :subject-key "patient" :subject-field "patient_id"}
                         {:field "name" :subject-key "patient" :subject-field "ward"}]
                        [{:field "name" :subject-key "patient" :subject-field "name"}]
                        [{:field "name" :subject-key "patient" :subject-field "patient_id"}
                         {:field "name" :subject-key "ward" :subject-field "ward"}]]]
          (is (= :sensitive-field-subject-alias (error-of #(start {"clinic" (with-fields fields)})))
              (pr-str fields)))))))

(deftest sensitive-fields-fail-closed
  (let [k (skilj.encryption/random-bytes 32)
        keys {["p" "1"] {:id 1 :data-key k} ["p" "b-value"] {:id 2 :data-key k}}
        nested [{:field "address.street" :subject-key "p" :subject-field "id"}]
        error-of (fn [f] (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))]
    (testing "a payload that isn't an object, or a nested field whose outer value isn't one"
      (doseq [payload [["x"] "x" 1 nil]]
        (is (= :sensitive-field-unresolvable (error-of #(skilj.encryption/protect nested payload keys))) (pr-str payload))
        (is (nil? (skilj.encryption/redact-all nested payload))))
      (is (= :sensitive-field-unresolvable
             (error-of #(skilj.encryption/protect nested {"id" "1" "address" "Main 1"} keys))))
      (is (nil? (skilj.encryption/redact-all nested {"id" "1" "address" "Main 1"}))))
    (testing "an absent field, or an absent or null outer value, is skipped"
      (doseq [payload [{"id" "1"} {"id" "1" "address" nil} {"id" "1" "address" {}}]]
        (is (= {:payload payload :key-ids []} (skilj.encryption/protect nested payload keys)))
        (is (= payload (skilj.encryption/redact-all nested payload)))))
    (testing "without sensitive fields any payload is kept"
      (is (= {:payload ["x"] :key-ids []} (skilj.encryption/protect [] ["x"] keys))))
    (testing "subjects are read before any field is encrypted, whatever the order"
      (let [{:keys [payload key-ids]}
            (skilj.encryption/protect [{:field "b" :subject-key "p" :subject-field "id"}
                                       {:field "a" :subject-key "p" :subject-field "b"}]
                                      {"id" "1" "a" "secret" "b" "b-value"} keys)]
        (is (= [1 2] key-ids))
        (is (= "secret" (skilj.encryption/decrypt-leaf k (get payload "a"))))))))

(def ^:private ledger-schema
  {"type" "object" "properties" {"account" {"type" "string"} "amount" {"type" "integer"}} "required" ["account"]})

(def ^:private stance-schema
  {"type" "object" "properties" {"account" {"type" "string"} "position" {"type" "integer"} "kind" {"type" "string"}}
   "required" ["account" "position" "kind"]})

(def ^:private ledger
  {:retractions true
   :doubts true
   :event-types [{:name "Booked" :schema ledger-schema :tag-mappings [{:key "account" :field "account"}]}]
   :command-types
   [{:name "Book" :schema ledger-schema :tag-mappings [{:key "account" :field "account"}]
     :decide (fn [p _ _] (skilj/accept (skilj/event "Booked" p)))}
    {:name "Judge" :schema stance-schema :tag-mappings [{:key "account" :field "account"}]
     :decide (fn [{:keys [position kind]} _ _]
               (skilj/accept (skilj/requiring-target-tags
                              (case kind
                                "retract" (skilj/retract position :wrong-data-submitted "typo")
                                "doubt" (skilj/doubt position "looks odd")
                                "lift" (skilj/lift-doubt position "fine after all"))
                              ["account"])))}]})

(deftest retractions-and-doubts
  (when-db
    (let [app (start {"ledger" ledger} :background? false)
          judge (fn [account position kind]
                  (let [r (skilj/submit! app "ledger" "Judge" {:account account :position position :kind kind})]
                    (if (= :rejected (:outcome r)) (:kind r) (:outcome r))))]
      (try
        (is (= ["Booked" "DoubtLifted" "EventDoubted" "EventRetracted"]
               (mapv :name (q app "SELECT name FROM bc_ledger.event_types ORDER BY name"))))
        (skilj/submit! app "ledger" "Book" {:account "a" :amount 5})   ; 0
        (skilj/submit! app "ledger" "Book" {:account "a" :amount 7})   ; 1
        (skilj/submit! app "ledger" "Book" {:account "b" :amount 1})   ; 2
        (is (= :accepted (judge "a" 0 "retract")))
        (let [[e] (q app "SELECT payload, tags::text AS tags FROM bc_ledger.events WHERE sequence = 3")]
          (is (= {"position" 0 "ground" "wrong_data_submitted" "reason" "typo" "retracted_event_type" "Booked"}
                 (json/read-str (:payload e))))
          (is (= [{"key" "account" "value" "a"} {"key" "skilj_retracts" "value" "0"}] (json/read-str (:tags e)))
              "the target's tags, then its own"))
        (is (= "already_retracted" (judge "a" 0 "retract")))
        (is (= "retraction_of_retraction" (judge "a" 3 "retract")))
        (is (= "retraction_target_not_found" (judge "a" 99 "retract")))
        (is (= "retraction_target_mismatch" (judge "a" 2 "retract")) "the target is another account's")
        (is (= "doubt_target_retracted" (judge "a" 0 "doubt")))
        (is (= "doubt_of_stance" (judge "a" 3 "doubt")))
        (is (= "no_open_doubt" (judge "a" 1 "lift")))
        (is (= :accepted (judge "a" 1 "doubt")))
        (is (= "already_doubted" (judge "a" 1 "doubt")))
        (is (= "retraction_of_doubt" (judge "a" 4 "retract")))
        (is (= :accepted (judge "a" 1 "lift")))
        (is (= {"position" 1 "reason" "fine after all" "doubted_event_type" "Booked"}
               (json/read-str (:payload (first (q app "SELECT payload FROM bc_ledger.events WHERE event_type_name = 'DoubtLifted'"))))))
        (is (= {:accepted false :kind "already_retracted"}
               (select-keys (skilj/dry-run app "ledger" "Judge" {:account "a" :position 0 :kind "retract"}) [:accepted :kind]))
            "a dry run answers the same")
        (is (= :retraction-conflict
               (:skilj/error (ex-data (try (start {"owned" (assoc-in ledger [:event-types 0 :owner-tag-key] "account")}
                                                  :background? false)
                                           (catch clojure.lang.ExceptionInfo e e))))))
        (finally (skilj/stop! app))))))

(def ^:private order-schema
  {"type" "object" "properties" {"order" {"type" "string"} "late" {"type" "boolean"}} "required" ["order"]})

(def ^:private due-at (java.time.Instant/parse "2030-01-01T10:00:00Z"))

(defn- orders [fail?]
  {:event-types (for [n ["OrderPlaced" "OrderPaid" "Reminded"]]
                  {:name n :schema order-schema :tag-mappings [{:key "order" :field "order"}]})
   :command-types
   (concat
    (for [[c e] [["Place" "OrderPlaced"] ["Pay" "OrderPaid"]]]
      {:name c :schema order-schema :tag-mappings [{:key "order" :field "order"}]
       :decide (fn [p _ _] (skilj/accept (skilj/event e p)))})
    [{:name "Remind" :schema order-schema :tag-mappings [{:key "order" :field "order"}]
      :decide (fn [p _ {:keys [deadline]}]
                (when @fail? (throw (ex-info "the mail server is down" {})))
                (skilj/accept (skilj/event "Reminded" (assoc p :late (:expired deadline)))))}])
   :deadlines [{:name "PaymentDue" :on "OrderPlaced" :command-type "Remind"
                :schedule (fn [{:keys [order]}]
                            (cond-> {:fire-at due-at :expires-at (.plusSeconds ^java.time.Instant due-at 60)
                                     :payload {:order order} :tags [{:key "order" :value order}]}
                              (= "o3" order) (assoc :recurrence {:schedule "0 0 * * * *" :policy :skip})))}]
   :deadline-cancels [{:name "PaymentMade" :on "OrderPaid" :deadline "PaymentDue"
                       :cancel-tags (fn [{:keys [order]}] [{:key "order" :value order}])}]})

(deftest deadlines-are-scheduled-cancelled-and-fired
  (when-db
    (let [fail? (atom false)
          app (start {"shop" (orders fail?)} :background? false)
          rows #(into {} (map (juxt :id :status)) (q app "SELECT id, status FROM bc_shop.deadlines"))]
      (try
        (doseq [o ["o1" "o2" "o3"]] (skilj/submit! app "shop" "Place" {:order o}))
        (skilj/run-deadlines! app)
        (is (= {"PaymentDue:0" "pending" "PaymentDue:1" "pending" "PaymentDue:2" "pending"} (rows)))
        (skilj/submit! app "shop" "Pay" {:order "o2"})
        (skilj/run-deadlines! app)
        (is (= "cancelled" (get (rows) "PaymentDue:1")) "a cancel matches by tag")
        (testing "nothing fires before it is due"
          (skilj/run-deadlines! app (.minusSeconds ^java.time.Instant due-at 1))
          (is (= "pending" (get (rows) "PaymentDue:0"))))
        (skilj/run-deadlines! app (.plusSeconds ^java.time.Instant due-at 120))
        (is (= {"PaymentDue:0" "fired" "PaymentDue:1" "cancelled" "PaymentDue:2" "fired" "PaymentDue:2#r1" "pending"} (rows))
            "a recurring deadline begets its next occurrence")
        (let [reminded (q app "SELECT payload, metadata_client_id FROM bc_shop.events WHERE event_type_name = 'Reminded' ORDER BY sequence")]
          (is (= [{"order" "o1" "late" true} {"order" "o3" "late" true}] (mapv #(json/read-str (:payload %)) reminded))
              "decide sees the deadline context")
          (is (= #{"deadline"} (set (map :metadata_client_id (q app "SELECT metadata_client_id FROM bc_shop.commands WHERE command_type_name = 'Remind'"))))))
        (is (= #{"skilj-deadline:PaymentDue:0" "skilj-deadline:PaymentDue:2"}
               (set (map :idempotency_key (q app "SELECT idempotency_key FROM bc_shop.idempotency_keys WHERE client_id = 'deadline'")))))
        (testing "a failing command is retried, then parked"
          (reset! fail? true)
          (doseq [i (range 5)]
            (skilj/run-deadlines! app (.plusSeconds ^java.time.Instant due-at (+ 4000 (* i 400)))))
          (let [[r] (q app "SELECT status, attempt_count, last_error FROM bc_shop.deadlines WHERE id = 'PaymentDue:2#r1'")]
            (is (= "parked" (:status r)))
            (is (= 5 (:attempt_count r))))
          (is (= [{:kind "deadline" :source "deadline:PaymentDue" :identifier "PaymentDue:2#r1" :target_command_type "Remind"}]
                 (q app "SELECT kind, source, identifier, target_command_type FROM bc_shop.parked_deliveries"))))
        (finally (skilj/stop! app))))))

(deftest cross-context-routes
  (when-db
    (let [fail? (atom false)
          billing {:event-types [{:name "InvoiceOpened" :schema order-schema :tag-mappings [{:key "order" :field "order"}]}]
                   :command-types [{:name "OpenInvoice" :schema order-schema :tag-mappings [{:key "order" :field "order"}]
                                    :decide (fn [p _ _]
                                              (when @fail? (throw (ex-info "billing is down" {})))
                                              (skilj/accept (skilj/event "InvoiceOpened" p)))}]}
          shop (assoc (orders (atom false))
                      :deadlines [] :deadline-cancels []
                      :routes [{:name "BillOrder" :on "OrderPlaced" :target-context "billing" :command-type "OpenInvoice"
                                :route (fn [{:keys [order]}] (when-not (= "free" order) {:order order}))}])
          app (start {"shop" shop "billing" billing} :background? false
                     :route-retry {:initial-ms 1 :multiplier 1.0 :max-ms 1 :max-attempts 3})
          invoices #(mapv (fn [r] (get (json/read-str (:payload r)) "order"))
                          (q app "SELECT payload FROM bc_billing.events ORDER BY sequence"))]
      (try
        (doseq [o ["o1" "free" "o2"]] (skilj/submit! app "shop" "Place" {:order o}))
        (skilj/run-routes! app)
        (is (= ["o1" "o2"] (invoices)) "each routed once; a nil route is passed over")
        (is (= [{:client_id "cross-context-route" :idempotency_key "skilj-cross-context-route:BillOrder:0"}
                {:client_id "cross-context-route" :idempotency_key "skilj-cross-context-route:BillOrder:2"}]
               (q app "SELECT client_id, idempotency_key FROM bc_billing.idempotency_keys ORDER BY idempotency_key")))
        (is (= ["shop:0" "shop:2"] (mapv :metadata_causation_id (q app "SELECT metadata_causation_id FROM bc_billing.commands ORDER BY id"))))
        (skilj/run-routes! app)
        (is (= ["o1" "o2"] (invoices)) "the cursor moved past them")
        (testing "a failing route is retried, then parked and passed over"
          (reset! fail? true)
          (skilj/submit! app "shop" "Place" {:order "o3"})
          (dotimes [_ 3] (Thread/sleep 5) (skilj/run-routes! app))
          (is (= [{:kind "cross_context_route" :source "cross-context-route:BillOrder" :identifier "3" :attempt_count 3}]
                 (q app "SELECT kind, source, identifier, attempt_count FROM bc_billing.parked_deliveries")))
          (is (= 3 (:last_dispatched_sequence (first (q app "SELECT last_dispatched_sequence FROM bc_shop.cross_context_route_cursors"))))))
        (finally (skilj/stop! app))))))

(deftest retention-deletes-expired-keys-and-resolved-deadlines
  (when-db
    (let [app (start {"wallet" wallet/context "sensors" (sensors) "shop" (orders (atom false))}
                     :background? false)
          now (java.time.Instant/now)
          later (fn [^java.time.Duration d] (.plus now d))
          count-of (fn [table] (count (q app (str "SELECT 1 FROM " table))))]
      (try
        (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5} {:idempotency-key "k1"})
        (let [{c :credential} (skilj/create-external-event-token! app "sensors" "Reading")]
          (skilj/submit-external-event! app c (reading "s1" 1 :idempotency-key "m1")))
        (doseq [o ["o1" "o2"]] (skilj/submit! app "shop" "Place" {:order o}))
        (skilj/submit! app "shop" "Pay" {:order "o2"})
        (skilj/run-deadlines! app)
        (is (= {:idempotency-keys 0 :resolved-deadlines 0} (skilj/run-retention! app now))
            "nothing is deleted within the retention")
        (testing "keys go after 48 hours, in every context, external message keys too"
          (is (= {:idempotency-keys 2 :resolved-deadlines 0}
                 (skilj/run-retention! app (later (java.time.Duration/ofHours 49)))))
          (is (zero? (count-of "bc_wallet.idempotency_keys")))
          (is (zero? (count-of "bc_sensors.external_message_keys"))))
        (testing "a resolved deadline goes after 30 days, a pending one stays"
          (is (= {:idempotency-keys 0 :resolved-deadlines 1}
                 (skilj/run-retention! app (later (java.time.Duration/ofDays 31)))))
          (is (= [{:id "PaymentDue:0" :status "pending"}] (q app "SELECT id, status FROM bc_shop.deadlines"))))
        (is (= :accepted (:outcome (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5}
                                                  {:idempotency-key "k1"})))
            "a key once deleted is new again")
        (finally (skilj/stop! app))))
    (let [app (start {"wallet" wallet/context} :background? false :idempotency-key-retention nil
                     :deadline-retention (java.time.Duration/ofMinutes 5))]
      (try
        (is (= {:resolved-deadlines 0}
               (skilj/run-retention! app (.plus (java.time.Instant/now) (java.time.Duration/ofDays 400))))
            "nil keeps keys forever")
        (is (= 1 (count (q app "SELECT 1 FROM bc_wallet.idempotency_keys"))))
        (finally (skilj/stop! app))))))

(def ^:private k0 (apply str (repeat 32 "01")))
(def ^:private k1 (apply str (repeat 32 "02")))

(defn- crm
  "Customers whose email address must be unique, kept as a blind tag."
  [& {:keys [normalizer-version plain-email] :or {normalizer-version 1}}]
  (let [schema {"type" "object" "properties" {"customer" {"type" "string"} "email" {"type" "string"}}
                "required" ["customer" "email"]}
        mappings [{:key "customer" :field "customer"} {:key "email" :field "email" :blind (not plain-email)}]]
    {:blind-tags [{:tag-key "email" :normalize skilj.blind/email :normalizer-version normalizer-version
                   :erasure {:subject-key "customer" :subject-tag "customer"}}]
     :event-types [{:name "CustomerRegistered" :schema schema :tag-mappings mappings}]
     :command-types [{:name "Register" :schema schema :tag-mappings mappings
                      :consistency-query [{:event-types ["CustomerRegistered"]
                                           :tag-mappings [{:key "email" :field "email" :blind (not plain-email)}]}]
                      :decide (fn [p matching _]
                                (if (seq matching)
                                  (skilj/reject "email_taken" "that address is in use")
                                  (skilj/accept (skilj/event "CustomerRegistered" p))))}]}))

(deftest blind-tags-are-hashed-unique-checked-and-rotated
  (when-db
    (let [start-crm (fn [& {:as opts}]
                      (start {"crm" (crm (select-keys opts [:normalizer-version :plain-email]))}
                             :background? false :blind-index-key (get opts :key k0)
                             :previous-blind-index-keys (:previous opts)))
          error-of (fn [f] (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))
          tags-of (fn [app] (mapv #(json/read-str (:tags %)) (q app "SELECT tags::text AS tags FROM bc_crm.events ORDER BY sequence")))
          idx (fn [ks] (doto (skilj.blind/index ks {["crm" "email"] {:normalize skilj.blind/email}} nil)
                         (skilj.blind/observe-generation! "crm" "email" (dec (count ks)))))]
      (let [app (start-crm)]
        (try
          (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c1" :email "Alice@Example.com "}))))
          (is (= {:outcome :rejected :kind "email_taken"}
                 (select-keys (skilj/submit! app "crm" "Register" {:customer "c2" :email "alice@example.com"})
                              [:outcome :kind]))
              "the normalized value is taken")
          (is (= [[{"key" "customer" "value" "c1"}
                   {"key" "email" "value" (skilj.blind/blind (idx [k0]) "crm" "email" "alice@example.com")}]]
                 (tags-of app))
              "the tag is the hash, never the address")
          (let [[row] (q app "SELECT tag_key, normalizer_version, key_generation, key_fingerprint, erasure::text AS erasure
                              FROM bc_crm.blind_tags")]
            (is (= {:tag_key "email" :normalizer_version 1 :key_generation 0
                    :key_fingerprint (skilj.blind/fingerprint (idx [k0]) "crm" "email" 0)}
                   (dissoc row :erasure)))
            (is (= {"kind" "with_subject" "subject_key" "customer" "subject_tag" "customer"} (json/read-str (:erasure row)))))
          (is (= [{:key "email" :value (skilj.blind/blind (idx [k0]) "crm" "email" "alice@example.com")}]
                 (mapv #(select-keys % [:key :value])
                       (filter #(= "email" (:key %))
                               (:tags (first (skilj/events app "crm" {}))))))
              "read back as stored")
          (finally (skilj/stop! app))))
      (testing "startup refuses what would hash differently"
        (is (= :blind-index-key-changed (error-of #(start-crm :key k1))))
        (is (= :blind-normalizer-changed (error-of #(start-crm :normalizer-version 2))))
        (is (= :blind-tag-mismatch (error-of #(start-crm :plain-email true))))
        (is (= :blind-index-key-missing
               (error-of #(start {"crm" (crm)} :background? false)))))
      (testing "a new key with the old one kept rotates every stored tag"
        (let [app (start-crm :key k1 :previous [k0])]
          (try
            (is (= [[{"key" "customer" "value" "c1"}
                     {"key" "email" "value" (skilj.blind/blind (idx [k0 k1]) "crm" "email" "alice@example.com")}]]
                   (tags-of app)))
            (is (= {:key_generation 1 :key_fingerprint (skilj.blind/fingerprint (idx [k0 k1]) "crm" "email" 1)}
                   (first (q app "SELECT key_generation, key_fingerprint FROM bc_crm.blind_tags"))))
            (is (= [(skilj.blind/blind (idx [k0 k1]) "crm" "email" "alice@example.com")]
                   (map :v (q app "SELECT t->>'value' AS v FROM bc_crm.commands c, jsonb_array_elements(c.consistency_tags) t
                                   WHERE t->>'key' = 'email'")))
                "the command's consistency tags too")
            (is (= :rejected (:outcome (skilj/submit! app "crm" "Register" {:customer "c3" :email " ALICE@example.com"})))
                "still taken after the rotation")
            (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c4" :email "bob@example.com"}))))
            (finally (skilj/stop! app))))
        (is (= :blind-index-key-not-configured (error-of #(start-crm :key k1)))
            "the old key is still needed: new values are hashed under it first")))))

(deftest forgetting-a-subject-frees-its-blind-tags
  (when-db
    (let [sensitive [{:field "email" :subject-key "customer" :subject-field "customer"}]
          definition (-> (crm)
                         (update :event-types (partial mapv #(assoc % :sensitive-fields sensitive)))
                         (update :command-types (partial mapv #(assoc % :sensitive-fields sensitive))))
          app (start {"crm" definition} :background? false :blind-index-key k0
                     :key-provider (skilj.encryption/in-memory-provider))
          email-tags (fn [table column]
                       (q app (str "SELECT t->>'value' AS v FROM bc_crm." table " x, jsonb_array_elements(x." column ") t"
                                   " WHERE t->>'key' = 'email'")))]
      (try
        (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c1" :email "alice@example.com"}))))
        (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c2" :email "bob@example.com"}))))
        (is (= 2 (count (email-tags "events" "tags"))))
        (skilj/forget-subject! app "crm" "customer" "c1")
        (is (= 1 (count (email-tags "events" "tags"))) "c1's event lost its hash, c2's kept it")
        (is (= 1 (count (email-tags "commands" "consistency_tags"))))
        (is (= [] (q app "SELECT v.tag_value FROM bc_crm.event_tag_values v WHERE v.tag_key = 'email'
                          AND NOT EXISTS (SELECT 1 FROM bc_crm.event_tag_refs r WHERE r.tag_id = v.id)"))
            "no dangling index row")
        (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c3" :email "Alice@example.com"})))
            "the address is free again")
        (is (= :rejected (:outcome (skilj/submit! app "crm" "Register" {:customer "c4" :email "bob@example.com"}))))
        (finally (skilj/stop! app))))))
