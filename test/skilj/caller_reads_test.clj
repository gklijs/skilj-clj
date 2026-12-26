(ns skilj.caller-reads-test
  "Reads in process as a caller (skilj.caller-reads): as a Role, answered as
  GraphQL answers the same Role, and with an event read token, as the REST
  routes answer the same token. Against a real Postgres, as
  skilj.graphql-test."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [skilj.core :as skilj]
            [skilj.encryption]
            [skilj.graphql-test :as gt :refer [gql with-app]]
            [skilj.json :as json]
            [wallet.core :as wallet]))

(use-fixtures :each gt/fresh-database)

(def ^:private records
  "Notes on people, owned by teams: an email encrypted for the person, a memo
  only the person it's addressed to reads, and an audit note only the audit
  capability reads."
  (let [schema {"type" "object"
                "properties" {"person" {"type" "string"} "team" {"type" "string"} "email" {"type" "string"}
                              "memo" {"type" "string"} "audit" {"type" "string"} "amount" {"type" "integer"}}
                "required" ["person" "team"]}
        tags [{:key "person" :field "person"} {:key "team" :field "team"}]
        sensitive [{:field "email" :subject-key "person" :subject-field "person"}]]
    {:event-types [{:name "Noted" :schema schema :tag-mappings tags :owner-tag-key "team"
                    :sensitive-fields sensitive
                    :private-fields [{:field "memo" :kind :addressed :addressee-field "person"}
                                     {:field "audit" :kind :capability :capability "audit"}]
                    :external-creation-allowed true :event-read-allowed true}
                   {:name "Pinged" :schema {"type" "object" "properties" {"n" {"type" "integer"}}}
                    :event-read-allowed true}
                   (let [reference {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                                                  "size" {"type" "integer"} "media_type" {"type" "string"}}}]
                     {:name "Filed" :schema {"type" "object" "properties" {"team" {"type" "string"} "doc" reference
                                                                           "hidden" reference}}
                      :tag-mappings [{:key "team" :field "team"}] :owner-tag-key "team"
                      :blob-fields [{:field "doc"} {:field "hidden"}]
                      :private-fields [{:field "hidden" :kind :capability :capability "audit"}]
                      :direct-creation-allowed true :event-read-allowed true})]
     :command-types [{:name "Note" :schema schema :tag-mappings tags :sensitive-fields sensitive
                      :consistency-query [(skilj/nothing)]
                      :decide (fn [p _ _] (skilj/accept (skilj/event "Noted" p)))}
                     {:name "Ping" :schema {"type" "object" "properties" {"n" {"type" "integer"}}}
                      :consistency-query [(skilj/nothing)]
                      :decide (fn [p _ _] (skilj/accept (skilj/event "Pinged" p)))}]
     :projections [{:name "Teams" :sync true :consumes #{"Noted"} :initial {:notes 0}
                    :schema {"type" "object" "properties" {"notes" {"type" "integer"}}}
                    :keys (fn [e] [(-> e :payload :team)]) :owner-tag-key "team"
                    :project (fn [s _] (update s :notes inc))}
                   {:name "Audited" :sync true :consumes #{"Noted"} :initial {:notes 0}
                    :schema {"type" "object" "properties" {"notes" {"type" "integer"}}}
                    :keys (fn [_] [""]) :requires-capability "audit"
                    :project (fn [s _] (update s :notes inc))}
                   {:name "Contacts" :sync true :consumes #{"Noted"} :initial {:email ""} :subject-key "person"
                    :schema {"type" "object" "properties" {"email" {"type" "string"}}}
                    :keys (fn [e] [(-> e :payload :person)])
                    :project (fn [s e] (assoc s :email (-> e :payload :email)))}]}))

(defn- role!
  "A Role with external subject `sub`, granted in records as `grant` says:
  `{:level \"ADMIN\" :sensitive? .. :scope .. :capability ..}`. Its id."
  [h sub {:keys [level sensitive? scope capability] :or {level "ADMIN"}}]
  (let [id (get-in (gql h "super" (str "mutation { createRole(name: \"" sub "\", superadmin: false, externalSubject: \""
                                       sub "\") { id } }"))
                   ["data" "createRole" "id"])]
    (when level
      (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"records\", level: "
                          level ", canReadSensitive: " (boolean sensitive?) (when scope (str ", scope: \"" scope "\""))
                          ") { level } }")))
    (when capability
      (gql h "super" (str "mutation { grantCapability(roleId: \"" id "\", boundedContext: \"records\", capability: \""
                          capability "\") { capabilities } }")))
    id))

(defn- refused [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo e
         (select-keys (ex-data e) [:skilj/error :skilj/code]))))

(defn- note! [app person team & [more]]
  (is (= :accepted (:outcome (skilj/submit! app "records" "Note" (merge {:person person :team team :email (str person "@example.com")
                                                                          :memo (str "for " person) :audit (str "audit " person)}
                                                                         more))))))

(defn- start-records [opts]
  (merge {:contexts {"wallet" wallet/context "records" records} :key-provider (skilj.encryption/in-memory-provider)}
         opts))

(deftest events-as-a-role
  (with-app [app h (start-records {})]
    (let [ids {:auditor (role! h "auditor" {:sensitive? true :capability "audit"})
               :p1 (role! h "p1" {})
               :red (role! h "red" {:scope "red"})
               :reader (role! h "reader" {:level "READ" :sensitive? true})
               :outsider (role! h "outsider" {:level nil})}
          as (fn [sub] {:external-subject sub})
          payloads (fn [sub & [opts]] (mapv :payload (skilj/query-events app (as sub) "records" (merge {:event-types ["Noted"]} opts))))
          graphql (fn [sub] (mapv #(get % "payload")
                                  (get-in (gql h sub "{ queryEvents(boundedContext: \"records\", eventTypes: [\"Noted\"]) { payload } }")
                                          ["data" "queryEvents"])))]
      (note! app "p1" "red")
      (note! app "p2" "blue")
      (let [[e1 e2] (skilj/events app "records")
            stored1 (get-in e1 [:payload :email])
            stored2 (get-in e2 [:payload :email])]
        (is (not= "p1@example.com" stored1) "stored encrypted")
        (testing "rendered for the grant, as GraphQL renders it"
          (is (= [{:person "p1" :team "red" :email "p1@example.com" :memo nil :audit "audit p1"}
                  {:person "p2" :team "blue" :email "p2@example.com" :memo nil :audit "audit p2"}]
                 (payloads "auditor"))
              "sensitive fields and the capability's private field; not a memo addressed to someone else")
          (is (= [{:person "p1" :team "red" :email "p1@example.com" :memo "for p1" :audit nil}
                  {:person "p2" :team "blue" :email stored2 :memo nil :audit nil}]
                 (payloads "p1"))
              "the subject reads its own email and the memo addressed to it")
          (is (= [{:person "p1" :team "red" :email stored1 :memo nil :audit nil}] (payloads "red"))
              "a scoped grant reads only its owner's events")
          (doseq [sub ["auditor" "p1" "red"]]
            (is (= (graphql sub) (mapv :payload-json (skilj/query-events app (as sub) "records" {:event-types ["Noted"]})))
                sub)))
        (testing "an event as `events` gives it, with its blobs"
          (let [[e] (skilj/query-events app (as "red") "records")]
            (is (= (dissoc e1 :payload :payload-json) (dissoc e :payload :payload-json :blobs)))
            (is (= [] (:blobs e)))))
        (testing "each way of naming the caller"
          (is (= (payloads "auditor")
                 (mapv :payload (skilj/query-events app {:role-id (:auditor ids)} "records" {:event-types ["Noted"]}))
                 (mapv :payload (skilj/query-events app {:jwt (gt/jwt "auditor")} "records" {:event-types ["Noted"]})))))
        (testing "the read's options"
          (is (= [{:person "p2"}] (map #(select-keys % [:person]) (payloads "auditor" {:tags [{:key "person" :value "p2"}]}))))
          (is (= [] (payloads "auditor" {:tags []})))
          (is (= ["p2"] (map :person (payloads "auditor" {:after (:sequence e1)}))))
          (is (= ["p1"] (map :person (payloads "auditor" {:up-to (:sequence e1)}))))
          (is (= 2 (skilj/count-events app (as "auditor") "records" {:event-types ["Noted"]})))
          (is (= 1 (skilj/count-events app (as "red") "records")))
          (is (= 1 (count (skilj/query-events app (as "auditor") "records" {:tags [{:key "person" :value "p1"}]})))))
        (testing "refused as GraphQL refuses it"
          (is (= {:skilj/error :grant-not-active :skilj/code "grant_not_active"}
                 (refused #(skilj/query-events app (as "reader") "records")))
              "QueryEvents needs an admin grant")
          (is (= {:skilj/error :grant-not-active :skilj/code "grant_not_active"}
                 (refused #(skilj/count-events app (as "outsider") "records"))))
          (is (= {:skilj/error :unknown-event-type :skilj/code "EventType_not_found"}
                 (refused #(skilj/query-events app (as "auditor") "records" {:event-types ["Nope"]}))))
          (is (= {:skilj/error :too-many-tags :skilj/code "too_many_tags"}
                 (refused #(skilj/query-events app (as "auditor") "records"
                                               {:tags (vec (for [i (range 33)] {:key "person" :value (str i)}))}))))
          (is (= {:skilj/error :unrecognised-subject :skilj/code "unrecognised_subject"}
                 (refused #(skilj/query-events app (as "nobody") "records"))))
          (is (= :invalid-request (:skilj/error (refused #(skilj/query-events app {:name "auditor"} "records"))))))
        (testing "a revoked grant or Role is refused at once"
          (gql h "super" (str "mutation { revokeRoleAccessMapping(roleId: \"" (:red ids) "\", boundedContext: \"records\") { status } }"))
          (is (= :grant-not-active (:skilj/error (refused #(skilj/query-events app (as "red") "records")))))
          (gql h "super" (str "mutation { revokeRole(roleId: \"" (:p1 ids) "\") { status } }"))
          (is (= :unrecognised-subject (:skilj/error (refused #(skilj/query-events app (as "p1") "records")))))
          (is (= :unrecognised-subject (:skilj/error (refused #(skilj/query-events app {:role-id (:p1 ids)} "records"))))))))))

(deftest projections-as-a-role
  (with-app [app h (start-records {})]
    (role! h "auditor" {:sensitive? true :capability "audit"})
    (role! h "red" {:scope "red"})
    (role! h "reader" {:level "READ"})
    (role! h "p1" {:level "READ"})
    (note! app "p1" "red")
    (note! app "p2" "blue")
    (note! app "p3" "red")
    (let [as (fn [sub] {:external-subject sub})
          stored (get-in (skilj/projection app "records" "Contacts" "p1") [:state :email])]
      (testing "an instance, at any level"
        (is (= {:state {:notes 2} :as-of-sequence 2} (skilj/query-projection app (as "reader") "records" "Teams" "red")))
        (is (= {:state {:notes 0} :as-of-sequence nil} (skilj/query-projection app (as "reader") "records" "Teams" "green"))
            "the initial state, where nothing was folded"))
      (testing "a scoped grant reads its owner's instances only"
        (is (= {:notes 2} (:state (skilj/query-projection app (as "red") "records" "Teams" "red"))))
        (is (= {:skilj/error :grant-scope-mismatch :skilj/code "grant_scope_mismatch"}
               (refused #(skilj/query-projection app (as "red") "records" "Teams" "blue")))))
      (testing "a required capability hides the projection from a grant without it"
        (is (= {:state {:notes 3} :as-of-sequence 2} (skilj/query-projection app (as "auditor") "records" "Audited")))
        (is (= {:skilj/error :unknown-projection :skilj/code "Projection_not_found"}
               (refused #(skilj/query-projection app (as "reader") "records" "Audited")))))
      (testing "a subject key's state, decrypted for the subject and a grant that can read sensitive fields"
        (is (not= "p1@example.com" stored))
        (is (= {:email "p1@example.com"} (:state (skilj/query-projection app (as "p1") "records" "Contacts" "p1"))))
        (is (= {:email "p1@example.com"} (:state (skilj/query-projection app (as "auditor") "records" "Contacts" "p1"))))
        (is (= {:email stored} (:state (skilj/query-projection app (as "reader") "records" "Contacts" "p1")))))
      (testing "the same answers as GraphQL's projection"
        (is (= {"notes" 2}
               (get-in (gql h "red" "{ projection(boundedContext: \"records\", name: \"Teams\", key: \"red\") { ... on records_Teams { notes } } }")
                       ["data" "projection"])))
        (is (= "grant_scope_mismatch"
               (get-in (gql h "red" "{ projection(boundedContext: \"records\", name: \"Teams\", key: \"blue\") { ... on records_Teams { notes } } }")
                       ["errors" 0 "extensions" "code"]))))
      (testing "waiting for a sequence"
        (is (= {:notes 2} (:state (skilj/query-projection app (as "reader") "records" "Teams" "red" {:wait-for-sequence 2}))))
        (is (= {:skilj/error :wait-for-sequence-not-committed :skilj/code "wait_for_sequence_not_committed"}
               (refused #(skilj/query-projection app (as "reader") "records" "Teams" "red" {:wait-for-sequence 99})))))
      (testing "refusals"
        (is (= :unknown-projection (:skilj/error (refused #(skilj/query-projection app (as "reader") "records" "Nope")))))
        (is (= :grant-not-active (:skilj/error (refused #(skilj/query-projection app (as "reader") "wallet" "Balance")))))))))

(defn- eventually [f]
  (loop [n 0] (or (f) (when (< n 100) (Thread/sleep 50) (recur (inc n))))))

(deftest subscriptions-as-a-role
  (with-app [app h (start-records {:background? true :poll-interval-ms 50})]
    (let [red (role! h "red" {:level "READ" :scope "red"})]
      (role! h "auditor" {:sensitive? true :capability "audit"})
      (note! app "p1" "red")
      (let [seen (atom []) ended (promise) filtered (atom []) all (atom [])
            stop (skilj/subscribe! app "records" #(swap! seen conj %)
                                   {:as {:external-subject "red"} :from :beginning :on-end #(deliver ended %)})
            stop-filtered (skilj/subscribe! app "records" #(swap! filtered conj (get-in % [:payload :person]))
                                            {:as {:external-subject "auditor"} :from :beginning :event-type "Noted"
                                             :filters [{:field "amount" :operator :greater-than :value 5}]})
            stop-all (skilj/subscribe! app "records" #(swap! all conj (:event-type %))
                                       {:as {:external-subject "auditor"} :from :beginning :event-types ["Pinged"]})]
        (try
          (note! app "p2" "blue")
          (note! app "p3" "red" {:amount 9})
          (skilj/submit! app "records" "Ping" {:n 1})
          (is (eventually #(= 3 (count @seen))))
          (testing "the grant's owner's events, and those of a type without an owner, rendered for the grant"
            (is (= [["Noted" "p1" nil] ["Noted" "p3" nil] ["Pinged" nil nil]]
                   (map (juxt :event-type (comp :person :payload) (comp :memo :payload)) @seen)))
            (is (not= "p1@example.com" (get-in (first @seen) [:payload :email]))))
          (testing "one event type, through filters; and types narrowing allEvents"
            (is (eventually #(= ["p3"] @filtered)))
            (is (eventually #(= ["Pinged"] @all))))
          (testing "a revoked grant ends the subscription"
            (gql h "super" (str "mutation { revokeRoleAccessMapping(roleId: \"" red "\", boundedContext: \"records\") { status } }"))
            (let [e (deref ended 5000 nil)]
              (is (= :grant-not-active (:skilj/error (ex-data e)))))
            (note! app "p4" "red")
            (Thread/sleep 300)
            (is (= 3 (count @seen))))
          (finally (stop) (stop-filtered) (stop-all))))
      (testing "a JWT caller's subscription ends once the JWT has expired"
        ;; skilj allows 60 seconds of leeway: this one is valid for two more.
        (let [ended (promise) seen (atom 0)
              jwt (gt/jwt "auditor" nil (- (quot (System/currentTimeMillis) 1000) 58))
              stop (skilj/subscribe! app "records" (fn [_] (swap! seen inc))
                                     {:as {:jwt jwt} :from :beginning :on-end #(deliver ended %)})]
          (try
            (is (eventually #(pos? @seen)) "read while the JWT is valid")
            (let [e (deref ended 8000 nil)]
              (is (= {:skilj/error :jwt-verification-failed :skilj/code "jwt_verification_failed"}
                     (select-keys (ex-data e) [:skilj/error :skilj/code])))
              (is (= :jwt-verification-failed
                     (:skilj/error (refused #(skilj/query-events app {:jwt jwt} "records"))))
                  "as a read with it is refused"))
            (finally (stop)))))
      (testing "refused when subscribed, as GraphQL refuses it"
        (is (= {:skilj/error :grant-not-active :skilj/code "grant_not_active"}
               (refused #(skilj/subscribe! app "records" identity {:as {:external-subject "red"}}))))
        (is (= :unknown-event-type
               (:skilj/error (refused #(skilj/subscribe! app "records" identity {:as {:external-subject "auditor"}
                                                                                 :event-types ["Nope"]})))))
        (is (= {:skilj/error :from-sequence-not-committed :skilj/code "from_sequence_not_committed"}
               (refused #(skilj/subscribe! app "records" identity {:as {:external-subject "auditor"} :from 999}))))
        (is (= :invalid-filter
               (:skilj/error (refused #(skilj/subscribe! app "records" identity
                                                         {:as {:external-subject "auditor"} :event-type "Noted"
                                                          :filters [{:field "amount" :operator :near :value "1"}]})))))
        (is (= :invalid-request
               (:skilj/error (refused #(skilj/subscribe! app "records" identity
                                                         {:as {:external-subject "auditor"}
                                                          :filters [{:field "amount" :operator :greater-than :value 5}]}))))
            "allEvents takes no filters")))))

(deftest events-with-a-read-token
  (with-app [app h (start-records {})]
    (note! app "p1" "red")
    (note! app "p2" "blue")
    (let [token (skilj/create-event-read-token! app "records" "Noted")
          scoped (skilj/create-event-read-token! app "records" "Noted" {:scope "red"})
          rest-payloads (fn [t] (mapv #(get % "payload")
                                      (get (json/read-str (:body (h {:method "GET" :path "/v1/events" :query ""
                                                                     :headers {"authorization" (str "Bearer " (:credential t))}})))
                                           "events")))
          [e1] (skilj/events app "records")
          stored1 (get-in e1 [:payload :email])]
      (testing "sensitive fields as stored, private fields null, as REST answers"
        (let [{:keys [events next-cursor epoch event-type]} (skilj/fetch-events app (:credential token))]
          (is (= "Noted" event-type))
          (is (string? epoch))
          (is (= [{:person "p1" :team "red" :email stored1 :memo nil :audit nil}] (take 1 (map :payload events))))
          (is (= (rest-payloads token) (map (comp json/read-str :payload-json) events)))
          (is (= [] (:events (skilj/fetch-events app (:credential token) {:after next-cursor}))))))
      (testing "a scoped token reads its owner's events"
        (is (= ["p1"] (map (comp :person :payload) (:events (skilj/fetch-events app (:credential scoped)))))))
      (testing "filters"
        (is (= ["p2"] (map (comp :person :payload)
                           (:events (skilj/fetch-events app (:credential token)
                                                        {:filters [{:field "person" :operator "equals" :value "p2"}]}))))))
      (testing "consuming, acknowledging and searching tags"
        (is (= ["p1" "p2"] (map (comp :person :payload)
                                (:events (skilj/consume-events app (:credential token) {:mode :manual-ack})))))
        (is (nil? (skilj/acknowledge-events! app (:credential token) (:sequence e1))))
        (is (= {:skilj/error :acknowledgement-regresses :skilj/code "acknowledgement_regresses"}
               (refused #(skilj/acknowledge-events! app (:credential token) -1))))
        (is (= [{:key "person" :value "p1"} {:key "person" :value "p2"}]
               (skilj/search-used-tags app (:credential token) "person")))
        (is (= [{:key "team" :value "red"}] (skilj/search-used-tags app (:credential scoped) "team"))))
      (testing "an external event's source content stays redacted"
        (let [t (skilj/create-external-event-token! app "records" "Noted")
              _ (skilj/submit-external-event! app (:credential t) {:payload {:person "p9" :team "red" :email "p9@example.com"}
                                                                   :source-content "{\"email\":\"p9@example.com\"}"})
              e (last (:events (skilj/fetch-events app (:credential token))))]
          (is (= "[redacted]" (get-in e [:origin :source-content])))))
      (testing "refusals"
        (let [command (skilj/create-command-token! app "records" "Note")]
          (is (= :wrong-token-kind (:skilj/error (refused #(skilj/fetch-events app (:credential command)))))))
        (is (= :invalid-credential (:skilj/error (refused #(skilj/fetch-events app "nope.nope")))))
        (is (= {:skilj/error :event-read-not-allowed :skilj/code "event_read_not_allowed"}
               (refused #(skilj/fetch-events app (:credential (skilj/create-event-read-token! app "wallet" "Deposited"))))))
        (is (= :invalid-request (:skilj/error (refused #(skilj/fetch-events app (:credential token) {:after "x@y"})))))
        (skilj/revoke-token! app (:id token))
        (is (= :token-not-active (:skilj/error (refused #(skilj/fetch-events app (:credential token))))))))))

(deftest blobs-as-a-caller
  (with-app [app h (start-records {})]
    (role! h "auditor" {:capability "audit"})
    (role! h "plain" {})
    (role! h "red" {:scope "red"})
    (role! h "outsider" {:level nil})
    (let [doc (skilj/upload-blob! app "records" "text/plain" "the doc")
          hidden (skilj/upload-blob! app "records" "text/plain" "the hidden")
          _ (skilj/create-direct-event! app (:credential (skilj/create-direct-creation-token! app "records" "Filed"))
                                        {:payload {:team "blue" :doc doc :hidden hidden}})
          read-token (skilj/create-event-read-token! app "records" "Filed")
          other-token (skilj/create-event-read-token! app "records" "Noted")
          id #(get % "$blob")
          read (fn [opts ref] (when-let [{:keys [stream]} (skilj/read-blob app "records" (id ref) opts)]
                                (with-open [in stream] (slurp in))))
          as (fn [sub] {:as {:external-subject sub}})
          rest-status (fn [auth ref] (:status (h {:method "GET" :path (str "/v1/blobs/records/" (id ref)) :query ""
                                                  :headers {"authorization" (str "Bearer " auth)}})))]
      (testing "decided as the REST route decides it"
        (is (= ["the doc" "the hidden"] (map #(read (as "auditor") %) [doc hidden])))
        (is (= ["the doc" nil] (map #(read (as "plain") %) [doc hidden])) "a private field the grant doesn't see")
        (is (= [nil nil] (map #(read (as "red") %) [doc hidden])) "another owner's event")
        (is (= [nil nil] (map #(read (as "outsider") %) [doc hidden])) "no grant")
        (is (= ["the doc" nil] (map #(read {:credential (:credential read-token)} %) [doc hidden])))
        (is (= [nil nil] (map #(read {:credential (:credential other-token)} %) [doc hidden])) "another type's token")
        (doseq [[label opts auth] [["auditor" (as "auditor") (gt/jwt "auditor")]
                                   ["plain" (as "plain") (gt/jwt "plain")]
                                   ["red" (as "red") (gt/jwt "red")]
                                   ["outsider" (as "outsider") (gt/jwt "outsider")]
                                   ["a read token" {:credential (:credential read-token)} (:credential read-token)]
                                   ["another type's token" {:credential (:credential other-token)} (:credential other-token)]]
                ref [doc hidden]]
          (is (= (rest-status auth ref) (if (read opts ref) 200 404)) [label (id ref)])))
      (testing "the blobs a caller's events show"
        (is (= [["doc" "hidden"]] (map #(mapv :field (:blobs %))
                                       (skilj/query-events app {:external-subject "auditor"} "records" {:event-types ["Filed"]}))))
        (is (= [["doc"]] (map #(mapv :field (:blobs %))
                              (skilj/query-events app {:external-subject "plain"} "records" {:event-types ["Filed"]})))))
      (testing "refusals"
        (is (nil? (read (as "auditor") {"$blob" "nope"})))
        (is (nil? (skilj/read-blob app "nowhere" (id doc) (as "auditor"))))
        (is (= :unrecognised-subject (:skilj/error (refused #(skilj/read-blob app "nowhere" (id doc) (as "nobody")))))
            "the caller is resolved before the bounded context, as the route resolves it")
        (is (= 401 (:status (h {:method "GET" :path (str "/v1/blobs/nowhere/" (id doc)) :query ""
                                :headers {"authorization" (str "Bearer " (gt/jwt "nobody"))}}))))
        (is (= :unrecognised-subject (:skilj/error (refused #(read (as "nobody") doc)))))
        (is (= :wrong-token-kind
               (:skilj/error (refused #(read {:credential (:credential (skilj/create-command-token! app "records" "Note"))} doc)))))
        (is (= :invalid-credential (:skilj/error (refused #(read {:credential "nope.nope"} doc)))))
        (is (= :invalid-request (:skilj/error (refused #(read {} doc)))))
        (skilj/revoke-token! app (:id read-token))
        (is (nil? (read {:credential (:credential read-token)} doc)) "a revoked token, as REST answers it")))))
