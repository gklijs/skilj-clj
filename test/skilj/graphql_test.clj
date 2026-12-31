(ns skilj.graphql-test
  "The GraphQL surface end to end, against a real Postgres (see
  skilj.integration-test): an identity provider whose JWKS this namespace
  serves, callers signed with its key, and the mutations and queries whose
  effects can be checked in the database. Conformance with skilj (Rust),
  answer by answer, is scripts/graphql-conformance.sh."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [org.httpkit.server :as hk]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.graphql :as graphql]
            [skilj.graphql.federation]
            [skilj.graphql.ws :as gql-ws]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.registry :as registry]
            [skilj.rest.body :as body]
            [interop.graphql-ws :as ws]
            [wallet.core :as wallet])
  (:import (com.sun.net.httpserver HttpHandler HttpServer)
           (java.net InetSocketAddress)
           (java.security KeyPairGenerator Signature)
           (java.security.interfaces ECPublicKey RSAPublicKey)
           (java.security.spec ECGenParameterSpec)
           (java.util Base64)))

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn fresh-database [f]
  (if-not admin-url
    (println "SKILJ_TEST_DATABASE_URL not set; skipping GraphQL tests")
    (let [name (str "skilj_clj_gql_" (subs (ids/token-id) 0 12))
          {:keys [jdbc-url username password] :as spec} (db/parse-url admin-url)
          admin (jdbc/get-datasource {:jdbcUrl jdbc-url :user username :password password})
          [base query] (str/split jdbc-url #"\?" 2)]
      (jdbc/execute! admin [(str "CREATE DATABASE " name)])
      (try
        (binding [*url* (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) name
                                                   (when query (str "?" query))))]
          (f))
        (finally
          (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")]))))))

(use-fixtures :each fresh-database)

;; --- an identity provider -------------------------------------------------------------

(def ^:private key-pair (delay (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA") (.initialize 2048)))))

(defn- b64 [^bytes b] (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) b))

(defn- unsigned-bytes [^BigInteger i]
  (let [b (.toByteArray i)] (if (zero? (aget b 0)) (java.util.Arrays/copyOfRange b 1 (alength b)) b)))

(defn serve-jwks []
  (let [^RSAPublicKey pub (.getPublic @key-pair)
        body (json/write-str {"keys" [{"kty" "RSA" "alg" "RS256" "use" "sig" "kid" "k1"
                                       "n" (b64 (unsigned-bytes (.getModulus pub)))
                                       "e" (b64 (unsigned-bytes (.getPublicExponent pub)))}]})
        server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
    (.createContext server "/jwks.json"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [b (.getBytes body "UTF-8")]
                          (.sendResponseHeaders ex 200 (alength b))
                          (with-open [o (.getResponseBody ex)] (.write o b))))))
    (.start server)
    {:url (str "http://127.0.0.1:" (.getPort (.getAddress server)) "/jwks.json") :stop #(.stop server 0)}))

(defn jwt
  "A JWT for `sub`, signed by the test identity provider, valid for an hour
  or until `exp` (epoch seconds)."
  [sub & [audience exp]]
  (let [input (str (b64 (.getBytes (json/write-str {"typ" "JWT" "alg" "RS256" "kid" "k1"}) "UTF-8")) "."
                   (b64 (.getBytes (json/write-str {"aud" (or audience "skilj") "iss" "test-issuer" "sub" sub
                                                    "exp" (or exp (+ 3600 (quot (System/currentTimeMillis) 1000)))})
                                   "UTF-8")))
        sig (doto (Signature/getInstance "SHA256withRSA") (.initSign (.getPrivate @key-pair))
              (.update (.getBytes input "UTF-8")))]
    (str input "." (b64 (.sign sig)))))

(defn gql
  "Posts a GraphQL request as the caller `sub` (nil for anonymous); the
  decoded answer."
  [handler sub query & [variables]]
  (-> (handler {:method "POST" :path "/graphql"
                :headers (cond-> {"content-type" "application/json"}
                           sub (assoc "authorization" (str "Bearer " (jwt sub))))
                :body (json/write-str (cond-> {"query" query} variables (assoc "variables" variables)))})
      :body json/read-str))

(defmacro with-app
  "Starts an engine with the wallet context and the identity provider (and
  `opts`), a superadmin (subject \"super\") claimed and an admin of wallet
  (\"admin\")."
  [[app handler & [opts]] & body]
  `(when *url*
     (let [jwks# (serve-jwks)
           ~app (skilj/start! (merge {:database-url *url* :contexts {"wallet" wallet/context} :background? false
                                      :identity-provider {:jwks-url (:url jwks#) :issuer "test-issuer" :audiences ["skilj"]}}
                                     ~opts))
           ~handler (skilj/rest-handler ~app)]
       (try
         (let [secret# @(:bootstrap ~app)
               claimed# (gql ~handler nil (str "mutation { createSuperadmin(bootstrapSecret: \"" secret#
                                               "\", name: \"Super\", externalSubject: \"super\") { id } }"))
               admin# (get-in (gql ~handler "super" "mutation { createRole(name: \"Admin\", superadmin: false, externalSubject: \"admin\") { id } }")
                              ["data" "createRole" "id"])]
           (is (get-in claimed# ["data" "createSuperadmin" "id"]))
           (gql ~handler "super" (str "mutation { grantRoleAccessMapping(roleId: \"" admin# "\", boundedContext: \"wallet\","
                                      " level: ADMIN, canReadSensitive: false) { level } }"))
           ~@body)
         (finally
           (skilj/stop! ~app)
           ((:stop jwks#)))))))

(defn- q [app sql & params] (db/query (:ds app) (into [sql] params)))

(deftest registers-types-through-graphql
  (with-app [app h]
    (let [schema (json/write-str {"type" "object" "properties" {"amount" {"type" "integer"} "who" {"type" "string"}}
                                  "required" ["amount"]})
          register (fn [s mappings]
                     (gql h "admin" (str "mutation($s: String!) { registerEventType(boundedContext: \"wallet\", name: \"Noted\","
                                         " schema: $s, tagMappings: " mappings ", sensitiveFields: [], privateFields: [],"
                                         " externalCreationAllowed: true, directCreationAllowed: false,"
                                         " systemTriggeredAllowed: false, eventReadAllowed: true) { name schemaVersion } }")
                          {"s" s}))]
      (is (= {"name" "Noted" "schemaVersion" 1} (get-in (register schema "[{key: \"who\", field: \"who\"}]")
                                                         ["data" "registerEventType"])))
      (is (= 1 (get-in (register schema "[{key: \"who\", field: \"who\"}]") ["data" "registerEventType" "schemaVersion"])))
      (let [evolved (json/write-str {"type" "object" "properties" {"amount" {"type" "integer"} "who" {"type" "string"}
                                                                   "note" {"type" "string"}}
                                     "required" ["amount"]})]
        (is (= 2 (get-in (register evolved "[{key: \"who\", field: \"who\"}]") ["data" "registerEventType" "schemaVersion"])))
        (is (= "tag_mapping_key_dropped" (get-in (register evolved "[]") ["errors" 0 "extensions" "code"]))))
      (is (= "invalid_schema" (get-in (register "{\"type\": 5}" "[]") ["errors" 0 "extensions" "code"])))
      (let [[row] (q app "SELECT schema_version, tag_mappings::text AS m, registered_by_version FROM bc_wallet.event_types WHERE name = 'Noted'")]
        (is (= 2 (:schema_version row)))
        (is (= [{"key" "who" "field" "who"}] (json/read-str (:m row))))
        (is (nil? (:registered_by_version row)))))))

(deftest payload-limits
  (with-app [app h]
    (is (= {"maxPayloadBytes" 40 "warnPayloadBytes" 65536 "maxPayloadBytesOverride" 40 "warnPayloadBytesOverride" nil}
           (get-in (gql h "super" "mutation { setPayloadLimits(boundedContext: \"wallet\", maxPayloadBytes: 40) { maxPayloadBytes warnPayloadBytes maxPayloadBytesOverride warnPayloadBytesOverride } }")
                   ["data" "setPayloadLimits"])))
    (is (= :accepted (:outcome (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1}))))
    (let [e (try (skilj/submit! app "wallet" "Deposit" {:wallet_id "a-much-longer-wallet-identifier" :amount 1}) nil
                 (catch clojure.lang.ExceptionInfo e e))]
      (is (= :payload-too-large (:skilj/error (ex-data e))))
      (is (= "this command payload is 58 bytes; this bounded context stores at most 40 bytes per payload" (.getMessage e))))
    (is (= 1 (count (q app "SELECT 1 FROM bc_wallet.commands"))) "nothing of the refused command is written")
    (gql h "super" "mutation { setPayloadLimits(boundedContext: \"wallet\") { maxPayloadBytes } }")
    (is (= :accepted (:outcome (skilj/submit! app "wallet" "Deposit" {:wallet_id "a-much-longer-wallet-identifier" :amount 1}))))))

(deftest private-field-grants-and-the-access-trail
  (with-app [app h]
    (let [reader (get-in (gql h "super" "mutation { createRole(name: \"Reader\", superadmin: false, externalSubject: \"reader\") { id } }")
                         ["data" "createRole" "id"])
          granted (get-in (gql h "admin" (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"wallet\", granteeRoleId: \""
                                              reader "\") { id status grantee { externalSubject } } }"))
                          ["data" "grantPrivateFieldAccessForEvent"])
          trail #(mapv (fn [r] [(:event_type_name r) (json/read-str (:payload r))])
                       (q app "SELECT event_type_name, payload FROM bc_admin.events WHERE event_type_name LIKE 'PrivateField%' ORDER BY sequence"))]
      (is (= "ACTIVE" (get granted "status")))
      (is (= [(get granted "id")] (mapv #(get % "id") (get-in (gql h "admin" "{ listPrivateFieldGrants(boundedContext: \"wallet\") { id } }")
                                                               ["data" "listPrivateFieldGrants"]))))
      (is (= "REVOKED" (get-in (gql h "admin" (str "mutation { revokePrivateFieldAccess(boundedContext: \"wallet\", grantId: \""
                                                   (get granted "id") "\") { status } }"))
                               ["data" "revokePrivateFieldAccess" "status"])))
      (is (= "private_field_grant_not_active"
             (get-in (gql h "admin" (str "mutation { revokePrivateFieldAccess(boundedContext: \"wallet\", grantId: \""
                                         (get granted "id") "\") { status } }"))
                     ["errors" 0 "extensions" "code"])))
      (let [[[t1 p1] [t2 p2]] (trail)]
        (is (= "PrivateFieldAccessGranted" t1))
        (is (= {"grant_id" (get granted "id") "event_sequence" nil "command_id" nil "field" nil "role_id" reader
                "bounded_context" "wallet"}
               (dissoc p1 "actor_role_id")))
        (is (= "PrivateFieldAccessRevoked" t2))
        (is (= (get granted "id") (get p2 "grant_id")))))))

(deftest fetches-commands
  (with-app [app h]
    (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 10})
    (skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 3})
    (let [fetch #(get-in (gql h "admin" (str "{ fetchCommands(boundedContext: \"wallet\", commandTypes: " % ") { id payload } }"))
                         ["data" "fetchCommands"])
          all (fetch "[]")]
      (is (= ["{\"amount\":10,\"wallet_id\":\"w1\"}" "{\"amount\":3,\"wallet_id\":\"w1\"}"] (mapv #(get % "payload") all)))
      (is (= 1 (count (fetch "[\"Withdraw\"]"))))
      (is (= [(second all)]
             (get-in (gql h "admin" (str "{ fetchCommands(boundedContext: \"wallet\", commandTypes: [], afterCommandId: \""
                                         (get (first all) "id") "\") { id payload } }"))
                     ["data" "fetchCommands"])))
      (is (= "not a valid RFC3339 timestamp: failed to parse four digit integer as year: invalid digit, expected 0-9 but got y"
             (get-in (gql h "admin" "{ fetchCommands(boundedContext: \"wallet\", commandTypes: [], after: \"yesterday\") { id } }")
                     ["errors" 0 "message"]))))))

(deftest deletes-an-archived-bounded-context
  (with-app [app h]
    (let [super-id (:id (first (q app "SELECT id FROM roles WHERE external_subject = 'super'")))]
      (gql h "super" "mutation { addBoundedContext(name: \"scratch\") { name } }")
      (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" super-id "\", boundedContext: \"scratch\","
                          " level: ADMIN, canReadSensitive: false) { level } }"))
      (is (= "bounded_context_not_archived"
             (get-in (gql h "super" "mutation { deleteBoundedContext(name: \"scratch\") { name } }") ["errors" 0 "extensions" "code"])))
      (gql h "super" "mutation { archiveBoundedContext(name: \"scratch\") { name } }")
      (is (= "scratch" (get-in (gql h "super" "mutation { deleteBoundedContext(name: \"scratch\") { name } }")
                               ["data" "deleteBoundedContext" "name"])))
      (is (empty? (q app "SELECT 1 FROM bounded_contexts WHERE name = 'scratch'")))
      (is (empty? (q app "SELECT 1 FROM pg_namespace WHERE nspname = 'bc_scratch'")))
      (is (= [{"reason" "bounded_context_deleted"}]
             (mapv #(select-keys (json/read-str (:payload %)) ["reason"])
                   (q app "SELECT payload FROM bc_admin.events WHERE event_type_name = 'AccessRevoked'")))))))

(deftest command-approval
  (with-app [app h]
    (db/execute! (:ds app) ["INSERT INTO bc_wallet.command_approval_policies (command_type_name, approver_role,
                             deadline_seconds, allow_self_approval) VALUES ('Deposit', 'Super', 3600, false)"])
    (let [proposed (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 10})
          id (:proposal-id proposed)
          super-id (:id (first (q app "SELECT id FROM roles WHERE external_subject = 'super'")))]
      (is (= :pending-approval (:outcome proposed)))
      (is (empty? (q app "SELECT 1 FROM bc_wallet.events")) "nothing is decided before approval")
      (testing "the same key finds the same proposal"
        (let [a (skilj/submit! app "wallet" "Deposit" {:wallet_id "w2" :amount 1} {:idempotency-key "k"})
              b (skilj/submit! app "wallet" "Deposit" {:wallet_id "w2" :amount 1} {:idempotency-key "k"})]
          (is (= (:proposal-id a) (:proposal-id b)))))
      (is (= "insufficient_approval_role"
             (get-in (gql h "admin" (str "mutation { approveCommand(boundedContext: \"wallet\", proposalId: \"" id "\") { accepted } }"))
                     ["errors" 0 "extensions" "code"])))
      (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" super-id "\", boundedContext: \"wallet\","
                          " level: ADMIN, canReadSensitive: false) { level } }"))
      (let [approved (get-in (gql h "super" (str "mutation { approveCommand(boundedContext: \"wallet\", proposalId: \"" id
                                                 "\") { accepted triggeredEventSequences proposal { status commandId } } }"))
                             ["data" "approveCommand"])]
        (is (= true (get approved "accepted")))
        (is (= [0] (get approved "triggeredEventSequences")))
        (is (= "APPROVED" (get-in approved ["proposal" "status"])))
        (is (= (get-in approved ["proposal" "commandId"])
               (:external_id (first (q app "SELECT external_id FROM bc_wallet.commands"))))))
      (is (= {:balance 10} (:state (skilj/projection app "wallet" "Balance" "w1"))))
      (testing "over REST, a trigger becomes a proposal too"
        (let [t (skilj/create-command-token! app "wallet" "Deposit")
              r ((skilj/rest-handler app) {:method "POST" :path "/v1/commands/trigger"
                                           :headers {"authorization" (str "Bearer " (:credential t))
                                                     "content-type" "application/json"}
                                           :body "{\"payload\":{\"wallet_id\":\"w3\",\"amount\":2}}"})]
          (is (= 200 (:status r)))
          (is (= {"accepted" false "deduplicated" false "pendingApproval" true}
                 (dissoc (json/read-str (:body r)) "proposalId")))))
      (testing "a deadline stored before skilj bounded it is refused, not stamped"
        (db/execute! (:ds app) ["ALTER TABLE bc_wallet.command_approval_policies
                                 DROP CONSTRAINT command_approval_policies_deadline_seconds_check"])
        (db/execute! (:ds app) ["UPDATE bc_wallet.command_approval_policies SET deadline_seconds = 9000000000000000"])
        (is (= :invalid-approval-policy
               (try (skilj/submit! app "wallet" "Deposit" {:wallet_id "w4" :amount 1}) nil
                    (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e))))))
        (is (empty? (q app "SELECT 1 FROM bc_wallet.command_proposals WHERE payload LIKE '%w4%'")))))))

(deftest subscriptions-over-a-websocket
  (with-app [app h]
    (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 1})
    (let [server (skilj/start-rest-server! app {:host "127.0.0.1"})
          url (str "ws://127.0.0.1:" (:port server) "/graphql")]
      (try
        (let [t (ws/run url [[:open "graphql-transport-ws"]
                             [:send {"type" "connection_init" "payload" {"Authorization" (str "Bearer " (jwt "admin"))}}]
                             [:recv 1]
                             [:send {"type" "subscribe" "id" "e"
                                     "payload" {"query" "subscription { allEvents(boundedContext: \"wallet\", fromSequence: -1) { sequence payload } }"}}]
                             [:send {"type" "subscribe" "id" "p"
                                     "payload" {"query" "subscription { projectionUpdates(boundedContext: \"wallet\", name: \"Balance\", key: \"w1\") { ... on wallet_Balance { balance } } }"}}]
                             [:recv 2]
                             [:do #(skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 2})]
                             [:recv 2]
                             [:send {"type" "complete" "id" "e"}]
                             [:recv 1]
                             [:close]])
              by-id (group-by #(get % "id") (rest t))]
          (is (= {"type" "connection_ack"} (first t)))
          (is (= [[0 "{\"amount\":1,\"wallet_id\":\"w1\"}"] [1 "{\"amount\":2,\"wallet_id\":\"w1\"}"]]
                 (keep #(when-let [e (get-in % ["payload" "data" "allEvents"])] [(get e "sequence") (get e "payload")])
                       (get by-id "e"))))
          (is (= [1 3] (keep #(get-in % ["payload" "data" "projectionUpdates" "balance"]) (get by-id "p"))))
          (is (= {"type" "complete" "id" "e"} (last (get by-id "e")))))
        (is (= {"data" nil "errors" [{"message" "Subscriptions are not supported on this transport."}]}
               (gql h "admin" "subscription { allEvents(boundedContext: \"wallet\") { sequence } }")))
        (finally ((:stop server)))))))

(deftest request-limits
  (with-app [app h {:graphql-limits {:max-request-body-bytes 4096 :max-subscriptions-per-connection 1}}]
    (testing "a body over the limit is refused before authentication"
      (is (= {:status 413 :headers {"content-type" "text/plain; charset=utf-8"} :body "request body exceeds 4096 bytes"}
             (h {:method "POST" :path "/graphql" :headers {"authorization" "Bearer nonsense"}
                 :body (json/write-str {"query" (str "{ boundedContexts { name } } # " (apply str (repeat 4096 "x")))})}))))
    (is (= {"data" nil "errors" [{"message" "this query selects 11 expensive fields; at most 10 are allowed per request"
                                  "extensions" {"code" "query_too_expensive"}}]}
           (gql h "admin" (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": countEvents(boundedContext: \"wallet\")"))) " }"))))
    (is (= {"data" nil "errors" [{"message" "Query is nested too deep."}]}
           (gql h nil (str (str/join (repeat 25 "{ a ")) (str/join (repeat 25 " }"))))))
    (let [server (skilj/start-rest-server! app {:host "127.0.0.1"})
          url (str "ws://127.0.0.1:" (:port server) "/graphql")
          sub (fn [id] [:send {"type" "subscribe" "id" id
                               "payload" {"query" "subscription { allEvents(boundedContext: \"wallet\") { sequence } }"}}])]
      (try
        (let [t (ws/run url [[:open "graphql-transport-ws"]
                             [:send {"type" "connection_init" "payload" {"Authorization" (str "Bearer " (jwt "admin"))}}]
                             [:recv 1]
                             [:send {"type" "subscribe" "id" "deep"
                                     "payload" {"query" (str "subscription { allEvents(boundedContext: \"wallet\") "
                                                             (str/join (repeat 24 "{ a ")) (str/join (repeat 24 " }")) " }")}}]
                             [:recv 2]
                             (sub "one")
                             (sub "two")
                             [:recv 2]
                             [:close]])]
          (is (= [{"type" "next" "id" "deep" "payload" {"data" nil "errors" [{"message" "Query is nested too deep."}]}}
                  {"type" "complete" "id" "deep"}]
                 (take 2 (rest t))))
          (is (= "too_many_subscriptions"
                 (some #(when (= "two" (get % "id")) (get-in % ["payload" "errors" 0 "extensions" "code"])) (drop 3 t)))))
        (finally ((:stop server)))))))

(deftest tenants-of-a-template
  (with-app [app h]
    (let [admin-id (:id (first (q app "SELECT id FROM roles WHERE external_subject = 'admin'")))
          created (gql h "super" (str "mutation { createBoundedContextFromTemplate(template: \"wallet\", name: \"acme\", roleId: \""
                                      admin-id "\", level: ADMIN, canReadSensitive: false) { name accessMappings { level } } }"))]
      (is (= {"name" "acme" "accessMappings" [{"level" "ADMIN"}]} (get-in created ["data" "createBoundedContextFromTemplate"])))
      (is (= ["Deposited" "Withdrawn"] (mapv :name (q app "SELECT name FROM bc_acme.event_types ORDER BY name"))))
      (is (= ["Balance"] (mapv :name (q app "SELECT name FROM bc_acme.projections"))))
      (testing "a tenant's commands are decided by its template's code, in process and over GraphQL"
        (is (= :accepted (:outcome (skilj/submit! app "acme" "Deposit" {:wallet_id "t1" :amount 4}))))
        (is (= true (get-in (gql h "admin" "mutation { submitCommand(boundedContext: \"acme\", commandTypeName: \"Withdraw\", payload: \"{\\\"wallet_id\\\":\\\"t1\\\",\\\"amount\\\":1}\") { accepted } }")
                            ["data" "submitCommand" "accepted"])))
        (is (= {:balance 3} (:state (skilj/projection app "acme" "Balance" "t1")))))
      (is (= "template_itself_templated"
             (get-in (gql h "super" (str "mutation { createBoundedContextFromTemplate(template: \"acme\", name: \"sub\", roleId: \""
                                         admin-id "\", level: READ, canReadSensitive: false) { name } }"))
                     ["errors" 0 "extensions" "code"])))
      (is (= "acme" (get-in (gql h "super" "mutation { resyncBoundedContextFromTemplate(boundedContext: \"acme\") { name } }")
                            ["data" "resyncBoundedContextFromTemplate" "name"]))))))

(deftest master-keys
  (with-app [app h {:key-provider (skilj.encryption/in-memory-provider)}]
    (let [rotated (get-in (gql h "super" "mutation { rotateMasterKey { provider key version rewrapPending retiredBelow boundedContexts } }")
                          ["data" "rotateMasterKey"])]
      (is (= {"provider" "in-memory" "key" nil "version" 2 "rewrapPending" true "retiredBelow" 1
              "boundedContexts" ["admin" "wallet"]}
             rotated)))
    (let [assigned (get-in (gql h "super" "mutation { assignMasterKey(boundedContext: \"wallet\", key: \"tenant\", create: true) { provider key version createdBySkilj boundedContexts } }")
                           ["data" "assignMasterKey"])]
      (is (= {"provider" "in-memory:tenant" "key" "tenant" "version" 1 "createdBySkilj" true "boundedContexts" ["wallet"]}
             assigned)))
    (is (= ["in-memory" "in-memory:tenant"]
           (mapv #(get % "provider") (get-in (gql h "super" "{ masterKeys { provider } }") ["data" "masterKeys"]))))
    (is (= "encryption_key_provider_refused"
           (get-in (gql h "super" "mutation { assignMasterKey(boundedContext: \"wallet\", key: \"bad name!\") { provider } }")
                   ["errors" 0 "extensions" "code"])))
    ;; adopted at startup, rotated, the tenant key adopted, assigned
    (is (= [["EncryptionMasterKeyRotated" "adopted"] ["EncryptionMasterKeyRotated" "requested"]
            ["EncryptionMasterKeyRotated" "adopted"] ["EncryptionKeyAssigned" nil]]
           (mapv (juxt :event_type_name #(get (skilj.json/read-str (:payload %)) "reason"))
                 (q app "SELECT event_type_name, payload FROM bc_admin.events WHERE event_type_name LIKE 'Encryption%' ORDER BY sequence"))))))

(def ^:private crm
  (let [schema {"type" "object" "properties" {"customer" {"type" "string"} "email" {"type" "string"}}
                "required" ["customer" "email"]}
        mappings [{:key "customer" :field "customer"} {:key "email" :field "email" :blind true}]]
    {:blind-tags [{:tag-key "email" :normalize skilj.blind/email :normalizer-version 1 :erasure :keep}]
     :event-types [{:name "CustomerRegistered" :schema schema :tag-mappings mappings}]
     :command-types [{:name "Register" :schema schema :tag-mappings mappings
                      :consistency-query [{:event-types ["CustomerRegistered"] :tag-mappings [(second mappings)]}]
                      :decide (fn [p matching _]
                                (if (seq matching)
                                  (skilj/reject "email_taken" "taken")
                                  (skilj/accept (skilj/event "CustomerRegistered" p))))}]}))

(deftest blind-tags-over-graphql
  (with-app [app h {:contexts {"wallet" wallet/context "crm" crm} :blind-index-key (apply str (repeat 32 "07"))}]
    (let [role (fn [sub sensitive?]
                 (let [id (get-in (gql h "super" (str "mutation { createRole(name: \"" sub "\", superadmin: false, externalSubject: \""
                                                      sub "\") { id } }"))
                                  ["data" "createRole" "id"])]
                   (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"crm\","
                                       " level: ADMIN, canReadSensitive: " sensitive? ") { level } }"))
                   id))
          plain-id (role "plain" false)
          _ (role "trusted" true)
          lookup (fn [sub tags]
                   (gql h sub (str "query { queryEvents(boundedContext: \"crm\", eventTypes: [\"CustomerRegistered\"], tags: "
                                   tags ") { sequence } }")))]
      (is (= :accepted (:outcome (skilj/submit! app "crm" "Register" {:customer "c1" :email "alice@example.com"}))))
      (let [hashed (:value (first (filter #(= "email" (:key %)) (:tags (first (skilj/events app "crm" {}))))))]
        (is (= [{"sequence" 0}] (get-in (lookup "trusted" "[{key: \"email\", value: \" ALICE@example.com\", plaintext: true}]")
                                        ["data" "queryEvents"]))
            "a plaintext value is hashed as stored")
        (is (= "blind_tag_lookup_not_granted"
               (get-in (lookup "plain" "[{key: \"email\", value: \"alice@example.com\", plaintext: true}]")
                       ["errors" 0 "extensions" "code"]))
            "only for a grant that can read sensitive fields")
        (is (= [{"sequence" 0}] (get-in (lookup "plain" (str "[{key: \"email\", value: \"" hashed "\"}]")) ["data" "queryEvents"]))
            "a hash read back finds its event, for anyone")
        (is (= [{"sequence" 0}] (get-in (lookup "plain" "[{key: \"customer\", value: \"c1\", plaintext: true}]") ["data" "queryEvents"]))
            "a plaintext value of a plain key is used as it is")
        (testing "a tenant gets the template's blind tags under keys of its own"
          (is (= "crm_acme" (get-in (gql h "super" (str "mutation { createBoundedContextFromTemplate(template: \"crm\", name: \"crm_acme\", roleId: \""
                                                       plain-id "\", level: ADMIN, canReadSensitive: false) { name } }"))
                                    ["data" "createBoundedContextFromTemplate" "name"])))
          (let [idx (doto (skilj.blind/index [(apply str (repeat 32 "07"))] {["crm" "email"] {:normalize skilj.blind/email}} nil)
                      (skilj.blind/observe-generation! "crm" "email" 0))]
            (is (= [{:tag_key "email" :key_generation 0
                     :key_fingerprint (skilj.blind/tenant-fingerprint idx "crm" "crm_acme" "email" 0)}]
                   (q app "SELECT tag_key, key_generation, key_fingerprint FROM bc_crm_acme.blind_tags"))))
          (is (= :accepted (:outcome (skilj/submit! app "crm_acme" "Register" {:customer "c1" :email "alice@example.com"}))))
          (is (= :rejected (:outcome (skilj/submit! app "crm_acme" "Register" {:customer "c2" :email "Alice@example.com"}))))
          (is (not= hashed (:value (first (filter #(= "email" (:key %)) (:tags (first (skilj/events app "crm_acme" {})))))))
              "the same address hashes differently in the tenant"))))))

(def ^:private funds
  "A snapshot of each wallet's deposits, owned by the wallet."
  {:name "Funds" :tag-key "wallet" :version 3 :initial {:total 0} :owner-tag-key "wallet"
   :fold (fn [state {:keys [event-type payload]}]
           (cond-> state (= "Deposited" event-type) (update :total + (:amount payload))))})

(deftest inspects-a-snapshot
  (with-app [app h {:contexts {"wallet" (assoc wallet/context :snapshots [funds])}}]
    (let [scoped (get-in (gql h "super" "mutation { createRole(name: \"Scoped\", superadmin: false, externalSubject: \"scoped\") { id } }")
                         ["data" "createRole" "id"])
          inspect (fn [who value]
                    (gql h who (str "{ inspectSnapshot(boundedContext: \"wallet\", snapshotName: \"Funds\", tagValue: \""
                                    value "\") { tagKey tagValue version asOfSequence state } }")))]
      (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" scoped "\", boundedContext: \"wallet\","
                          " level: ADMIN, canReadSensitive: false, scope: \"w1\") { level } }"))
      (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 4})
      (skilj/submit! app "wallet" "Deposit" {:wallet_id "w2" :amount 9})
      (skilj/catch-up-snapshots! app)
      (is (= {"data" {"inspectSnapshot" {"tagKey" "wallet" "tagValue" "w1" "version" 3 "asOfSequence" 0
                                         "state" "{\"total\": 4}"}}}
             (inspect "admin" "w1")))
      (is (= {"data" {"inspectSnapshot" nil}} (inspect "admin" "w3")) "nothing recorded yet")
      (is (= "w1" (get-in (inspect "scoped" "w1") ["data" "inspectSnapshot" "tagValue"])) "its own owner")
      (is (= "grant_scope_mismatch" (get-in (inspect "scoped" "w2") ["errors" 0 "extensions" "code"])))
      (is (= "grant_scope_mismatch" (get-in (inspect "scoped" "w3") ["errors" 0 "extensions" "code"]))
          "an untouched value fails closed for a scoped grant"))))

(def ^:private clinic
  "A profile per patient keeping the encrypted email, at the top and nested;
  the same without a subject key; and one keyed by patient but declaring
  another kind of subject."
  (let [schema {"type" "object" "properties" {"patient" {"type" "string"} "email" {"type" "string"}}
                "required" ["patient" "email"]}
        profile {:sync true :consumes #{"Registered"} :initial {:email "" :seen []}
                 :schema {"type" "object"
                          "properties" {"email" {"type" "string"}
                                        "seen" {"type" "array" "items" {"type" "object"
                                                                        "properties" {"email" {"type" "string"}
                                                                                      "note" {"type" "string"}}}}}}
                 :keys (fn [event] [(-> event :payload :patient)])
                 :project (fn [state {:keys [payload]}]
                            (-> state (assoc :email (:email payload))
                                (update :seen conj {:email (:email payload) :note "plain"})))}]
    {:event-types [{:name "Registered" :schema schema :tag-mappings [{:key "patient" :field "patient"}]
                    :sensitive-fields [{:field "email" :subject-key "patient" :subject-field "patient"}]}]
     :command-types [{:name "Register" :schema schema :tag-mappings [{:key "patient" :field "patient"}]
                      :sensitive-fields [{:field "email" :subject-key "patient" :subject-field "patient"}]
                      :consistency-query [(skilj/nothing)]
                      :decide (fn [p _ _] (skilj/accept (skilj/event "Registered" p)))}]
     :projections [(assoc profile :name "Profile" :subject-key "patient")
                   (assoc profile :name "Undeclared")
                   (assoc profile :name "Misdeclared" :subject-key "doctor")
                   (assoc profile :name "Reserved" :subject-key "secret")]}))

(deftest projection-subject-keys
  (with-app [app h {:contexts {"wallet" wallet/context "clinic" clinic}
                    :key-provider (skilj.encryption/in-memory-provider)}]
    (let [role (fn [sub sensitive?]
                 (let [id (get-in (gql h "super" (str "mutation { createRole(name: \"" sub "\", superadmin: false, externalSubject: \""
                                                      sub "\") { id } }"))
                                  ["data" "createRole" "id"])]
                   (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"clinic\","
                                       " level: ADMIN, canReadSensitive: " sensitive? ") { level } }"))))
          ask (fn [h sub projection key]
                (gql h sub (str "{ projection(boundedContext: \"clinic\", name: \"" projection "\", key: \"" key
                                "\") { ... on clinic_" projection " { email seen } } }")))
          read-as (fn [sub projection key] (some-> (get-in (ask h sub projection key) ["data" "projection"])
                                                (update "seen" #(cond-> % (string? %) json/read-str))))
          plain (fn [email] {"email" email "seen" [{"email" email "note" "plain"}]})]
      (role "plain" false)
      (role "trusted" true)
      (role "p1" false)
      (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient "p1" :email "p1@example.com"}))))
      (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient "p2" :email "p2@example.com"}))))
      (let [stored (get-in (skilj/projection app "clinic" "Profile" "p1") [:state :email])]
        (is (string? stored))
        (is (not= "p1@example.com" stored) "the state holds ciphertext")
        (is (= (plain stored) (read-as "plain" "Profile" "p1")) "neither grant: as stored")
        (is (= (plain "p1@example.com") (read-as "trusted" "Profile" "p1")) "can read sensitive fields, nested ones too")
        (is (= (plain "p1@example.com") (read-as "p1" "Profile" "p1")) "the subject itself")
        (is (not= "p2@example.com" (get (read-as "p1" "Profile" "p2") "email")) "but not another subject")
        (is (= {"email" "" "seen" []} (read-as "trusted" "Profile" "nobody")) "an instance without a row or a key")
        (doseq [projection ["Undeclared" "Misdeclared" "Reserved"]]
          (is (not (str/includes? (str (read-as "trusted" projection "p1")) "@example.com")) projection))
        (testing "a subscription's first answer and its updates"
          (let [server (skilj/start-rest-server! app {:host "127.0.0.1"})]
            (try
              (let [t (ws/run (str "ws://127.0.0.1:" (:port server) "/graphql")
                        [[:open "graphql-transport-ws"]
                         [:send {"type" "connection_init" "payload" {"Authorization" (str "Bearer " (jwt "trusted"))}}]
                         [:recv 1]
                         [:send {"type" "subscribe" "id" "p"
                                 "payload" {"query" (str "subscription { projectionUpdates(boundedContext: \"clinic\", name: \"Profile\","
                                                         " key: \"p3\") { ... on clinic_Profile { email } } }")}}]
                         [:recv 1]
                         [:do #(skilj/submit! app "clinic" "Register" {:patient "p3" :email "p3@example.com"})]
                         [:recv 1]
                         [:close]])]
                (is (= ["" "p3@example.com"] (keep #(get-in % ["payload" "data" "projectionUpdates" "email"]) t))))
              (finally ((:stop server))))))
        (testing "a Role whose identity is another kind of subject doesn't match"
          (db/execute! (:ds app) ["UPDATE roles SET identity_subject_key = 'doctor' WHERE external_subject = 'p1'"])
          (is (= (plain stored) (read-as "p1" "Profile" "p1"))))
        (testing "_entities answers alike"
          (let [h (skilj/rest-handler (assoc app :graphql-federation (skilj.graphql.federation/options
                                                                      {:prefix "med" :publish ["clinic"]})))
                entity (fn [sub]
                         (get-in (gql h sub (str "{ _entities(representations: [{__typename: \"Medclinic_Profile\", projectionKey: \"p1\"}])"
                                                 " { ... on Medclinic_Profile { email } } }"))
                                 ["data" "_entities" 0 "email"]))]
            (is (= "p1@example.com" (entity "trusted")))
            (is (= stored (entity "plain")))))
        (testing "a forgotten subject's state is ciphertext for everyone, and a new key doesn't open the old"
          (skilj/forget-subject! app "clinic" "patient" "p1")
          (is (= (plain stored) (read-as "trusted" "Profile" "p1")))
          (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient "p1" :email "new@example.com"}))))
          (is (= {"email" "new@example.com" "seen" [{"email" stored "note" "plain"} {"email" "new@example.com" "note" "plain"}]}
                 (read-as "trusted" "Profile" "p1"))))
        (testing "a stored key without a key provider is an error, for an entitled reader only"
          (let [h (skilj/rest-handler (assoc app :key-service nil))]
            (is (= "encryption_master_key_not_configured"
                   (get-in (ask h "trusted" "Profile" "p2") ["errors" 0 "extensions" "code"])))
            (is (nil? (get (ask h "plain" "Profile" "p2") "errors")))))))))

(deftest projections-behind-a-declared-capability
  (with-app [app h {:contexts {"wallet" wallet/context "clinic" clinic}
                    :key-provider (skilj.encryption/in-memory-provider)}]
    (let [declare! (fn [f]
                     (registry/register-context! (:ds app) "clinic" (update-in clinic [:projections 1] f) nil))
          requiring (fn [capability] #(assoc % :requires-capability capability))
          row (fn [] (first (q app "SELECT requires_capability, schema_version FROM bc_clinic.projections WHERE name = 'Undeclared'")))
          rebuilds (fn [] (skilj/projection-rebuilds app "clinic" "Undeclared"))
          ;; An engine that doesn't declare the projection: only the stored row can gate it.
          other (skilj/rest-handler (update-in app [:contexts "clinic" :projections]
                                               (fn [ps] (remove #(= "Undeclared" (:name %)) ps))))
          read-as (fn [h sub] (gql h sub "{ projection(boundedContext: \"clinic\", name: \"Undeclared\", key: \"p1\") { ... on clinic_Undeclared { email } } }"))
          schema-of (fn [sub] (get-in (gql other sub "{ projectionSchema(boundedContext: \"clinic\", name: \"Undeclared\") { requiresCapability } }")
                                      ["data" "projectionSchema"]))
          required (fn [] (some #(when (= "clinic" (get % "boundedContext")) (get % "required"))
                                (get-in (gql h "super" "{ capabilityOverview { boundedContext required } }") ["data" "capabilityOverview"])))
          staff (get-in (gql h "super" "mutation { createRole(name: \"Staff\", superadmin: false, externalSubject: \"staff\") { id } }")
                        ["data" "createRole" "id"])
          outsider (get-in (gql h "super" "mutation { createRole(name: \"Out\", superadmin: false, externalSubject: \"out\") { id } }")
                           ["data" "createRole" "id"])]
      (doseq [id [staff outsider]]
        (gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"clinic\","
                            " level: ADMIN, canReadSensitive: false) { level } }")))
      (is (nil? (get (gql h "super" (str "mutation { grantCapability(roleId: \"" staff "\", boundedContext: \"clinic\","
                                        " capability: \"staff\") { capabilities } }"))
                     "errors")))
      (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient "p1" :email "p1@example.com"}))))
      (is (nil? (get (read-as other "out") "errors")) "open to begin with")
      (testing "a declared capability is stored at once, without a rebuild"
        (is (true? (declare! (requiring "staff"))))
        (is (= {:requires_capability "staff" :schema_version 1} (row)))
        (is (every? nil? (vals (rebuilds))))
        (is (false? (declare! (requiring "staff"))) "an unchanged declaration writes nothing"))
      (testing "and enforced by an engine that doesn't declare the projection"
        (is (seq (get (read-as other "out") "errors")))
        (is (nil? (schema-of "out")))
        (is (nil? (get (read-as other "staff") "errors")))
        (is (= {"requiresCapability" "staff"} (schema-of "staff")))
        (is (= ["staff"] (required))))
      (testing "a staged rebuild doesn't hold a change back, and its promotion keeps it"
        (is (true? (declare! #(-> % (assoc :requires-capability "audit")
                                  (assoc-in [:schema "properties" "extra"] {"type" "string"})))))
        (is (= {:requires_capability "audit" :schema_version 1} (row)))
        (is (some? (:pending (rebuilds))))
        (skilj/rebuild-projection! app "clinic" "Undeclared")
        (skilj/catch-up! app)
        (is (= {:requires_capability "audit" :schema_version 2} (row))))
      (testing "an invalid name is refused, and nothing changes"
        (doseq [bad ["" "Staff" "a b" :staff (apply str (repeat 65 "a"))]]
          (is (= :invalid-capability-name
                 (try (declare! (requiring bad)) nil
                      (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))
              (pr-str bad)))
        (is (= "audit" (:requires_capability (row)))))
      (testing "dropping the declaration, with a trivial change, opens it again"
        (is (true? (declare! #(assoc-in (assoc % :sync false) [:schema "properties" "extra"] {"type" "string"}))))
        (is (= {:requires_capability nil :schema_version 2} (row)))
        (is (= [] (required))))
      (testing "a new projection is created with it"
        (registry/register-context! (:ds app) "clinic"
                                    {:projections [(assoc (first (:projections clinic)) :name "Fresh" :requires-capability "staff")]} nil)
        (is (= [{:requires_capability "staff"}]
               (q app "SELECT requires_capability FROM bc_clinic.projections WHERE name = 'Fresh'")))))))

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

(defn- padded-gql-bytes [^long total-bytes]
  (let [prefix "{\"query\":\"{ boundedContexts { name } }\",\"x\":\""
        suffix "\"}"
        pad (- total-bytes (count prefix) (count suffix))]
    (.getBytes (str prefix (apply str (repeat pad "x")) suffix) java.nio.charset.StandardCharsets/UTF_8)))

(deftest http-and-ws-body-limits
  (with-app [app h]
    (let [default-max (* 2 1024 1024)
          h-4096 (skilj/rest-handler (assoc app :graphql-limits {:max-request-body-bytes 4096}))
          auth {"authorization" (str "Bearer " (jwt "super")) "content-type" "application/json"}
          bad-auth {"authorization" "Bearer nonsense" "content-type" "application/json"}
          prefix (.getBytes "{\"query\":\"" java.nio.charset.StandardCharsets/UTF_8)
          fifty-mib (* 50 1024 1024)]
      (testing "POST /graphql caps :body-stream reads at custom max-request-body-bytes"
        (let [{:keys [stream bytes-read closed]} (counting-stream (padded-gql-bytes 4096))
              resp (h-4096 {:method "POST" :path "/graphql" :headers auth :body-stream stream})]
          (is (= 200 (:status resp)))
          (is (some? (get-in (json/read-str (:body resp)) ["data" "boundedContexts"])))
          (is (= 4096 @bytes-read))
          (is (true? @closed)))
        (let [{:keys [stream bytes-read closed]} (counting-stream (padded-gql-bytes 4097))
              resp (h-4096 {:method "POST" :path "/graphql" :headers bad-auth :body-stream stream})]
          (is (= {:status 413 :headers {"content-type" "text/plain; charset=utf-8"} :body "request body exceeds 4096 bytes"}
                 resp))
          (is (<= @bytes-read (+ 4096 8192)))
          (is (true? @closed)))
        (let [{:keys [stream bytes-read closed]} (virtual-stream prefix (int \x) fifty-mib)
              resp (h-4096 {:method "POST" :path "/graphql" :headers bad-auth :body-stream stream})]
          (is (= {:status 413 :headers {"content-type" "text/plain; charset=utf-8"} :body "request body exceeds 4096 bytes"}
                 resp))
          (is (<= @bytes-read (+ 4096 8192)))
          (is (true? @closed))))
      (testing "POST /graphql caps :body-stream reads at default 2 MiB and GET closes unread stream"
        (let [{:keys [stream bytes-read closed]} (counting-stream (padded-gql-bytes default-max))
              resp (h {:method "POST" :path "/graphql" :headers auth :body-stream stream})]
          (is (= 200 (:status resp)))
          (is (some? (get-in (json/read-str (:body resp)) ["data" "boundedContexts"])))
          (is (= default-max @bytes-read))
          (is (true? @closed)))
        (let [{:keys [stream bytes-read closed]} (virtual-stream prefix (int \x) fifty-mib)
              resp (h {:method "POST" :path "/graphql" :headers bad-auth :body-stream stream})]
          (is (= {:status 413 :headers {"content-type" "text/plain; charset=utf-8"}
                  :body (str "request body exceeds " default-max " bytes")}
                 resp))
          (is (<= @bytes-read (+ default-max 8192)))
          (is (true? @closed)))
        (let [{:keys [stream bytes-read closed]} (virtual-stream prefix (int \x) fifty-mib)
              resp (h {:method "GET" :path "/graphql" :headers {} :body-stream stream})]
          (is (= {:status 405 :headers {"allow" "POST"} :body ""} resp))
          (is (zero? @bytes-read))
          (is (true? @closed))))
      (testing "standalone skilj.graphql.ws/handler closes 1009 on oversized ASCII and UTF-8 frames before body/parse"
        (let [ws-engine (assoc app :graphql-limits {:max-request-body-bytes 128})
              server (hk/run-server (fn [req] (gql-ws/handler ws-engine req))
                                    {:ip "127.0.0.1" :port 0 :max-ws (* 1024 1024) :legacy-return-value? false})
              url (str "ws://127.0.0.1:" (hk/server-port server) "/graphql")
              parse-calls (atom 0)
              orig-parse body/parse]
          (try
            (with-redefs [body/parse (fn [s] (swap! parse-calls inc) (orig-parse s))]
              (let [ascii-128 (str "{\"type\":\"ping\",\"p\":\"" (apply str (repeat 106 "a")) "\"}")
                    ascii-129 (str "{\"type\":\"ping\",\"p\":\"" (apply str (repeat 107 "a")) "\"}")
                    utf8-128 (str "{\"type\":\"ping\",\"p\":\"" (apply str (repeat 53 "é")) "\"}")
                    utf8-3x-under (str "{\"type\":\"ping\",\"p\":\"" (apply str (repeat 21 "é")) "\"}")
                    utf8-140 (apply str (repeat 70 "é"))
                    utf8-129-3b (apply str (repeat 43 "€"))
                    utf8-132-4b (apply str (repeat 33 "😀"))]
                (reset! parse-calls 0)
                (is (= [{"type" "pong"}]
                       (ws/run url [[:open "graphql-transport-ws"]
                                    [:send ascii-128]
                                    [:recv 1]
                                    [:close]])))
                (is (= 1 @parse-calls))
                (reset! parse-calls 0)
                (is (= [{"type" "pong"}]
                       (ws/run url [[:open "graphql-transport-ws"]
                                    [:send utf8-128]
                                    [:recv 1]
                                    [:close]])))
                (is (= 1 @parse-calls))
                (reset! parse-calls 0)
                (is (= [{"type" "pong"}]
                       (ws/run url [[:open "graphql-transport-ws"]
                                    [:send utf8-3x-under]
                                    [:recv 1]
                                    [:close]])))
                (is (= 1 @parse-calls))
                (doseq [[label frame] [["ascii-129" ascii-129]
                                       ["utf8-70-chars-140-bytes" utf8-140]
                                       ["utf8-43-chars-129-bytes" utf8-129-3b]
                                       ["utf8-33-emoji-132-bytes" utf8-132-4b]]]
                  (reset! parse-calls 0)
                  (is (= [[:close 1009 "message exceeds 128 bytes"]]
                         (ws/run url [[:open "graphql-transport-ws"]
                                      [:send frame]
                                      [:recv 1]]))
                      label)
                  (is (zero? @parse-calls) label))))
            (finally @(hk/server-stop! server {:timeout 1000}))))))))

(deftest websocket-deeply-nested-json-closes-1002
  (with-app [app _]
    (let [server (skilj/start-rest-server! app {:host "127.0.0.1"})
          url (str "ws://127.0.0.1:" (:port server) "/graphql")
          nest (fn [n] (str (apply str (repeat n "[")) (apply str (repeat n "]"))))]
      (try
        (is (= [[:close 1002 "invalid type: sequence, expected internally tagged enum ClientMessage"]]
               (ws/run url [[:open "graphql-transport-ws"]
                            [:send (nest 127)]
                            [:recv 1]])))
        (is (= [[:close 1002 "recursion limit exceeded at line 1 column 128"]]
               (ws/run url [[:open "graphql-transport-ws"]
                            [:send (nest 128)]
                            [:recv 1]])))
        (is (= [[:close 1002 "recursion limit exceeded at line 1 column 128"]]
               (ws/run url [[:open "graphql-transport-ws"]
                            [:send (nest 50000)]
                            [:recv 1]])))
        (finally ((:stop server)))))))

(deftest malformed-ecdsa-jwt-returns-auth-error-not-500
  (let [fixed-bytes (fn [^BigInteger n ^long len]
                      (let [bs (.toByteArray n)
                            out (byte-array len)]
                        (if (> (alength bs) len)
                          (System/arraycopy bs (- (alength bs) len) out 0 len)
                          (System/arraycopy bs 0 out (- len (alength bs)) (alength bs)))
                        out))
        ec-jwk (fn [kid crv coord-len kp]
                 (let [^ECPublicKey pub (.getPublic kp)
                       w (.getW pub)]
                   {"kty" "EC" "use" "sig" "kid" kid "crv" crv
                    "x" (b64 (fixed-bytes (.getAffineX w) coord-len))
                    "y" (b64 (fixed-bytes (.getAffineY w) coord-len))}))
        sign-bytes (fn [java-alg kp ^String input]
                     (let [sig (doto (Signature/getInstance java-alg)
                                 (.initSign (.getPrivate kp))
                                 (.update (.getBytes input "UTF-8")))]
                       (.sign sig)))
        zero-pad (fn [^bytes raw]
                   (let [half (quot (alength raw) 2)
                         out (byte-array (+ 2 (alength raw)))]
                     (System/arraycopy raw 0 out 1 half)
                     (System/arraycopy raw half out (+ 2 half) half)
                     out))
        run (fn []
              (let [p256 (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC")
                                             (.initialize (ECGenParameterSpec. "secp256r1"))))
                    p384 (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC")
                                             (.initialize (ECGenParameterSpec. "secp384r1"))))
                    jwks-body (json/write-str {"keys" [(ec-jwk "p256" "P-256" 32 p256)
                                                       (ec-jwk "p384" "P-384" 48 p384)]})
                    server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                    jwks-url (str "http://127.0.0.1:" (do (.createContext server "/jwks.json"
                                                                           (reify HttpHandler
                                                                             (handle [_ ex]
                                                                               (let [bs (.getBytes jwks-body "UTF-8")]
                                                                                 (.sendResponseHeaders ex 200 (alength bs))
                                                                                 (with-open [o (.getResponseBody ex)] (.write o bs))))))
                                                           (.start server)
                                                           (.getPort (.getAddress server)))
                                  "/jwks.json")
                    app (try
                          (skilj/start! {:database-url *url*
                                         :contexts {"wallet" wallet/context}
                                         :background? false
                                         :identity-provider {:jwks-url jwks-url
                                                             :issuer "test-issuer"
                                                             :audiences ["skilj"]
                                                             :algorithm :es256}})
                          (catch Throwable t
                            (.stop server 0)
                            (throw t)))
                    handler (graphql/handler app)
                    exp (+ 3600 (quot (System/currentTimeMillis) 1000))
                    claims {"iss" "test-issuer" "aud" "skilj" "sub" "alice" "exp" exp}
                    hdr {"typ" "JWT" "alg" "ES256" "kid" "p256"}
                    hdr-b64 (b64 (.getBytes (json/write-str hdr) "UTF-8"))
                    claims-b64 (b64 (.getBytes (json/write-str claims) "UTF-8"))
                    sign-input (str hdr-b64 "." claims-b64)
                    raw-p256 (sign-bytes "SHA256withECDSAinP1363Format" p256 sign-input)
                    der-p256 (sign-bytes "SHA256withECDSA" p256 sign-input)
                    post (fn [token]
                           (try
                             (let [resp (handler {:method "POST" :path "/graphql"
                                                  :headers {"content-type" "application/json"
                                                            "authorization" (str "Bearer " token)}
                                                  :body "{\"query\":\"{ boundedContexts { name } }\"}"})]
                               {:status (:status resp)
                                :code (get-in (json/read-str (:body resp)) ["errors" 0 "extensions" "code"])})
                             (catch Exception e
                               {:thrown (class e) :message (.getMessage e)})))]
                (try
                  (testing "sanity: valid ES256 P1363 JWT passes verification"
                    (is (= {:status 200 :code "unrecognised_subject"}
                           (post (str sign-input "." (b64 raw-p256))))))
                  (doseq [[label token]
                          [["non-object JSON claims 123"
                            (let [inp (str hdr-b64 "." (b64 (.getBytes "123" "UTF-8")))]
                              (str inp "." (b64 (sign-bytes "SHA256withECDSAinP1363Format" p256 inp))))]
                           ["zero-padded 66-byte ES256 signature"
                            (str sign-input "." (b64 (zero-pad raw-p256)))]
                           ["non-numeric nbf claim"
                            (let [inp (str hdr-b64 "." (b64 (.getBytes (json/write-str (assoc claims "nbf" "bad")) "UTF-8")))]
                              (str inp "." (b64 (sign-bytes "SHA256withECDSAinP1363Format" p256 inp))))]
                           ["empty signature"
                            (str sign-input "." (b64 (byte-array 0)))]
                           ["1-byte signature"
                            (str sign-input "." (b64 (byte-array [1])))]
                           ["odd-length 63-byte signature"
                            (str sign-input "." (b64 (byte-array 63)))]
                           ["odd-length 65-byte signature"
                            (str sign-input "." (b64 (byte-array 65)))]
                           ["DER-encoded ES256 signature"
                            (str sign-input "." (b64 der-p256))]
                           ["wrong-curve P-384 JWK under ES256"
                            (let [inp (str (b64 (.getBytes (json/write-str {"typ" "JWT" "alg" "ES256" "kid" "p384"}) "UTF-8"))
                                           "." claims-b64)]
                              (str inp "." (b64 (sign-bytes "SHA256withECDSAinP1363Format" p384 inp))))]]]
                    (is (= {:status 200 :code "jwt_verification_failed"}
                           (post token))
                        label))
                  (finally
                    (skilj/stop! app)
                    (.stop server 0)))))]
    (if *url* (run) (fresh-database run))))
