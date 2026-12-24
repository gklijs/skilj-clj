(ns skilj.federation-test
  "`/graphql` as a federation subgraph, as skilj/tests/graphql_federation.rs
  checks skilj: what the published description names, that it is the text
  recorded from skilj (`federation/*.graphql`, copies of skilj's own
  fixtures), and that `_entities` answers through the caller's grant. Against
  a real Postgres (see skilj.integration-test); conformance with skilj,
  answer by answer, is scripts/graphql-conformance.sh."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.access :as access]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.federation :as federation]
            [skilj.graphql.limits :as limits]
            [skilj.ids :as ids]
            [skilj.json :as json]))

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn- fresh-database [f]
  (if-not admin-url
    (do (println "SKILJ_TEST_DATABASE_URL not set; skipping the federation tests that need a database") (f))
    (let [name (str "skilj_clj_fed_" (subs (ids/token-id) 0 12))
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

;; --- without a database -----------------------------------------------------------------

(deftest names-under-a-prefix
  (is (= ["Role" "queryEvents"] [(federation/type-name "" "Role") (federation/root-name "" "queryEvents")]))
  (is (= ["LedgerRole" "Ledgerbanking_AccountBalance" "ledgerQueryEvents"]
         [(federation/type-name "ledger" "Role") (federation/type-name "ledger" "banking_AccountBalance")
          (federation/root-name "ledger" "queryEvents")]))
  (is (= ["Ledger2Role" "ledger2Epoch"] [(federation/type-name "Ledger2" "Role") (federation/root-name "Ledger2" "epoch")])))

(deftest an-invalid-prefix-is-refused
  (is (nil? (federation/options nil)))
  (is (= {:prefix "" :published #{}} (federation/options {})))
  (doseq [bad ["_x" "2x" "led-ger" "led_ger" "lédger" "ledger\n" :ledger]]
    (is (= :invalid-federation-options
           (try (skilj/start! {:database-url "postgres://nowhere.invalid/x" :contexts {} :graphql-federation {:prefix bad}})
                (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))
        (str bad " is refused before anything is connected to"))))

(deftest a-service-request-is-only-service-and-typename
  (doseq [[query operation] [["{ _service { sdl } }"] ["query SubgraphIntrospectQuery { _service { sdl } __typename }"]
                             ["{ s: _service { sdl } }"] ["query A { epoch } query B { _service { sdl } }" "B"]]]
    (is (federation/service-request? query operation) query))
  (doseq [query ["{ _service { sdl } epoch }" "{ epoch }" "{ __typename }" "{ ...F } fragment F on Query { _service { sdl } }"
                 "mutation { _service { sdl } }" "_service" "query A { epoch } query B { _service { sdl } }" nil]]
    (is (not (federation/service-request? query nil)) query)))

(deftest expensive-fields-under-a-prefix
  (let [refusal (fn [query] (first (limits/violation (limits/of {:graphql-federation {:prefix "ledger"}
                                                                 :graphql-limits {:max-expensive-fields 1}})
                                                     query)))]
    (is (nil? (refusal "{ a: queryEvents b: queryEvents _entities }")) "only the prefixed names count")
    (is (= "query_too_expensive" (refusal "{ ledgerQueryEvents ledgerCountEvents }")))
    (is (= "query_too_expensive" (refusal "{ ledgerQueryEvents _entities }")) "_entities never has a prefix")))

;; --- the subgraph --------------------------------------------------------------------------

(defn- payload [title]
  {"title" title "type" "object" "required" ["account" "amount"]
   "properties" {"account" {"type" "string"} "amount" {"type" "integer"}}})

(def ^:private context
  {:event-types [{:name "MoneyDeposited" :schema (payload "MoneyDepositedPayload")}]
   :command-types [{:name "DepositMoney" :schema (payload "DepositPayload")
                    :decide (fn [p _ _] (skilj/accept (skilj/event "MoneyDeposited" p)))}]
   :projections [{:name "AccountBalance" :sync true :consumes #{"MoneyDeposited"} :initial {:total 0}
                  :schema {"title" "AccountBalanceState" "type" "object" "required" ["total"]
                           "properties" {"total" {"type" "integer"}}}
                  :keys (fn [e] [(-> e :payload :account)])
                  :project (fn [state e] (update state :total + (-> e :payload :amount)))}]})

(def ^:private published "fed_published")

(defn- start [prefix & [options]]
  (skilj/start! (merge {:database-url *url* :background? false
                        :contexts {published context "fed_unpublished" context}
                        :identity-provider {:jwks-url "http://127.0.0.1:1/jwks.json" :issuer "i" :audiences ["a"]}
                        :graphql-federation {:prefix prefix :publish [published "fed_tenant" "not_there"]}}
                       options)))

(defn- gql [app caller query & [variables]]
  (json/read-str (json/write-str (g/execute app caller {:query query :variables variables}))))

(defn- sdl-of [app caller]
  (get-in (gql app caller "{ _service { sdl } }") ["data" "_service" "sdl"]))

(defn- provision
  "A superadmin, a reader and a writer of the published bounded context, a
  Role with no grant, and a tenant of the published one."
  [app]
  (let [role (fn [id] (access/role (:ds app) id))
        super (role (get-in (gql app nil "mutation($s: String!) { ledgerCreateSuperadmin(bootstrapSecret: $s, name: \"S\", externalSubject: \"s\") { id } }"
                                 {"s" @(:bootstrap app)})
                            ["data" "ledgerCreateSuperadmin" "id"]))
        make (fn [name level]
               (let [id (get-in (gql app super (str "mutation { ledgerCreateRole(name: \"" name "\", superadmin: false, externalSubject: \"" name "\") { id } }"))
                                ["data" "ledgerCreateRole" "id"])]
                 (when level
                   (gql app super (str "mutation { ledgerGrantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"" published "\", level: " level
                                       ", canReadSensitive: false) { level } }")))
                 (role id)))
        reader (make "reader" "READ")]
    (is (= "ACTIVE" (get-in (gql app super (str "mutation { ledgerCreateBoundedContextFromTemplate(template: \"" published "\", name: \"fed_tenant\", roleId: \""
                                                (:id reader) "\", level: READ, canReadSensitive: false) { status } }"))
                            ["data" "ledgerCreateBoundedContextFromTemplate" "status"])))
    {:super super :reader reader :writer (make "writer" "WRITE") :stranger (make "stranger" nil)}))

(defmacro ^:private with-app [[app roles & [options]] & body]
  `(when *url*
     (let [~app (start "ledger" ~options)]
       (try (let [~roles (provision ~app)] ~@body)
            (finally (skilj/stop! ~app))))))

(deftest the-published-description
  (with-app [app {:keys [reader stranger super]}]
    (let [sdl (skilj/federation-sdl app)]
      (testing "is the text skilj publishes"
        (is (= (slurp "test/skilj/federation/ledger.graphql") sdl))
        (let [bank (start "bank")]
          (try (is (= (slurp "test/skilj/federation/bank.graphql") (skilj/federation-sdl bank)))
               (finally (skilj/stop! bank)))))
      (testing "is the same whoever asks"
        (doseq [caller [nil reader stranger super]] (is (= sdl (sdl-of app caller)))))
      (testing "names neither what isn't published nor a tenant"
        (is (str/includes? sdl "type Ledgerfed_published_AccountBalance @key(fields: \"projectionKey\")"))
        (is (not (re-find #"fed_unpublished|fed_tenant|not_there" sdl)))))
    (testing "selected next to another field, the caller's own schema"
      (let [answer (gql app stranger "{ _service { sdl } t: __typename ledgerEpoch }")]
        (is (not (str/includes? (get-in answer ["data" "_service" "sdl"]) "AccountBalance")))
        (is (get-in answer ["data" "ledgerEpoch"]))))
    (testing "copied many times over is refused"
      (is (= {"data" nil "errors" [{"message" "Query is too complex."}]}
             (gql app nil (str "{ _service { " (str/join " " (for [i (range 10)] (str "a" i ": sdl"))) " } }")))))
    (testing "a new projection is in it, one requiring a capability isn't"
      (db/execute! (:ds app) ["INSERT INTO bc_fed_published.projections SELECT * FROM jsonb_populate_recordset(null::bc_fed_published.projections,
                                 (SELECT jsonb_agg(to_jsonb(p) || x) FROM bc_fed_published.projections p,
                                  (VALUES ('{\"name\": \"Open\"}'::jsonb), ('{\"name\": \"Gated\", \"requires_capability\": \"c\"}'::jsonb)) AS v(x)))"])
      (let [sdl (skilj/federation-sdl app)]
        (is (str/includes? sdl "type Ledgerfed_published_Open "))
        (is (not (str/includes? sdl "Gated")))))))

(deftest nothing-is-served-without-federation
  (when *url*
    (let [app (start nil {:graphql-federation nil})]
      (try
        (is (nil? (skilj/federation-sdl app)))
        (is (= "Unknown field \"_service\" on type \"Query\"." (get-in (gql app nil "{ _service { sdl } }") ["errors" 0 "message"])))
        (finally (skilj/stop! app))))))

(def ^:private balance-type "Ledgerfed_published_AccountBalance")

(defn- entities [app caller & representations]
  (gql app caller (str "query($r: [_Any!]!) { _entities(representations: $r) { __typename ... on " balance-type " { projectionKey total } } }")
       {"r" representations}))

(defn- account [k] {"__typename" balance-type "projectionKey" k})
(defn- balance [k total] (assoc (account k) "total" total))

(deftest entities-resolve-through-the-callers-own-grant
  (with-app [app {:keys [reader writer stranger]} {:max-events-per-read 5}]
    (doseq [[who amount] [["a" 20] ["a" 22] ["b" 5]]]
      (is (= {"accepted" true}
             (get-in (gql app writer (str "mutation($p: String!) { ledgerSubmitCommand(boundedContext: \"" published "\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }")
                          {"p" (json/write-str {"account" who "amount" amount})})
                     ["data" "ledgerSubmitCommand"]))))
    (testing "in the router's order, a repeated key twice, and one with no state yet"
      (is (= {"data" {"_entities" [(balance "b" 5) (balance "a" 42) (balance "new" 0) (balance "b" 5)]}}
             (entities app reader (account "b") (account "a") (account "new") (account "b")))))
    (testing "one that can't be answered fails them all"
      (let [answer (entities app reader (account "a") {"__typename" "LedgerRole" "projectionKey" "a"})]
        (is (nil? (get answer "data")))
        (is (= "Projection type_not_found" (get-in answer ["errors" 0 "extensions" "code"])))))
    (testing "a Role with no grant can't name the type"
      (let [answer (entities app stranger (account "a"))]
        (is (nil? (get answer "data")))
        (is (some #(str/includes? (get % "message") balance-type) (get answer "errors")))))
    (testing "no more than a read serves"
      (is (= 5 (count (get-in (apply entities app reader (repeat 5 (account "a"))) ["data" "_entities"]))))
      (is (= "query_too_expensive"
             (get-in (apply entities app reader (repeat 6 (account "a"))) ["errors" 0 "extensions" "code"]))))))

(deftest a-refused-field-leaves-the-others-answers
  (with-app [app {:keys [writer]}]
    (let [submit (fn [context] (str "ledgerSubmitCommand(boundedContext: \"" context "\", commandTypeName: \"DepositMoney\", payload: \"{\\\"account\\\":\\\"a\\\",\\\"amount\\\":1}\") { accepted }"))
          answer (gql app writer (str "mutation { a: " (submit published) " b: " (submit "fed_unpublished") " c: " (submit published) " }"))]
      (is (= {"a" {"accepted" true} "c" {"accepted" true}} (get answer "data")))
      (is (= ["grant_not_active"] (map #(get-in % ["extensions" "code"]) (get answer "errors")))))))
