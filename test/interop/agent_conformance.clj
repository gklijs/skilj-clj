(ns interop.agent-conformance
  "Sends the same requests, as the same callers, to the agent endpoint
  (`/v1/mcp`) of a skilj (Rust) server and of skilj-clj on the same database,
  and compares the answers: status, headers and the body's text. Run by
  scripts/agent-conformance.sh.

    clojure -M:test -m interop.agent-conformance <database url> <rust base url> <skilj checkout> <bootstrap secret>"
  (:require [clojure.string :as str]
            [interop.banking :as banking]
            [interop.graphql-conformance :as gc]
            [interop.graphql-schema :as gs]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.json :as json])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse HttpResponse$BodyHandlers)))

(def ^:private client (delay (HttpClient/newHttpClient)))

(defn- send! [base {:keys [method path headers body]}]
  (let [b (doto (HttpRequest/newBuilder (URI/create (str base (or path "/v1/mcp"))))
            (.method (or method "POST") (if body (HttpRequest$BodyPublishers/ofString body) (HttpRequest$BodyPublishers/noBody))))
        _ (doseq [[k v] headers] (.header b k v))
        ^HttpResponse r (.send ^HttpClient @client (.build b) (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r)
     :headers (into (sorted-map)
                    (keep (fn [h] (when-let [v (.orElse (.firstValue (.headers r) h) nil)] [h v])))
                    ["content-type" "www-authenticate" "allow" "cache-control"])
     :body (.body r)}))

(defn- mask
  "What each server makes up for itself, and the account names that keep
  their commands apart."
  [text]
  (-> text
      (str/replace #"ZR|ZC" "%u")
      (str/replace #"[0-9a-f]{32}" "<id>")
      (str/replace #"(triggered_event_sequences\\*\": ?\[)[^\]]+\]" "$1<n>]")
      (str/replace #"(\"serverInfo\":\{\"name\":\"[^\"]+\",\"version\":)\"[^\"]+\"" "$1<v>")))

(defn- rpc [method & [params id]]
  (json/write-str (cond-> {"jsonrpc" "2.0" "id" (or id 1) "method" method} params (assoc "params" params))))

(defn- tool [name arguments] (rpc "tools/call" {"name" name "arguments" arguments}))

(defn- cases
  "[name caller request], a request's `%u` replaced by a value unique to each
  server."
  []
  (let [deposit (fn [payload & [key]] (tool "banking-DepositMoney" (cond-> {"payload" payload} key (assoc "idempotency_key" key))))
        ok {"account_id" "ag-%u" "amount" 10}]
    (concat
     (for [who [:anonymous :nobody :reader :writer :admin :scoped :tenant :deposit-token :fast-token :event-token
                :revoked-token :wrong-secret :graphql-jwt :garbage :basic :four-parts]]
       ["tools/list" who {:body (rpc "tools/list")}])
     (for [[n body] {"initialize, no version" (rpc "initialize")
                     "initialize, an older version" (rpc "initialize" {"protocolVersion" "2024-11-05" "capabilities" {}})
                     "initialize, an unknown version" (rpc "initialize" {"protocolVersion" "1999-01-01"})
                     "initialize, params that aren't an object" (rpc "initialize" [1])
                     "ping" (rpc "ping" nil "a string id")
                     "ping, a null id" "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}"
                     "ping, an odd id" "{\"id\":{\"b\":1.50,\"a\":[]},\"method\":\"ping\"}"
                     "a notification" "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
                     "a tools/call notification" (json/write-str {"method" "tools/call" "params" {"name" "banking-DepositMoney"}})
                     "a response" "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"
                     "no method" "{\"jsonrpc\":\"2.0\",\"id\":7}"
                     "no method or id" "{}"
                     "a method that isn't a string" "{\"id\":7,\"method\":5}"
                     "an unknown method" (rpc "resources/list")
                     "a batch" "[]"
                     "a scalar" "5"
                     "an empty body" ""
                     "malformed JSON" "{\"jsonrpc\": \"2.0\",\n nope}"
                     "trailing characters" "{} x"
                     "tools/call without a name" (rpc "tools/call" {})
                     "tools/call without params" (rpc "tools/call")
                     "arguments that aren't an object" (tool "banking-DepositMoney" [1])
                     "no arguments" (rpc "tools/call" {"name" "banking-DepositMoney"})
                     "null arguments" (tool "banking-DepositMoney" nil)
                     "a payload that is text" (tool "banking-DepositMoney" {"payload" "{}"})
                     "a key that isn't a string" (tool "banking-DepositMoney" {"payload" ok "idempotency_key" 5})
                     "a payload off the schema" (deposit {"account_id" "ag-%u"})
                     "a reserved key" (deposit ok "skilj-deadline:x")
                     "a key too long" (deposit ok (apply str (repeat 256 "k")))
                     "an amount refused" (deposit {"account_id" "ag-%u" "amount" 0})
                     "a quote in a reason" (tool "banking-WithdrawMoney" {"payload" {"account_id" "ag-%u \"é\n" "amount" 5}})
                     "an unmarked command" (tool "banking-WithdrawMoneyFast" {"payload" ok})
                     "another context's command" (tool "courses-OpenCourse" {"payload" {}})
                     "a name without a context" (tool "nope" {})}]
       [n :writer {:body body}])
     [["a deposit" :writer {:body (deposit ok "k-%u")}]
      ["the same deposit" :writer {:body (deposit ok "k-%u")}]
      ["a null key" :writer {:body (tool "banking-DepositMoney" {"payload" ok "idempotency_key" nil})}]
      ["a withdrawal" :writer {:body (tool "banking-WithdrawMoney" {"payload" {"account_id" "ag-%u" "amount" 20}})}]
      ["a withdrawal over the balance" :writer {:body (tool "banking-WithdrawMoney" {"payload" {"account_id" "ag-%u" "amount" 1}})}]
      ["a deposit by an admin" :admin {:body (deposit ok)}]
      ["a deposit by a reader" :reader {:body (deposit ok)}]
      ["a deposit by nobody" :nobody {:body (deposit ok)}]
      ["a deposit by a scoped grant" :scoped {:body (deposit ok)}]
      ["a deposit by its token" :deposit-token {:body (deposit ok "k-%u")}]
      ["the same deposit by its token" :deposit-token {:body (deposit ok "k-%u")}]
      ["a reserved key by a token" :deposit-token {:body (deposit ok "skilj-approval:x")}]
      ["a payload off the schema by a token" :deposit-token {:body (deposit {})}]
      ["another command by a token" :deposit-token {:body (tool "banking-WithdrawMoney" {"payload" ok})}]
      ["an unmarked command by its token" :fast-token {:body (tool "banking-WithdrawMoneyFast" {"payload" ok})}]
      ["a tenant's deposit" :tenant {:body (tool "agent_tenant-DepositMoney" {"payload" ok})}]
      ["the template's deposit by a tenant" :tenant {:body (deposit ok)}]
      ["an Origin" :writer {:headers {"origin" "https://a.example"} :body (rpc "ping")}]
      ["an Origin, anonymous" :anonymous {:headers {"origin" "https://a.example"} :body (rpc "ping")}]
      ["a protocol version" :writer {:headers {"mcp-protocol-version" "2025-06-18"} :body (rpc "ping")}]
      ["an unknown protocol version" :writer {:headers {"mcp-protocol-version" "2026-07-28"} :body (rpc "ping")}]
      ["an unknown protocol version, anonymous" :anonymous {:headers {"mcp-protocol-version" "x"} :body (rpc "ping")}]
      ["malformed JSON, anonymous" :anonymous {:body "{"}]
      ["a body at the limit" :anonymous {:body (apply str (repeat (* 2 1024 1024) " "))}]
      ["a body over the limit" :anonymous {:body (apply str (repeat (inc (* 2 1024 1024)) " "))}]]
     (for [m ["GET" "HEAD" "DELETE" "PUT" "PATCH" "OPTIONS"]]
       [(str m " /v1/mcp") :writer {:method m}])
     (for [m ["GET" "HEAD" "POST"]]
       [(str m " the metadata") :anonymous {:method m :path "/.well-known/oauth-protected-resource/v1/mcp"
                                            :headers {"origin" "https://a.example"}}])
     [["the metadata at the root" :anonymous {:method "GET" :path "/.well-known/oauth-protected-resource"}]
      ["approval on" :sql "INSERT INTO bc_banking.command_approval_policies (command_type_name, deadline_seconds,
                           allow_self_approval) VALUES ('WithdrawMoney', 3600, false)"]
      ["a command that needs approval" :writer {:body (tool "banking-WithdrawMoney" {"payload" {"account_id" "ag-%u" "amount" 1}})}]
      ["archived" :sql "UPDATE bounded_contexts SET status = 'archived' WHERE name = 'agent_tenant'"]
      ["an archived context's deposit" :tenant {:body (tool "agent_tenant-DepositMoney" {"payload" ok})}]])))

(defn- written
  "What the server's commands left, without what each makes up."
  [ds unique]
  (vec (for [context ["banking" "agent_tenant"]
             row (db/query ds [(str "SELECT event_type_name, payload, metadata_client_id FROM " (db/schema-ident context)
                                    ".events WHERE payload LIKE ? ORDER BY sequence") (str "%" unique "%")])]
         [context (mask (pr-str (into (sorted-map) row)))])))

(defn -main [url rust-url skilj-dir secret]
  (let [constant (partial @#'gc/demo-constant (slurp (str skilj-dir "/skilj-demo/src/bin/server.rs")))
        endpoint (str rust-url "/v1/mcp")
        [kid issuer audience pem] (map constant ["TEST_KID" "TEST_ISSUER" "TEST_AUDIENCE" "TEST_PRIVATE_KEY_PEM"])
        jwks (@#'gc/serve-jwks (constant "TEST_MODULUS_N") (constant "TEST_EXPONENT_E") kid)
        for-graphql (@#'gc/signer pem kid issuer audience)
        for-endpoint (@#'gc/signer pem kid issuer endpoint)
        gql (fn [jwt query]
              (let [r (gs/post (str rust-url "/graphql") jwt query)]
                (when (get r "errors") (throw (ex-info (str "setup failed: " query) r)))
                (get r "data")))
        _ (gql nil (str "mutation { createSuperadmin(bootstrapSecret: \"" secret "\", name: \"Super\", externalSubject: \"agent-super\") { id } }"))
        super (for-graphql "agent-super")
        role (fn [subject & [level scope]]
               (let [id (get-in (gql super (str "mutation { createRole(name: \"" subject "\", superadmin: false, externalSubject: \"" subject "\") { id } }"))
                                ["createRole" "id"])]
                 (when level
                   (gql super (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"banking\", level: " level
                                   ", canReadSensitive: false" (when scope (str ", scope: \"" scope "\"")) ") { level } }")))
                 id))
        _ (role "agent-nobody") _ (role "agent-reader" "READ") _ (role "agent-writer" "WRITE")
        _ (role "agent-admin" "ADMIN") _ (role "agent-scoped" "WRITE" "ann")
        tenant (role "agent-tenant")
        app (skilj/start! {:database-url url :client-id "agent-conformance" :background? false
                           :contexts {"banking" banking/context}
                           :identity-provider {:jwks-url (:url jwks) :issuer issuer :audiences [audience]}
                           :agent-endpoint {:url endpoint}})
        _ (gql super (str "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"agent_tenant\", roleId: \""
                          tenant "\", level: WRITE, canReadSensitive: false) { __typename } }"))
        server (skilj/start-rest-server! app {:host "127.0.0.1"})
        clj-url (str "http://127.0.0.1:" (:port server))
        command-token #(:credential (skilj/create-command-token! app "banking" %))
        deposit-token (command-token "DepositMoney")
        revoked (command-token "DepositMoney")
        _ (skilj/revoke-token! app (first (str/split revoked #"\.")))
        callers {:nobody (for-endpoint "agent-nobody") :reader (for-endpoint "agent-reader") :writer (for-endpoint "agent-writer")
                 :admin (for-endpoint "agent-admin") :scoped (for-endpoint "agent-scoped") :tenant (for-endpoint "agent-tenant")
                 :deposit-token deposit-token :fast-token (command-token "WithdrawMoneyFast")
                 :event-token (:credential (skilj/create-external-event-token! app "banking" "MoneyDeposited"))
                 :revoked-token revoked :wrong-secret (str (first (str/split deposit-token #"\.")) ".wrong")
                 :graphql-jwt (for-graphql "agent-writer") :garbage "a.b.c" :four-parts "a.b.c.d"}
        failures (atom 0)
        compared (atom 0)
        report (fn [name rust clj]
                 (swap! compared inc)
                 (println (if (= rust clj) "  same " "  DIFF ") name)
                 (when (and (= rust clj) (System/getenv "SHOW_ANSWERS")) (println "    " (pr-str rust)))
                 (when (not= rust clj)
                   (swap! failures inc)
                   (println "    rust:   " (let [s (pr-str rust)] (subs s 0 (min 1500 (count s)))))
                   (println "    clojure:" (let [s (pr-str clj)] (subs s 0 (min 1500 (count s)))))))]
    (try
      (doseq [[n who request] (cases)]
        (if (= :sql who)
          (db/execute! (:ds app) [request])
          (let [authorization (case who :anonymous nil :basic "Basic dTpw" (str "Bearer " (callers who)))
                answer (fn [base unique]
                         (-> (send! base (-> request
                                             (update :body #(some-> % (str/replace "%u" unique)))
                                             (update :headers #(cond-> (merge {"content-type" "application/json"} %)
                                                                 authorization (assoc "authorization" authorization)))))
                             (update :body mask)))]
            (report (str (name who) ": " n) (answer rust-url "ZR") (answer clj-url "ZC")))))
      (report "agent-tool-definitions lists what tools/list answers"
              (get-in (json/read-str (:body (send! rust-url {:headers {"authorization" (str "Bearer " (callers :writer))}
                                                             :body (rpc "tools/list")})))
                      ["result" "tools"])
              (json/read-str (json/write-str (skilj/agent-tool-definitions {"banking" banking/context}))))
      (let [rust (written (:ds app) "ZR")]
        (report (str "the " (count rust) " events written") rust (written (:ds app) "ZC")))
      (finally
        ((:stop server))
        (skilj/stop! app)
        ((:stop jwks))))
    (println @compared "compared," @failures "differ")
    (System/exit (if (zero? @failures) 0 1))))
