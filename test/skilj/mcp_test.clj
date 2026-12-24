(ns skilj.mcp-test
  "The debugging MCP server: the protocol, redaction and scrubbing without a
  database, and against a real Postgres (see skilj.integration-test) what only
  an application's own types show - blind tags derived with the right key, a
  wrong one, none, a rotated one; replays involving sensitive fields; a decide
  that throws; and that nothing is written. Conformance with skilj (Rust),
  answer by answer, is scripts/mcp-conformance.sh."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.blind :as blind]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.graphql-test :as gt]
            [skilj.json :as json]
            [skilj.mcp :as mcp])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream StringWriter)
           (java.nio.charset StandardCharsets)))

;; --- the protocol --------------------------------------------------------------------

(def ^:private echo
  {:name "echo"
   :description "answers its arguments"
   :input-schema {"type" "object" "properties" {"say" {"type" "string"}}}
   :call (fn [{:strs [say]}]
           (case say
             nil (throw (#'mcp/invalid-arguments "say is required"))
             "fail" (throw (#'mcp/failed "it failed with secret-password-1" {"code" "x"}))
             "refuse" (throw (ex-info "x" {:skilj/error :no-decider}))
             "throw" (throw (ArithmeticException. "decide divided by zero near secret-password-1"))
             "plain" 42
             {"said" say}))})

(def ^:private test-server
  {:name "skilj" :version "t" :instructions "use it"
   :scrub #(str/replace % "secret-password-1" "***")
   :tools [echo]})

(defn- exchange
  "Sends `lines` (strings, or bytes sent as they are) to the test server:
  every line it wrote, parsed."
  [lines]
  (let [in (ByteArrayOutputStream.)
        out (ByteArrayOutputStream.)]
    (doseq [line lines]
      (.write in ^bytes (if (bytes? line) line (.getBytes (str line "\n") StandardCharsets/UTF_8))))
    (mcp/serve! test-server (ByteArrayInputStream. (.toByteArray in)) out)
    (mapv json/read-str (str/split-lines (String. (.toByteArray out) StandardCharsets/UTF_8)))))

(defn- rpc [id method & [params]]
  (json/write-str (cond-> {"jsonrpc" "2.0" "id" id "method" method} params (assoc "params" params))))

(defn- say [id what]
  (rpc id "tools/call" {"name" "echo" "arguments" (if (some? what) {"say" what} {})}))

(deftest initialize-answers-the-clients-version-when-supported-and-the-newest-otherwise
  (let [[older unknown none] (exchange [(rpc 1 "initialize" {"protocolVersion" "2024-11-05"})
                                        (rpc 2 "initialize" {"protocolVersion" "1999-01-01"})
                                        (rpc 3 "initialize")])]
    (is (= {"protocolVersion" "2024-11-05" "capabilities" {"tools" {}}
            "serverInfo" {"name" "skilj" "version" "t"} "instructions" "use it"}
           (get older "result")))
    (is (= "2025-11-25" (get-in unknown ["result" "protocolVersion"]) (get-in none ["result" "protocolVersion"])))))

(deftest tools-are-listed-and-called
  (let [[listed said plain] (exchange [(rpc 1 "tools/list") (say 2 "hi") (say 3 "plain")])]
    (is (= [{"name" "echo" "description" "answers its arguments"
             "inputSchema" {"type" "object" "properties" {"say" {"type" "string"}}}}]
           (get-in listed ["result" "tools"])))
    (is (= {"content" [{"type" "text" "text" "{\n  \"said\": \"hi\"\n}"}]
            "structuredContent" {"said" "hi"} "isError" false}
           (get said "result")))
    (is (= {"result" 42} (get-in plain ["result" "structuredContent"])) "a value that isn't an object is wrapped")))

(deftest protocol-errors-have-their-json-rpc-codes
  (let [answers (exchange [(rpc 1 "nothing")
                           "{\"jsonrpc\": "
                           (rpc 2 "tools/call" {"name" "nope"})
                           (rpc 3 "tools/call" {"name" "echo" "arguments" [1]})
                           (say 4 nil)
                           (rpc 5 "tools/call" {})
                           "[1]"
                           "{\"jsonrpc\":\"2.0\",\"id\":6}"
                           "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
                           "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}"
                           ""
                           (rpc 7 "ping")])]
    (is (= [[1 -32601 "method not found: nothing"]
            [nil -32700 "parse error: EOF while parsing a value at line 1 column 12"]
            [2 -32602 "unknown tool nope; the tools are echo"]
            [3 -32602 "the arguments of echo are a JSON object"]
            [4 -32602 "echo: say is required"]
            [5 -32602 "tools/call needs the tool's name"]
            [nil -32600 "invalid request: a message is a JSON object (batches aren't supported)"]
            [6 -32600 "invalid request: no method"]]
           (mapv (fn [a] [(get a "id") (get-in a ["error" "code"]) (get-in a ["error" "message"])]) (butlast answers))))
    (is (= {"jsonrpc" "2.0" "id" 7 "result" {}} (last answers)) "notifications, responses and blank lines get nothing")))

(deftest a-tool-that-fails-answers-an-error-result-scrubbed
  (let [[failed refused threw after] (exchange [(say 1 "fail") (say 2 "refuse") (say 3 "throw") (say 4 "again")])]
    (is (= {"error" "it failed with ***" "code" "x"} (get-in failed ["result" "structuredContent"])))
    (is (true? (get-in failed ["result" "isError"])))
    (is (not (str/includes? (json/write-str failed) "secret-password-1")))
    (is (= "no_decider_registered" (get-in refused ["result" "structuredContent" "code"])))
    (is (= "this CommandType has no decide() registered in the running process"
           (get-in refused ["result" "structuredContent" "error"])))
    (is (some? (get-in refused ["result" "structuredContent" "hint"])))
    (testing "what the tool's code throws is an error result, and serving goes on"
      (is (= "echo threw java.lang.ArithmeticException: decide divided by zero near ***"
             (get-in threw ["result" "structuredContent" "error"])))
      (is (str/includes? (get-in threw ["result" "structuredContent" "hint"]) "nothing was written"))
      (is (= {"said" "again"} (get-in after ["result" "structuredContent"]))))))

(deftest a-line-that-isnt-utf8-is-a-parse-error-and-serving-goes-on
  (let [bad (byte-array (concat (.getBytes "{\"a\":\"" StandardCharsets/UTF_8) [(unchecked-byte 0xc3) (unchecked-byte 0x28)]
                                (.getBytes "\"}\n" StandardCharsets/UTF_8)))
        overlong (byte-array [(unchecked-byte 0xe0) (unchecked-byte 0x80) (unchecked-byte 0x80) 10])
        cut (byte-array [(unchecked-byte 0x41) (unchecked-byte 0xf0) (unchecked-byte 0x9f)])
        answers (exchange [bad overlong (rpc 1 "ping") cut])]
    (is (= ["parse error: the line isn't UTF-8 (invalid utf-8 sequence of 1 bytes from index 6)"
            "parse error: the line isn't UTF-8 (invalid utf-8 sequence of 1 bytes from index 0)"
            nil
            "parse error: the line isn't UTF-8 (incomplete utf-8 byte sequence from index 1)"]
           (mapv #(get-in % ["error" "message"]) answers)))
    (is (= {} (get-in answers [2 "result"])))))

;; --- redaction and scrubbing ---------------------------------------------------------

(deftest nested-and-top-level-leaves-get-their-markers
  (let [payload (json/write-str {"email" "ciphertext-of-the-email" "customer_id" "c1"
                                 "address" {"street" "Main 1" "city" "Utrecht"}
                                 "note" "plain private note" "absent_is_kept" nil "blob" {"$blob" "abc"}})
        redacted (mcp/redact-payload payload ["email" "address.street" "absent_is_kept" "missing"]
                                     ["note" "address.city"])]
    (is (= {"email" mcp/sensitive-marker "customer_id" "c1"
            "address" {"street" mcp/sensitive-marker "city" mcp/private-marker}
            "note" mcp/private-marker "absent_is_kept" nil "blob" {"$blob" "abc"}}
           redacted))
    (is (= "[redacted: a payload that isn't JSON]" (mcp/redact-payload "{" [] [])))
    (is (= [1 2] (mcp/redact-payload "[1,2]" [] [])) "nothing to redact")
    (is (= "[redacted: a payload that isn't a JSON object]" (mcp/redact-payload "[1,2]" ["a"] [])))
    (is (= "[redacted: a payload whose declared field could not be resolved]"
           (mcp/redact-payload "{\"address\":\"Main 1, Utrecht\"}" [] ["address.city"])))
    (is (= {"address" nil} (mcp/redact-payload "{\"address\":null}" [] ["address.city"])))))

(deftest the-database-password-is-scrubbed
  (testing "a password parameter is found by its decoded name, and redacted as written whatever its length"
    (let [message (mcp/redact-database-password
                   "cannot reach postgres://u@h/d?sslmode=disable&p%61ss%77ord=a%2Bb+c&x=1 (a+b c)"
                   "postgres://u@h/d?p%61ss%77ord=a%2Bb+c")]
      (is (not (str/includes? message "a%2Bb")) message)
      (is (str/includes? message "p%61ss%77ord=***") message))
    (is (empty? (:parameters (#'mcp/url-secrets "postgres://u@h/d?pass+word=x")))))
  (testing "the user information's password, as written and percent-decoded"
    (let [url "postgres://app:p%40ss-word-long@127.0.0.1:5432/app"
          message (mcp/redact-database-password
                   (str "connecting to " url " failed; password p@ss-word-long refused") url)]
      (is (not (str/includes? message "p%40ss-word-long")) message)
      (is (not (str/includes? message "p@ss-word-long")) message)
      (is (str/includes? message "postgres://app:***@127.0.0.1") message))
    (is (= "plain message" (mcp/redact-database-password "plain message" "postgres://app@h/d")))
    (is (= "a short pw stays, but not in :***@ or password=***"
           (mcp/redact-database-password "a short pw stays, but not in :pw@ or password=pw" "postgres://u:pw@h/d")))))

;; --- the command line ----------------------------------------------------------------

(def ^:private amount-schema
  {"type" "object" "properties" {"account_id" {"type" "string"} "amount" {"type" "integer"}}
   "required" ["account_id" "amount"]})

(defn- run [args config & [env]]
  (let [out (ByteArrayOutputStream.)
        err (StringWriter.)
        status (mcp/run args config {:env (or env {}) :in (ByteArrayInputStream. (byte-array 0)) :out out :err err})]
    [status (String. (.toByteArray out) StandardCharsets/UTF_8) (str err)]))

(deftest the-command-line
  (let [contexts {"bank" {:event-types [{:name "Deposited" :schema amount-schema}]
                          :command-types [{:name "Deposit" :schema amount-schema :agent-callable true
                                           :description "Deposits." :decide (fn [_ _ _] (skilj/accept))}
                                          {:name "Unmarked" :schema amount-schema :decide (fn [_ _ _] (skilj/accept))}]}}]
    (let [[status _ err] (run ["--help"] {})]
      (is (= 0 status))
      (is (str/starts-with? err "usage: mcp")))
    (let [[status _ err] (run ["--verbose"] {})]
      (is (= 2 status))
      (is (str/starts-with? err "mcp: unknown argument --verbose\n\nusage: mcp")))
    (let [missing (str (System/getProperty "java.io.tmpdir") "/skilj-mcp-no-local-data-" (random-uuid))
          [status _ err] (run ["--local"] {} {"SKILJ_LOCAL_DATA_DIR" missing})]
      (is (= 2 status))
      (is (= (str "mcp: local mode's server isn't running on " missing "; start the application in local mode first"
                  " (this server starts and stops nothing)\n")
             err)))
    (is (= 2 (first (run ["agent-tools" "--local"] {}))))
    (let [[status _ err] (run [] {})]
      (is (= 2 status))
      (is (str/starts-with? err "mcp: set DATABASE_URL, or pass --local to use local mode's running server\n")))
    (testing "agent-tools prints the marked command types' definitions, connecting to nothing"
      (let [[status out] (run ["agent-tools"] {:contexts contexts})]
        (is (= 0 status))
        (is (= (skilj/agent-tool-definitions contexts) (json/read-str out)))
        (is (= ["bank-Deposit"] (mapv #(get % "name") (json/read-str out))))))
    (testing "a marked command type that can't be a tool"
      (let [recursive {"$defs" {"T" {"type" "object" "properties" {"children" {"type" "array" "items" {"$ref" "#/$defs/T"}}}}}
                       "$ref" "#/$defs/T"}
            [status out err] (run ["agent-tools"] {:contexts (assoc-in contexts ["bank" :command-types 0 :schema] recursive)})]
        (is (= [1 ""] [status out]))
        (is (str/starts-with? err "mcp agent-tools:") err)
        (is (str/includes? err "bank-Deposit") err)))
    (testing "a database it can't reach, its password kept out"
      (let [[status _ err] (run [] {} {"DATABASE_URL" "postgres://u:secret-password-1@127.0.0.1:1/x"})]
        (is (= 1 status))
        (is (str/starts-with? err "mcp: could not connect to the database: ") err)
        (is (not (str/includes? err "secret-password-1")) err)))))

;; --- against a database --------------------------------------------------------------

(defmacro ^:private with-database [& body]
  `(gt/fresh-database (fn [] ~@body)))

(def ^:private key-1 (apply str (repeat 64 "1")))
(def ^:private key-2 (apply str (repeat 64 "2")))

(def ^:private customer-schema
  {"type" "object" "properties" {"customer_id" {"type" "string"} "email" {"type" "string"} "name" {"type" "string"}}
   "required" ["customer_id" "email" "name"]})

(def ^:private note-schema
  {"type" "object" "properties" {"customer_id" {"type" "string"} "text" {"type" "string"}} "required" ["customer_id"]})

(def ^:private email-tag {:key "email" :field "email" :blind true})

(def ^:private shop
  {:blind-tags [{:tag-key "email" :normalize blind/email :normalizer-version 1 :erasure :keep}]
   :event-types [{:name "Registered" :schema customer-schema
                  :tag-mappings [{:key "customer" :field "customer_id"} email-tag]
                  :sensitive-fields [{:field "name" :subject-key "customer" :subject-field "customer_id"}]}
                 {:name "Noted" :schema note-schema :tag-mappings [{:key "customer" :field "customer_id"}]}]
   :command-types [{:name "Register" :schema customer-schema
                    :tag-mappings [{:key "customer" :field "customer_id"} email-tag]
                    :consistency-query [{:event-types ["Registered"] :tag-mappings [email-tag]}]
                    :decide (fn [p events _]
                              (if (seq events)
                                (skilj/reject "email_taken" "that email is taken")
                                (skilj/accept (skilj/event "Registered" p))))}
                   {:name "Note" :schema note-schema :tag-mappings [{:key "customer" :field "customer_id"}]
                    :decide (fn [p _ _] (skilj/accept (skilj/event "Noted" p)))}
                   {:name "Confide" :schema note-schema :tag-mappings [{:key "customer" :field "customer_id"}]
                    :sensitive-fields [{:field "text" :subject-key "customer" :subject-field "customer_id"}]
                    :decide (fn [p _ _] (skilj/accept (skilj/event "Noted" (dissoc p :text))))}
                   {:name "Explode" :schema note-schema :tag-mappings [{:key "customer" :field "customer_id"}]
                    :decide (fn [_ _ _] (/ 1 0))}]})

(defn- start! [blind-index-key & [previous]]
  (skilj/start! {:datasource (db/datasource gt/*url*) :background? false
                 :key-provider (enc/key-file-provider (str (System/getProperty "java.io.tmpdir") "/skilj-mcp-test-"
                                                           (hash gt/*url*) ".json"))
                 :blind-index-key blind-index-key :previous-blind-index-keys previous
                 :contexts {"shop" shop}}))

(defn- tool
  "Calls `name` on a server for `config` over a read-only pool: the call's
  structuredContent, or its JSON-RPC error."
  [config name arguments]
  (let [ds (db/datasource gt/*url* {:read-only? true})]
    (try
      (let [answer (mcp/handle-message (mcp/server ds config)
                                       {"jsonrpc" "2.0" "id" 1 "method" "tools/call"
                                        "params" {"name" name "arguments" arguments}})]
        (or (get answer "error") (get-in answer ["result" "structuredContent"])))
      (finally (db/close-datasource ds)))))

(defn- register [email & [customer]]
  {"bounded_context" "shop" "command_type" "Register"
   "payload" {"customer_id" (or customer "c9") "email" email "name" "Nina"}})

(defn- counts [ds]
  (db/query-one ds ["SELECT (SELECT count(*) FROM bc_shop.events) AS events,
                            (SELECT count(*) FROM bc_shop.commands) AS commands,
                            (SELECT count(*) FROM bc_shop.blind_tags WHERE key_fingerprint IS NOT NULL) AS fingerprints"]))

(deftest the-pool-is-read-only
  (with-database
    (let [ds (db/datasource gt/*url* {:read-only? true})]
      (try
        (doseq [sql ["CREATE TABLE nope (id int)" "CREATE SCHEMA nope"]]
          (is (= "25006" (try (db/execute! ds [sql]) nil
                              (catch java.sql.SQLException e (.getSQLState e))))
              sql))
        (finally (db/close-datasource ds))))))

(deftest blind-tags-are-derived-only-as-stored
  (with-database
    (let [app (start! key-1)]
      (try
        (skilj/submit! app "shop" "Register" {:customer_id "c1" :email "Ann@Example.com" :name "Ann"})
        (skilj/submit! app "shop" "Note" {:customer_id "c2" :text "hi"})
        (let [before (counts (:ds app))]
          (testing "the right key: the history decide sees"
            (let [h (tool {:contexts {"shop" shop} :blind-index-key key-1} "command_history" (register "ann@example.com"))]
              (is (true? (get h "exact")))
              (is (= [] (get h "underivable_tags")))
              (is (= "registered consistency_query()" (get h "query_source")))
              (is (= [0] (mapv #(get % "sequence") (get h "events"))))
              (is (= mcp/sensitive-marker (get-in h ["events" 0 "payload" "name"])))
              (is (re-matches #"[0-9a-f]{64}" (get-in h ["query" 0 "tags" 0 "value"])))))
          (testing "another key"
            (let [h (tool {:contexts {"shop" shop} :blind-index-key key-2} "command_history" (register "ann@example.com"))]
              (is (false? (get h "exact")))
              (is (= [{"key" "email"
                       "reason" (str "the stored blind tag doesn't match this application's: blind tag `email` of"
                                     " bounded context `shop` was hashed with a different blind_index_key than this"
                                     " process's")}]
                     (get h "underivable_tags")))
              (is (= [{"event_types" ["Registered"] "tags" [] "latest" nil}] (get h "query"))
                  "read without the tag: broader than what decide sees")
              (is (= [0] (mapv #(get % "sequence") (get h "events"))))))
          (testing "no key"
            (let [h (tool {:contexts {"shop" shop}} "command_history" (register "ann@example.com"))]
              (is (= ["email"] (mapv #(get % "key") (get h "underivable_tags"))))
              (is (str/starts-with? (get-in h ["underivable_tags" 0 "reason"]) "no key:"))))
          (testing "a type this application doesn't declare the blind tag for"
            (let [h (tool {:contexts {"shop" (dissoc shop :blind-tags)} :blind-index-key key-1} "command_history"
                          (register "ann@example.com"))]
              (is (= "this application declares no BlindTag for this key in this bounded context"
                     (get-in h ["underivable_tags" 0 "reason"])))))
          (testing "replay is refused for a blind tag it can't derive"
            (let [r (tool {:contexts {"shop" shop}} "replay_command" (register "ann@example.com"))]
              (is (false? (get r "replayed")))
              (is (str/starts-with? (get r "reason") "a blind tag of the command can't be derived as stored"))))
          (testing "a blind tag nothing stored is derived with the configured key"
            (let [config {:contexts {"shop" (-> shop
                                                (update :blind-tags conj {:tag-key "phone" :normalize blind/compact-uppercase
                                                                          :normalizer-version 1 :erasure :keep})
                                                (update-in [:command-types 0 :consistency-query] conj
                                                           {:event-types ["Registered"]
                                                            :tag-mappings [{:key "phone" :field "name" :blind true}]}))}
                          :blind-index-key key-1}
                  h (tool config "command_history" (register "ann@example.com"))]
              (is (true? (get h "exact")))
              (is (= 2 (count (get h "query"))))))
          (is (= before (counts (:ds app))) "nothing was written")
          (testing "a stored tag without a fingerprint"
            (db/execute! (:ds app) ["UPDATE bc_shop.blind_tags SET key_fingerprint = NULL"])
            (let [h (tool {:contexts {"shop" shop} :blind-index-key key-1} "command_history" (register "ann@example.com"))]
              (is (str/starts-with? (get-in h ["underivable_tags" 0 "reason"])
                                    "the stored blind tag has no key fingerprint recorded"))
              (is (= 0 (:fingerprints (counts (:ds app)))) "and the server didn't record one"))))
        (finally (skilj/stop! app))))
    (testing "a rotated key, read with the previous one"
      (skilj/stop! (start! key-1))
      (let [app (start! key-2 [key-1])]
        (try
          (let [h (tool {:contexts {"shop" shop} :blind-index-key key-2 :previous-blind-index-keys [key-1]}
                        "command_history" (register "ann@example.com"))]
            (is (true? (get h "exact")))
            (is (= [0] (mapv #(get % "sequence") (get h "events")))))
          (let [h (tool {:contexts {"shop" shop} :blind-index-key key-1} "command_history" (register "ann@example.com"))]
            (is (= (str "the stored blind tag doesn't match this application's: blind tag `email` of bounded context"
                        " `shop` is at key generation 1, and this process has no blind_index_key for it")
                   (get-in h ["underivable_tags" 0 "reason"]))))
          (finally (skilj/stop! app)))))))

(deftest replays-never-show-what-is-sensitive
  (with-database
    (let [app (start! key-1)
          config {:contexts {"shop" shop} :blind-index-key key-1}]
      (try
        (skilj/submit! app "shop" "Register" {:customer_id "c1" :email "ann@example.com" :name "Ann"})
        (skilj/submit! app "shop" "Note" {:customer_id "c2" :text "hi"})
        (let [before (counts (:ds app))]
          (testing "a sensitive history"
            (let [r (tool config "replay_command" (register "ann@example.com"))]
              (is (false? (get r "replayed")))
              (is (= [{"event_type" "Registered" "field" "name"}] (get r "sensitive_fields")))
              (is (= [0] (mapv #(get % "sequence") (get-in r ["history" "events"]))))
              (is (not (str/includes? (json/write-str r) "Ann\"")))))
          (testing "an accepted decision whose event is sensitive: no events shown"
            (let [r (tool config "replay_command" (register "new@example.com" "c3"))]
              (is (= {"replayed" true "outcome" "accepted" "events" nil "matching_events" []}
                     (dissoc r "note")))
              (is (str/includes? (get r "note") "the events aren't shown"))))
          (testing "a sensitive command type"
            (let [r (tool config "replay_command" {"bounded_context" "shop" "command_type" "Confide"
                                                   "payload" {"customer_id" "c4" "text" "x"}})]
              (is (false? (get r "replayed")))
              (is (= [{"command_type" "Confide" "field" "text"}] (get r "sensitive_fields")))))
          (testing "an accepted decision"
            (let [r (tool config "replay_command" {"bounded_context" "shop" "command_type" "Note"
                                                   "payload" {"customer_id" "c2" "text" "again"}})]
              (is (= {"replayed" true "outcome" "accepted"
                      "events" [{"event_type" "Noted" "tags" [{"key" "customer" "value" "c2"}]
                                 "payload" {"customer_id" "c2" "text" "again"}}]}
                     (dissoc r "matching_events")))
              (is (= [1] (mapv #(get % "sequence") (get r "matching_events"))))))
          (testing "a decide that throws is an error result, and the server goes on"
            (let [r (tool config "replay_command" {"bounded_context" "shop" "command_type" "Explode"
                                                   "payload" {"customer_id" "c2"}})]
              (is (= "replay_command threw java.lang.ArithmeticException: Divide by zero" (get r "error")))))
          (is (= before (counts (:ds app))) "nothing was written"))
        (finally (skilj/stop! app))))))

(deftest reconciliation-state-previews-what-startup-would-do
  (with-database
    (skilj/stop! (start! key-1))
    (let [config {:contexts {"shop" shop} :blind-index-key key-1}]
      (testing "an application whose declarations match what is stored"
        (let [r (tool config "reconciliation_state" {})]
          (is (= "what startup would do now, not a record of what the running instance did" (get r "preview")))
          (is (false? (get r "has_errors")))
          (is (= {"verdict" "up_to_date" "summary" "nothing"} (get r "preflight")))
          (is (= #{"encryption_master_key_not_configured"} (set (map #(get % "code") (get r "findings"))))
              "errors and warnings only: no key provider for the sensitive fields")))
      (testing "one whose declaration startup would refuse"
        (let [narrowed (update-in shop [:event-types 1] assoc :schema {"type" "object"
                                                                       "properties" {"customer_id" {"type" "integer"}}})
              r (tool (assoc-in config [:contexts "shop"] narrowed) "reconciliation_state" {})
              f (first (filter #(= "schema_incompatible" (get % "code")) (get r "findings")))]
          (is (true? (get r "has_errors")))
          (is (= {"severity" "error" "code" "schema_incompatible" "bounded_context" "shop" "kind" "event_type"
                  "name" "Noted" "fields" ["customer_id"]
                  "message" (str "event type Noted in bounded context shop: this schema change is not backwards"
                                 " compatible: field customer_id: type changed")}
                 (dissoc f "hint" "guide"))
              (pr-str (get r "findings"))))))))
