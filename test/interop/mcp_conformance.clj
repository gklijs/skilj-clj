(ns interop.mcp-conformance
  "Sends the same lines to skilj's debugging MCP server (the Rust demo's `mcp`
  binary) and to skilj-clj's (`skilj.mcp/run` with the demo's banking and
  courses contexts), on the same database, and compares what each writes back,
  byte for byte. Run by scripts/mcp-conformance.sh, after the Rust demo server
  provisioned the database.

    clojure -M:test -m interop.mcp-conformance <database url> <rust mcp binary>

  Before the cases it writes their data with skilj-clj: banking and courses
  history, a `vault` context neither server declares (sensitive, private,
  nested private, blob and blind fields, an external event, a retraction and a
  doubt), and `bank2` and `bank3`, banking's tenants, `bank3` archived."
  (:require [clojure.string :as str]
            [interop.banking :as banking]
            [interop.courses :as courses]
            [skilj.blind :as blind]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.json :as json]
            [skilj.mcp :as mcp])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream StringWriter)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent TimeUnit)))

;; --- the data ------------------------------------------------------------------------

(defn- object-schema [properties required]
  (json/write-str {"$schema" "https://json-schema.org/draft/2020-12/schema" "type" "object"
                   "properties" properties "required" required}))

(def ^:private customer-tag {:key "customer" :field "customer_id"})

(def ^:private remark-schema
  "A nested field, as schemars writes one: a `$ref` into `definitions`."
  (json/write-str {"$schema" "https://json-schema.org/draft/2020-12/schema" "type" "object"
                   "properties" {"customer_id" {"type" "string"} "text" {"type" "string"}
                                 "address" {"$ref" "#/definitions/Address"}}
                   "required" ["text"]
                   "definitions" {"Address" {"type" "object" "properties" {"city" {"type" "string"}}}}}))

(def vault
  "A context neither MCP server declares, with every kind of protected field."
  {:retractions true :doubts true
   :blind-tags [{:tag-key "email" :normalize blind/email :normalizer-version 1 :erasure :keep}]
   :event-types
   [{:name "CustomerRegistered"
     :schema (object-schema {"customer_id" {"type" "string"} "email" {"type" "string"} "name" {"type" "string"}
                             "note" {"type" "string"}}
                            ["customer_id" "email" "name"])
     :tag-mappings [customer-tag {:key "email" :field "email" :blind true}]
     :sensitive-fields [{:field "name" :subject-key "customer" :subject-field "customer_id"}]
     :private-fields [{:field "note" :kind :own}]
     :external-creation-allowed true}
    {:name "DocumentFiled"
     :schema (object-schema {"customer_id" {"type" "string"} "doc" {"type" "object"}} ["customer_id" "doc"])
     :tag-mappings [customer-tag]
     :blob-fields [{:field "doc"}]}
    {:name "Remarked"
     :schema remark-schema
     :tag-mappings [customer-tag]
     :private-fields [{:field "address.city" :kind :own}]}]
   :command-types
   [{:name "RegisterCustomer"
     :schema (object-schema {"customer_id" {"type" "string"} "email" {"type" "string"} "name" {"type" "string"}
                             "note" {"type" "string"}}
                            ["customer_id" "email" "name"])
     :tag-mappings [customer-tag {:key "email" :field "email" :blind true}]
     :decide (fn [p _ _] (skilj/accept (skilj/event "CustomerRegistered" p)))}
    {:name "FileDocument"
     :schema (object-schema {"customer_id" {"type" "string"} "doc" {"type" "object"}} ["customer_id" "doc"])
     :tag-mappings [customer-tag]
     :blob-fields [{:field "doc"}]
     :decide (fn [p _ _] (skilj/accept (skilj/event "DocumentFiled" p)))}
    {:name "Remark"
     :schema remark-schema
     :tag-mappings [customer-tag]
     :decide (fn [p _ _] (skilj/accept (skilj/event "Remarked" p)))}
    {:name "Retract" :schema (object-schema {"position" {"type" "integer"}} ["position"])
     :decide (fn [{:keys [position]} _ _] (skilj/accept (skilj/retract position :wrong-data-submitted "typo")))}
    {:name "Doubt" :schema (object-schema {"position" {"type" "integer"}} ["position"])
     :decide (fn [{:keys [position]} _ _] (skilj/accept (skilj/doubt position "unsure")))}]})

(defn- accepted! [result]
  (when-not (#{:accepted :created} (:outcome result))
    (throw (ex-info "setup: not accepted" {:result result})))
  result)

(defn- setup!
  "Writes the cases' data, on top of what the Rust demo server registered."
  [url]
  (let [ds (db/datasource url)
        schemas (try (courses/stored-schemas ds "courses") (finally (db/close-datasource ds)))
        key-dir (doto (java.io.File/createTempFile "skilj-mcp-keys" "") (.delete) (.mkdirs))
        app (skilj/start! {:database-url url :client-id "mcp-conformance" :background? false
                           :key-provider (enc/key-file-provider (str key-dir "/master.json"))
                           :blind-index-key (apply str (repeat 64 "a"))
                           :contexts {"banking" banking/context
                                      "courses" (courses/context schemas)
                                      "vault" vault
                                      "bank2" banking/context
                                      "bank3" banking/context}})
        submit! (fn [context command payload] (accepted! (skilj/submit! app context command payload)))]
    (try
      (doseq [[command account amount] [["DepositMoney" "acc1" 100] ["WithdrawMoney" "acc1" 30] ["DepositMoney" "acc1" 5]
                                        ["DepositMoney" "acc2" 7] ["DepositMoney" "acc1" 1]]]
        (submit! "banking" command {:account_id account :amount amount}))
      (let [token (:credential (skilj/create-external-event-token! app "banking" "MoneyDeposited"))]
        (accepted! (skilj/submit-external-event! app token {:payload {:account_id "acc2" :amount 3}
                                                            :source-content "deposit 3" :source-context "teller"})))
      (submit! "courses" "OpenCourse" {:course_id "c1" :capacity 2})
      (submit! "courses" "OpenCourse" {:course_id "c2" :capacity 5})
      (submit! "courses" "EnrollStudentInCourse" {:student_id "s1" :course_id "c1"})
      (submit! "courses" "EnrollStudentInCourse" {:student_id "s2" :course_id "c1"})
      (submit! "courses" "DropCourse" {:student_id "s2" :course_id "c1"})
      (submit! "courses" "EnrollStudentInCourse" {:student_id "s1" :course_id "c2"})
      (submit! "vault" "RegisterCustomer" {:customer_id "k1" :email "Ann@Example.com" :name "Ann" :note "vip"})
      (let [doc (skilj/upload-blob! app "vault" "text/plain" "a filed document")]
        (submit! "vault" "FileDocument" {:customer_id "k2" :doc doc}))
      (submit! "vault" "Remark" {:customer_id "k2" :text "first" :address {:city "Utrecht"}})
      (submit! "vault" "Remark" {:customer_id "k2" :text "second" :address {:city "Delft"}})
      (submit! "vault" "Remark" {:text "nobody's"})
      (submit! "vault" "Remark" {:customer_id "k1" :text "for a customer with a sensitive history"})
      (let [{[{remark :sequence}] :events} (submit! "vault" "Remark" {:customer_id "k3" :text "retracted"})
            {[{doubted :sequence}] :events} (submit! "vault" "Remark" {:customer_id "k3" :text "doubted"})]
        (submit! "vault" "Retract" {:position remark})
        (submit! "vault" "Doubt" {:position doubted}))
      (let [token (:credential (skilj/create-external-event-token! app "vault" "CustomerRegistered"))]
        (accepted! (skilj/submit-external-event! app token {:payload {:customer_id "k4" :email "x@y.z" :name "Xavier"}
                                                            :source-content "Xavier, x@y.z" :source-context "crm"})))
      (submit! "bank2" "DepositMoney" {:account_id "t1" :amount 50})
      (submit! "bank3" "DepositMoney" {:account_id "t1" :amount 9})
      (skilj/catch-up-snapshots! app)
      (submit! "banking" "DepositMoney" {:account_id "acc1" :amount 2})
      ;; Banking's tenants, as createBoundedContextFromTemplate leaves them.
      (db/execute! (:ds app) ["UPDATE bounded_contexts SET template = 'banking', dispatch_template = 'banking'
                               WHERE name IN ('bank2', 'bank3')"])
      (db/execute! (:ds app) ["UPDATE bounded_contexts SET status = 'archived' WHERE name = 'bank3'"])
      (finally (skilj/stop! app)))))

;; --- the cases -----------------------------------------------------------------------

(defn- rpc [id method & [params]]
  (json/write-str (cond-> {"jsonrpc" "2.0" "id" id "method" method} params (assoc "params" params))))

(defn- call
  ([tool arguments] (call 1 tool arguments))
  ([id tool arguments] (rpc id "tools/call" (cond-> {"name" tool} (some? arguments) (assoc "arguments" arguments)))))

(defn- history [context command payload & [more]]
  (call "command_history" (merge {"bounded_context" context "command_type" command "payload" payload} more)))

(defn- replay [context command payload]
  (call "replay_command" {"bounded_context" context "command_type" command "payload" payload}))

(defn- cases
  "[name lines], each line a string or bytes, sent in one session."
  []
  (let [bad-utf8 (byte-array (concat (.getBytes "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"x\":\"" StandardCharsets/UTF_8)
                                     [(unchecked-byte 0xc3) (unchecked-byte 0x28)]
                                     (.getBytes "\"}\n" StandardCharsets/UTF_8)))
        truncated-utf8 (byte-array (concat (.getBytes "{\"a\":\"" StandardCharsets/UTF_8)
                                           [(unchecked-byte 0xe2) (unchecked-byte 0x82)]))
        acc1 {"account_id" "acc1" "amount" 5}]
    (concat
     ;; The protocol.
     [["initialize, no params" [(rpc 1 "initialize")]]
      ["initialize, an older version" [(rpc 1 "initialize" {"protocolVersion" "2024-11-05" "capabilities" {}})]]
      ["initialize, an unknown version" [(rpc 1 "initialize" {"protocolVersion" "1999-01-01"})]]
      ["initialize, params that aren't an object" [(rpc 1 "initialize" [1])]]
      ["the handshake" [(rpc 1 "initialize" {"protocolVersion" "2025-06-18"})
                        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}" (rpc 2 "ping")]]
      ["ping with a string id" [(rpc "a string id" "ping")]]
      ["ping with a null id" ["{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}"]]
      ["ping with a float id" ["{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"ping\"}"]]
      ["a notification and a response, unanswered" ["{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{}}"
                                                    "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}"
                                                    "{\"jsonrpc\":\"2.0\",\"id\":8,\"error\":{\"code\":1}}"
                                                    (rpc 9 "ping")]]
      ["an unknown method" [(rpc 1 "server/discover")]]
      ["no method" ["{\"jsonrpc\":\"2.0\",\"id\":3}"]]
      ["a method that isn't a string" ["{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":5}"]]
      ["a batch" ["[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]"]]
      ["a number" ["42"]]
      ["not JSON, and serving goes on" ["{\"jsonrpc\": " (rpc 2 "ping")]]
      ["trailing characters" ["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} x"]]
      ["a line that isn't UTF-8, and serving goes on" [bad-utf8 (rpc 2 "ping")]]
      ["a truncated UTF-8 sequence at the end of input" [truncated-utf8]]
      ["blank and whitespace lines" ["" "   \t" "\r" (rpc 1 "ping")]]
      ["CRLF line endings" [(str (rpc 1 "ping") "\r")]]
      ["tools/list" [(rpc 1 "tools/list")]]
      ["tools/call without a name" [(rpc 1 "tools/call" {})]]
      ["tools/call without params" [(rpc 1 "tools/call")]]
      ["tools/call with a name that isn't a string" [(rpc 1 "tools/call" {"name" 5})]]
      ["an unknown tool" [(call "reconcile" {})]]
      ["reconciliation state" [(call "reconciliation_state" {})]]
      ["reconciliation state, with arguments it ignores" [(call "reconciliation_state" {"bounded_context" "banking"})]]
      ["arguments that aren't an object" [(rpc 1 "tools/call" {"name" "list_bounded_contexts" "arguments" [1]})]]
      ["null arguments" [(rpc 1 "tools/call" {"name" "list_bounded_contexts" "arguments" nil})]]
      ;; The test database's password is "postgres": eight bytes, so it is
      ;; scrubbed wherever it stands.
      ["the password as an id" [(rpc "postgres" "ping")]]
      ["the password as a tool" [(call "postgres" {})]]
      ["the password as a context" [(call "describe_bounded_context" {"bounded_context" "postgres"})]]
      ["the password in a key" [(call "read_events" {"bounded_context" "banking" "postgres" 1 "limit" 1})]]
      ;; Echoed by serde_json and by skilj.json: every escape they write.
      ["an id holding every ASCII character and some beyond"
       [(rpc (apply str (concat (map char (range 0 128)) ["é" "\u2028" "😀"])) "ping")]]
      ["a message with more members" ["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{},\"extra\":[1]}"]]]

     ;; What is stored.
     [["list_bounded_contexts" [(call "list_bounded_contexts" nil)]]]
     (for [c ["admin" "banking" "courses" "vault" "bank2" "bank3"]]
       [(str "describe " c) [(call "describe_bounded_context" {"bounded_context" c})]])
     [["describe an unknown context" [(call "describe_bounded_context" {"bounded_context" "nowhere"})]]
      ["describe without a context" [(call "describe_bounded_context" {})]]
      ["describe with an empty name" [(call "describe_bounded_context" {"bounded_context" ""})]]
      ["describe with a number" [(call "describe_bounded_context" {"bounded_context" 5})]]]

     ;; Events.
     (for [[n arguments] {"banking's events" {"bounded_context" "banking"}
                          "one event" {"bounded_context" "banking" "limit" 1}
                          "the most events" {"bounded_context" "banking" "limit" 200}
                          "of a type" {"bounded_context" "banking" "event_types" ["MoneyWithdrawn"]}
                          "of two types" {"bounded_context" "banking" "event_types" ["MoneyWithdrawn" "MoneyDeposited"]}
                          "of an unknown type" {"bounded_context" "banking" "event_types" ["Nothing"]}
                          "with a tag" {"bounded_context" "banking" "tags" [{"key" "account" "value" "acc2"}]}
                          "with a tag, of a type" {"bounded_context" "banking" "tags" [{"key" "account" "value" "acc1"}]
                                                   "event_types" ["MoneyWithdrawn"]}
                          "with a tag and a limit" {"bounded_context" "banking" "tags" [{"key" "account" "value" "acc1"}]
                                                    "limit" 2}
                          "with an unknown tag" {"bounded_context" "banking" "tags" [{"key" "account" "value" "zz"}]}
                          "with two tags" {"bounded_context" "courses" "tags" [{"key" "student" "value" "s1"}
                                                                               {"key" "course" "value" "c2"}]}
                          "with a null tag" {"bounded_context" "vault" "tags" [{"key" "customer" "value" nil}]}
                          "with a tag without a value" {"bounded_context" "vault" "tags" [{"key" "customer"}]}
                          "vault's events" {"bounded_context" "vault"}
                          "courses' events" {"bounded_context" "courses"}
                          "a tenant's events" {"bounded_context" "bank2"}
                          "the admin context's events" {"bounded_context" "admin" "limit" 3}
                          "a blind tag" {"bounded_context" "vault" "tags" [{"key" "email" "value" "x"}]}
                          "an unknown context" {"bounded_context" "nowhere"}
                          "a limit of 0" {"bounded_context" "banking" "limit" 0}
                          "a limit of 201" {"bounded_context" "banking" "limit" 201}
                          "a limit as a string" {"bounded_context" "banking" "limit" "5"}
                          "a fractional limit" {"bounded_context" "banking" "limit" 5.5}
                          "a null limit" {"bounded_context" "banking" "limit" nil}
                          "types that aren't an array" {"bounded_context" "banking" "event_types" "MoneyDeposited"}
                          "types that aren't strings" {"bounded_context" "banking" "event_types" [1]}
                          "tags that aren't an array" {"bounded_context" "banking" "tags" {"key" "account"}}
                          "a tag without a key" {"bounded_context" "banking" "tags" [{"value" "acc1"}]}
                          "a tag with a number value" {"bounded_context" "banking" "tags" [{"key" "account" "value" 1}]}
                          "a tag that isn't an object" {"bounded_context" "banking" "tags" ["account"]}
                          "a bad limit and no context" {"limit" 0}
                          "an unknown context and a bad limit" {"bounded_context" "nowhere" "limit" 0}}]
       [(str "read_events, " n) [(call "read_events" arguments)]])

     ;; What a command is decided on.
     [["history, the default query" [(history "banking" "WithdrawMoney" acc1)]]
      ["history, limited" [(history "banking" "WithdrawMoney" acc1 {"limit" 2})]]
      ["history, snapshot items" [(history "banking" "WithdrawMoneyFast" acc1)]]
      ["history, snapshot items of an account without a row" [(history "banking" "WithdrawMoneyFast"
                                                                       {"account_id" "new" "amount" 1})]]
      ["history, an account without events" [(history "banking" "DepositMoney" {"account_id" "new" "amount" 1})]]
      ["history, a registered query with latest" [(history "courses" "OpenCourse" {"course_id" "c1" "capacity" 3})]]
      ["history, two tags" [(history "courses" "EnrollStudentInCourse" {"student_id" "s1" "course_id" "c1"})]]
      ["history, a tenant" [(history "bank2" "WithdrawMoney" {"account_id" "t1" "amount" 1})]]
      ["history, an archived tenant" [(history "bank3" "WithdrawMoney" {"account_id" "t1" "amount" 1})]]
      ["history, a type the application doesn't register" [(history "vault" "Remark" {"customer_id" "k2" "text" "x"})]]
      ["history, a sensitive history" [(history "vault" "Remark" {"customer_id" "k1" "text" "x"})]]
      ["history, a blind tag" [(history "vault" "RegisterCustomer" {"customer_id" "k1" "email" "a@b.c" "name" "A"})]]
      ["history, a retracted and a doubted event" [(history "vault" "Remark" {"customer_id" "k3" "text" "x"})]]
      ["history, a payload without the tag field" [(history "vault" "Remark" {"text" "x"})]]
      ["history, the payload as a string" [(history "banking" "WithdrawMoney" (json/write-str acc1))]]
      ["history, a string that isn't an object" [(history "banking" "WithdrawMoney" "[1]")]]
      ["history, a string that isn't JSON" [(history "banking" "WithdrawMoney" "{")]]
      ["history, a payload off its schema" [(history "banking" "WithdrawMoney" {"account_id" "acc1"})]]
      ["history, no payload" [(call "command_history" {"bounded_context" "banking" "command_type" "WithdrawMoney"})]]
      ["history, a null payload" [(history "banking" "WithdrawMoney" nil)]]
      ["history, an unknown command type" [(history "banking" "Steal" acc1)]]
      ["history, an unknown context" [(history "nowhere" "WithdrawMoney" acc1)]]
      ["history, no command type" [(call "command_history" {"bounded_context" "banking" "payload" acc1})]]
      ["history, a bad limit first" [(call "command_history" {"limit" 500})]]
      ["history, a limit of 200" [(history "banking" "WithdrawMoney" acc1 {"limit" 200})]]]

     ;; What decide makes of it.
     [["replay, accepted" [(replay "banking" "DepositMoney" acc1)]]
      ["replay, rejected" [(replay "banking" "WithdrawMoney" {"account_id" "acc1" "amount" 500})]]
      ["replay, invalid" [(replay "banking" "DepositMoney" {"account_id" "acc1" "amount" -1})]]
      ["replay, through a snapshot" [(replay "banking" "WithdrawMoneyFast" {"account_id" "acc1" "amount" 50})]]
      ["replay, through a snapshot, rejected" [(replay "banking" "WithdrawMoneyFast" {"account_id" "acc1" "amount" 5000})]]
      ["replay, a registered query" [(replay "courses" "OpenCourse" {"course_id" "c1" "capacity" 3})]]
      ["replay, a registered query, accepted" [(replay "courses" "OpenCourse" {"course_id" "c9" "capacity" 3})]]
      ["replay, a full course" [(replay "courses" "EnrollStudentInCourse" {"student_id" "s3" "course_id" "c1"})]]
      ["replay, an enrolment" [(replay "courses" "EnrollStudentInCourse" {"student_id" "s2" "course_id" "c2"})]]
      ["replay, a tenant" [(replay "bank2" "WithdrawMoney" {"account_id" "t1" "amount" 10})]]
      ["replay, an archived tenant" [(replay "bank3" "WithdrawMoney" {"account_id" "t1" "amount" 1})]]
      ["replay, a type the application doesn't register" [(replay "vault" "Remark" {"customer_id" "k2" "text" "x"})]]
      ["replay, a sensitive history" [(replay "vault" "Remark" {"customer_id" "k1" "text" "x"})]]
      ["replay, a blind tag" [(replay "vault" "RegisterCustomer" {"customer_id" "k1" "email" "a@b.c" "name" "A"})]]
      ["replay, an unknown command type" [(replay "banking" "Steal" acc1)]]
      ["replay, a payload off its schema" [(replay "banking" "DepositMoney" {"amount" 1})]]
      ["replay, no payload" [(call "replay_command" {"bounded_context" "banking" "command_type" "DepositMoney"})]]
      ["replay, a limit is no argument of it" [(call "replay_command" {"bounded_context" "banking" "command_type" "DepositMoney"
                                                                       "payload" acc1 "limit" 0})]]]

     ;; Several calls in one session.
     [["a session" [(rpc 1 "initialize" {"protocolVersion" "2025-11-25"}) (call 2 "list_bounded_contexts" {})
                    (call 3 "read_events" {"bounded_context" "courses" "limit" 2}) (rpc 4 "ping")]]])))

;; --- running them --------------------------------------------------------------------

(defn- input-bytes [lines]
  (let [out (ByteArrayOutputStream.)]
    (doseq [line lines]
      (if (bytes? line)
        (.write out ^bytes line)
        (.write out (.getBytes (str line "\n") StandardCharsets/UTF_8))))
    (.toByteArray out)))

(defn- rust! [binary url ^bytes input]
  (let [pb (doto (ProcessBuilder. ^java.util.List [binary])
             (.redirectError java.lang.ProcessBuilder$Redirect/DISCARD))
        _ (.put (.environment pb) "DATABASE_URL" url)
        p (.start pb)]
    (with-open [in (.getOutputStream p)] (.write in input))
    (let [out (String. (.readAllBytes (.getInputStream p)) StandardCharsets/UTF_8)]
      (.waitFor p 30 TimeUnit/SECONDS)
      out)))

(def ^:private config
  "What skilj-clj's server is given: the Rust demo's two bounded contexts,
  with the schemas the demo stored (set by -main)."
  (atom nil))

(defn- demo-config [url]
  (let [ds (db/datasource url)]
    (try {:contexts {"banking" banking/context "courses" (courses/context (courses/stored-schemas ds "courses"))}}
         (finally (db/close-datasource ds)))))

(defn- clojure! [url ^bytes input]
  (let [out (ByteArrayOutputStream.)
        err (StringWriter.)]
    (mcp/run [] @config {:env {"DATABASE_URL" url} :in (ByteArrayInputStream. input) :out out :err err})
    (String. (.toByteArray out) StandardCharsets/UTF_8)))

(defn- mask
  "What differs on purpose: the version."
  [text]
  (str/replace text #"(\"serverInfo\":\{\"name\":\"skilj\",\"version\":)\"[^\"]*\"" "$1\"<v>\""))

(defn- change-stored-types!
  "Makes what the demo stores disagree with what it declares, so neither is
  an evolution of the other: MoneyDeposited stored with its amount a
  string, and OpenCourse with its course tag under another key."
  [url]
  (let [ds (db/datasource url)]
    (try
      (db/execute! ds ["UPDATE bc_banking.event_types SET schema = jsonb_set(schema::jsonb, '{properties,amount,type}',
                        '\"string\"')::text WHERE name = 'MoneyDeposited'"])
      (db/execute! ds ["UPDATE bc_courses.command_types SET tag_mappings = (SELECT jsonb_agg(CASE WHEN m->>'key' = 'course'
                        THEN jsonb_set(m, '{key}', '\"kurs\"') ELSE m END) FROM jsonb_array_elements(tag_mappings) m)
                        WHERE name = 'OpenCourse'"])
      (finally (db/close-datasource ds)))))

(def ^:private after-the-change
  "Compared once the stored types disagree with the declarations."
  [["reconciliation state, the stored types changed" [(call "reconciliation_state" {})]]])

(defn -main [url binary]
  (reset! config (demo-config url))
  (setup! url)
  (let [results (for [[n lines] (concat (cases) [[::change nil]] after-the-change)
                      :when (or (not= ::change n) (do (change-stored-types! url) false))
                      :let [input (input-bytes lines)
                            rust (rust! binary url input)
                            clojure (clojure! url input)]]
                  (if (= (mask rust) (mask clojure))
                    (do (println "same:" n)
                        (when (System/getenv "MCP_CONFORMANCE_VERBOSE") (println " " (str/trim rust)))
                        true)
                    (do (println "DIFFERENT:" n)
                        (println "  rust:   " (str/trim rust))
                        (println "  clojure:" (str/trim clojure))
                        false)))
        differences (count (remove true? (doall results)))]
    (println (count results) "cases," differences "different")
    (shutdown-agents)
    (System/exit (if (zero? differences) 0 1))))
