(ns interop.tools-conformance
  "Runs skilj's own Rust tools that talk to a deployment, which need no port -
  skilj-tui (over GraphQL), skilj-inspector (on the database, and as its
  `mcp` server) and skilj-temporal (over REST, through skilj-bridge) - against
  a skilj (Rust) deployment and against a skilj-clj one, each alone on a
  database of its own, and compares what each tool showed. Run by
  scripts/tools-conformance.sh.

    clojure -M:test -m interop.tools-conformance <work dir> <rust database url> <clj database url> <rust base url>
      <rust demo server> <skilj checkout> <probe> <skilj-inspector> <rust temporal address> <clj temporal address> <admin jwt>

  The Rust demo server seeded its admin Role and printed a JWT for it.
  skilj-clj's database gets a Role with the same name, external subject and
  grants, seeded as skilj seeds it, so the same JWT acts on both. Both
  deployments then get the same writes in the same order, over GraphQL and
  REST, so each stores the same events at the same positions. Then
  scripts/tools-probe drives each tool against each. What differs between two
  runs of the same steps - generated ids, blob ids, tokens and timestamps - is
  masked. Last, skilj-tui talks to each as a federation subgraph
  (`--graphql-prefix`): the Rust demo started again with
  SKILJ_FEDERATION_PREFIX, and a second skilj-clj instance with
  `:graphql-federation`."
  (:require [clojure.pprint]
            [clojure.string :as str]
            [interop.banking :as banking]
            [interop.courses :as courses]
            [interop.graphql-conformance :as gc]
            [interop.graphql-schema :as gs]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.io BufferedReader File InputStreamReader)
           (java.lang ProcessBuilder$Redirect)
           (java.net Socket URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.util Base64)))

;; --- talking to a deployment --------------------------------------------------------

(defn- gql!
  "The data of a GraphQL request that must succeed."
  [url jwt query & [variables]]
  (let [answer (gs/post url jwt query variables)]
    (when (seq (get answer "errors"))
      (throw (ex-info (str "refused: " query) answer)))
    (get answer "data")))

(def ^:private http (HttpClient/newHttpClient))

(defn- rest!
  "Sends a REST request with a token's credential; the status and the body,
  parsed when it is JSON."
  [base method path credential content-type body]
  (let [b (-> (HttpRequest/newBuilder (URI/create (str base path)))
              (.method method (HttpRequest$BodyPublishers/ofString body))
              (.header "authorization" (str "Bearer " credential)))
        _ (when content-type (.header b "content-type" content-type))
        r (.send http (.build b) (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r)
     :body (try (json/read-str (.body r)) (catch Exception _ (.body r)))}))

(defn- credential [token] (str (get token "id") "." (get token "secret")))

(defn- jwt-subject [jwt]
  (get (json/read-str (String. (.decode (Base64/getUrlDecoder) ^String (second (str/split jwt #"\."))) "UTF-8"))
       "sub"))

;; --- masking ----------------------------------------------------------------------------

(def ^:private kept-times
  "The parked deliveries' own timestamps, however a server renders them:
  the same in both runs."
  #"^2026-01-02T03:04:05\.123456|^2026-01-03T00:00:00")

(defn- mask-text
  "`s` with what differs between two runs masked: 32-hex ids (generated ids,
  tokens, blob ids), Temporal's run ids and timestamps, other than the
  fixtures' own."
  [s]
  (-> s
      (str/replace #"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])" "<id>")
      (str/replace #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" "<uuid>")
      (str/replace #"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})"
                   (fn [[t]] (if (re-find kept-times t) t "<time>")))))

(defn- mask
  "`mask-text` all through a parsed answer; a string holding JSON (an MCP
  tool's text) is parsed first, so its keys can be compared."
  [x]
  (cond
    (map? x) (into (sorted-map) (map (fn [[k v]] [k (mask v)])) x)
    (sequential? x) (mapv mask x)
    (string? x) (if (and (str/starts-with? x "{") (str/ends-with? x "}"))
                  (try (mask (json/read-str x)) (catch Exception _ (mask-text x)))
                  (mask-text x))
    :else x))

;; --- the two deployments ----------------------------------------------------------------

(defn- seed-admin!
  "What skilj's `dev::seed_admin` writes: the Role, and an admin grant in
  each bounded context, without the access trail."
  [ds subject]
  (let [id (ids/token-id)]
    (db/execute! ds ["INSERT INTO roles (id, external_subject, name, superadmin, status, created_at)
                      VALUES (?, ?, 'skilj-demo admin', false, 'active', now())" id subject])
    (doseq [context ["banking" "courses"]]
      (db/execute! ds ["INSERT INTO role_access_mappings (role_id, bounded_context, level, can_read_sensitive, scope,
                        capabilities, delegable, status, created_at)
                        VALUES (?, ?, 'admin', false, NULL, '{}', '{}', 'active', now())" id context]))))

(def ^:private blob-ref
  {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                 "size" {"type" "integer"} "media_type" {"type" "string"}}})

(def ^:private parked
  "Parked deliveries, as an adapter's park writes them, with the token that
  parked each: a route's command and an external event, which a retry
  delivers, and a trigger whose payload lacks its amount, which a retry
  can't."
  [["p1-route" "cross_context_route" "DepositMoney" {"account_id" "acc-9" "amount" 5} nil]
   ["p2-trigger" "command_trigger" nil {"payload" {"account_id" "acc-8"}} :deposit]
   ["p3-event" "external_event" nil {"payload" {"account_id" "acc-7" "amount" 2} "sourceContent" "raw"} :external]])

(defn- prepare!
  "The writes both deployments get, in order. Their answers, step by step,
  and the event read tokens the Temporal bridge reads with."
  [graphql base ds jwt]
  (let [steps (atom [])
        step! (fn [name answer] (swap! steps conj [name (mask answer)]) answer)
        stored (into {} (map (juxt #(get % "name") identity))
                     (get (gql! graphql jwt "{ eventTypes(boundedContext: \"banking\") { name schema } }")
                          "eventTypes"))
        register (fn [name tags extra & [s]]
                   (gql! graphql jwt
                         (str "mutation($s: String!) { registerEventType(boundedContext: \"banking\", name: \"" name
                              "\", schema: $s, tagMappings: " tags ", sensitiveFields: [], " extra
                              " systemTriggeredAllowed: false, eventReadAllowed: true) { name schemaVersion tagMappings { key field }"
                              " blobFields { field } privateFields { field kind } externalCreationAllowed directCreationAllowed"
                              " eventReadAllowed } }")
                         {"s" (or s (get-in stored [name "schema"]))}))
        submit (fn [context type payload]
                 (gql! graphql jwt
                       "mutation($bc: String!, $t: String!, $p: String!) { submitCommand(boundedContext: $bc, commandTypeName: $t, payload: $p) { accepted rejectionKind rejectionReason triggeredEventSequences } }"
                       {"bc" context "t" type "p" (json/write-str payload)}))
        token (fn [kind type & [extra]]
                (get (gql! graphql jwt (str "mutation { t: " kind "(boundedContext: \"banking\", " (if (= kind "createCommandToken") "commandTypeName" "eventTypeName")
                                            ": \"" type "\"" (or extra "") ") { id secret } }"))
                     "t"))
        ;; Minted once the registrations below allow them.
        external (delay (token "createExternalEventToken" "MoneyDeposited"))
        deposit (delay (token "createCommandToken" "DepositMoney"))]
    ;; The bridge reads both of banking's event types, and an adapter may
    ;; create deposits.
    (doseq [[name external] [["MoneyDeposited" true] ["MoneyWithdrawn" false]]]
      (step! (str "register " name " readable")
             (register name "[{key: \"account\", field: \"account_id\"}]"
                       (str "privateFields: [], externalCreationAllowed: " external ", directCreationAllowed: false,"))))
    (step! "register DocumentFiled"
           (register "DocumentFiled" "[{key: \"document\", field: \"id\"}]"
                     (str "privateFields: [{field: \"hidden\", kind: OWN}], blobFields: [{field: \"doc\"}, {field: \"hidden\"}],"
                          " externalCreationAllowed: false, directCreationAllowed: true,")
                     (json/write-str {"type" "object" "properties" {"id" {"type" "string"} "doc" blob-ref "hidden" blob-ref}
                                      "required" ["id"]})))
    (doseq [[context type payload] [["banking" "DepositMoney" {"account_id" "acc-1" "amount" 100}]
                                    ["banking" "DepositMoney" {"account_id" "acc-2" "amount" 7}]
                                    ["banking" "WithdrawMoney" {"account_id" "acc-1" "amount" 30}]
                                    ["banking" "WithdrawMoney" {"account_id" "acc-2" "amount" 50}]
                                    ["courses" "OpenCourse" {"course_id" "c1" "capacity" 2}]
                                    ["courses" "EnrollStudentInCourse" {"student_id" "s1" "course_id" "c1"}]
                                    ["courses" "EnrollStudentInCourse" {"student_id" "s2" "course_id" "c1"}]
                                    ["courses" "EnrollStudentInCourse" {"student_id" "s3" "course_id" "c1"}]]]
      (step! (str "submit " type " " (json/write-str payload)) (submit context type payload)))
    (step! "an external deposit"
           (rest! base "POST" "/v1/events/external" (credential @external) "application/json"
                  (json/write-str {"payload" {"account_id" "acc-2" "amount" 3} "sourceContent" "raw deposit"
                                   "dedupe" {"partitionKey" "p" "sequence" 1}})))
    (let [direct (credential (token "createDirectCreationToken" "DocumentFiled"))
          upload (fn [text] (:body (rest! base "POST" "/v1/blobs/banking" direct "text/plain" text)))
          doc (step! "upload the public blob" (upload "the public document"))
          hidden (step! "upload the private blob" (upload "the private note"))]
      (step! "a direct event with both"
             (rest! base "POST" "/v1/events/direct" direct "application/json"
                    (json/write-str {"payload" {"id" "d1" "doc" doc "hidden" hidden}}))))
    (doseq [[id kind target request parked-by] parked]
      (db/execute! ds ["INSERT INTO bc_banking.parked_deliveries (id, source, kind, identifier, access_token_id,
                        target_bounded_context, target_command_type, request_json, error, attempt_count,
                        first_failed_at, last_failed_at) VALUES (?, 'conformance', ?, ?, ?, ?, ?, ?::jsonb,
                        'it failed', 2, '2026-01-02T03:04:05.123456Z', '2026-01-03T00:00:00Z')"
                       id kind id (some-> parked-by {:external @external :deposit @deposit} (get "id"))
                       (when target "banking") target
                       (json/write-str request)]))
    {:steps @steps
     :readers (into {} (for [[role type] [["deposited" "MoneyDeposited"] ["withdrawn" "MoneyWithdrawn"]
                                          ["filed" "DocumentFiled"] ["mismatch" "MoneyDeposited"]]]
                         [role (credential (token "createEventReadToken" type ", startFrom: BEGINNING"))]))}))

;; --- the probe ----------------------------------------------------------------------------

(defn- probe!
  "The steps the probe printed, run in `dir`, masked."
  [probe dir & args]
  (let [process (-> (ProcessBuilder. ^java.util.List (into [probe] args))
                    (.directory (File. ^String dir))
                    (.redirectError ProcessBuilder$Redirect/INHERIT)
                    (.start))
        lines (with-open [r (BufferedReader. (InputStreamReader. (.getInputStream process)))]
                (doall (line-seq r)))]
    (when-not (zero? (.waitFor process))
      (throw (ex-info (str "the probe failed: " (first args)) {:lines lines})))
    (vec (for [line lines]
           (let [{:strs [step result]} (json/read-str line)]
             [step (mask result)])))))

(defn- temporal-mappings
  "The bridge's mappings: a deposit starts its account's workflow, a
  withdrawal signals it, a filed document starts one of its own. The signal
  comes first, so a withdrawal read before its account's deposit fails once
  and is retried."
  [readers]
  [{"eventType" "MoneyWithdrawn" "credential" (readers "withdrawn") "tagKey" "account" "signal" "withdrawn"}
   {"eventType" "MoneyDeposited" "credential" (readers "deposited") "tagKey" "account"
    "start" {"workflowType" "AccountActivity" "taskQueue" "banking"}}
   {"eventType" "DocumentFiled" "credential" (readers "filed") "tagKey" "document"
    "start" {"workflowType" "DocumentReview" "taskQueue" "documents"}}])

(defn- wait-for-port [address]
  (let [port (parse-long (last (str/split address #":")))]
    (loop [tries 100]
      (when-not (try (.close (Socket. "127.0.0.1" (int port))) true (catch Exception _ false))
        (when (zero? tries) (throw (ex-info (str "nothing listens on " address) {})))
        (Thread/sleep 100)
        (recur (dec tries))))))

(defn- cursors
  "Each reader's read cursor: its mode, whether it is checked out, and the
  sequence it stands at."
  [ds readers]
  (into (sorted-map)
        (for [[role credential] readers
              :let [row (db/query-one ds ["SELECT ack_mode, sequence, checked_out_at IS NOT NULL AS out
                                           FROM bc_banking.read_cursors WHERE token_id = ?"
                                          (first (str/split credential #"\."))])]]
          [role (when row [(:ack_mode row) (:out row) (:sequence row)])])))

(defn- run-tools!
  "Every tool against one deployment: what each showed, step by step."
  [{:keys [probe inspector dir graphql base url temporal jwt readers ds submit!]}]
  (let [[withdrawn deposited _ :as mappings] (temporal-mappings readers)
        tui (probe! probe dir "tui" graphql jwt "banking")
        console (probe! probe dir "inspector" url)
        mcp (probe! probe dir "inspector-mcp" inspector url)
        _ (wait-for-port temporal)
        ;; A mapping whose token reads another type is refused; the deposits
        ;; so far start their accounts' workflows.
        polled (probe! probe dir "temporal-poll" base temporal "banking"
                       (json/write-str [(assoc withdrawn "credential" (readers "mismatch")) deposited]))
        ;; Written while the bridge is stopped. The run reads the withdrawal
        ;; before the deposit that starts its workflow.
        _ (submit! "DepositMoney" "acc-4" 4)
        _ (submit! "WithdrawMoney" "acc-4" 1)
        ran (probe! probe dir "temporal-run" base temporal "banking" (json/write-str mappings) "3000")
        ;; The next run starts where the cursors stand.
        _ (submit! "WithdrawMoney" "acc-1" 1)
        ran-again (probe! probe dir "temporal-run" base temporal "banking" (json/write-str mappings) "3000")
        ids (json/write-str (concat (for [a ["acc-1" "acc-2" "acc-3" "acc-4" "acc-7" "acc-8" "acc-9"]] (str "banking:account:" a))
                                    ["banking:document:d1"]))
        dumped (probe! probe dir "temporal-dump" temporal ids)]
    {:tui tui :console console :mcp mcp
     :temporal (vec (concat polled ran ran-again dumped
                            [["the read cursors" (cursors ds readers)]]))}))

(defn- start-rust-subgraph!
  "The Rust demo server as a federation subgraph under `demo`, on the Rust
  database, logging to `log`. Started last: the demo seeds an admin Role of
  its own at every start, which nothing compared after this reads."
  [server url log]
  (let [port (with-open [s (java.net.ServerSocket. 0)] (.getLocalPort s))
        builder (doto (ProcessBuilder. ^java.util.List [server])
                  (.redirectErrorStream true)
                  (.redirectOutput (File. ^String log)))
        _ (doto (.environment builder)
            (.put "DATABASE_URL" url) (.put "PORT" (str port)) (.put "SKILJ_FEDERATION_PREFIX" "demo"))
        process (.start builder)]
    (loop [tries 240]
      (cond
        (str/includes? (slurp log) "listening") nil
        (or (zero? tries) (not (.isAlive process)))
        (do (.destroy process) (throw (ex-info (str "the Rust subgraph didn't start, see " log) {})))
        :else (do (Thread/sleep 250) (recur (dec tries)))))
    {:base (str "http://127.0.0.1:" port) :stop #(do (.destroy process) (.waitFor process))}))

;; --- comparing ----------------------------------------------------------------------------

(defn- first-difference
  [a b path]
  (cond
    (= a b) nil
    (and (map? a) (map? b))
    (or (some (fn [k] (first-difference (get a k) (get b k) (conj path k)))
              (sort-by str (distinct (concat (keys a) (keys b)))))
        [path a b])
    (and (sequential? a) (sequential? b) (= (count a) (count b)))
    (or (some (fn [i] (first-difference (nth a i) (nth b i) (conj path i))) (range (count a)))
        [path a b])
    :else [path a b]))

(defn- clip [x] (let [s (pr-str x)] (subs s 0 (min 800 (count s)))))

(defn- report
  "Prints one comparison; true when the two are the same."
  [label rust clj]
  (let [same? (= rust clj)]
    (println (if same? "  same " "  DIFF ") label)
    (when (and same? (System/getenv "TOOLS_VERBOSE"))
      (if (and (sequential? rust) (every? string? rust))
        (doseq [line rust] (println "       |" line))
        (println "       " (clip rust))))
    (when-not same?
      (let [[path a b] (first-difference rust clj [])]
        (println "    at" (pr-str path))
        (println "    rust:   " (clip a))
        (println "    clojure:" (clip b))))
    same?))

(defn- compare-steps [part rust clj]
  (println part)
  (if (= (map first rust) (map first clj))
    (mapv (fn [[step a] [_ b]] (report step a b)) rust clj)
    [(report "the steps" (map first rust) (map first clj))]))

(defn- scratch-dir [parent name]
  (let [dir (File. ^String parent ^String name)]
    (.mkdirs dir)
    (.getPath dir)))

(defn- as-rust-stored
  "`context` with each type's and projection's schema, and each event type's
  external creation, as the Rust demo stored them (interop.banking's own
  differ: its schemas lack the descriptions schemars writes)."
  [ds context-name context]
  (let [schemas (courses/stored-schemas ds context-name)
        external (into {} (map (juxt :name :external_creation_allowed))
                       (db/query ds [(str "SELECT name, external_creation_allowed FROM "
                                          (db/schema-ident context-name) ".event_types")]))
        stored (fn [{:keys [name] :as declared}] (assoc declared :schema (schemas name)))]
    (-> context
        (update :event-types (partial mapv #(assoc (stored %) :external-creation-allowed (boolean (external (:name %))))))
        (update :command-types (partial mapv stored))
        (update :projections (partial mapv stored)))))

(defn- write-results! [work name results]
  (spit (str work "/" name ".edn") (with-out-str (clojure.pprint/pprint results))))

(defn -main [work rust-url clj-url rust-base rust-server skilj-dir probe inspector rust-temporal clj-temporal jwt]
  (let [source (slurp (str skilj-dir "/skilj-demo/src/bin/server.rs"))
        constant (partial @#'gc/demo-constant source)
        kid (constant "TEST_KID")
        jwks (@#'gc/serve-jwks (constant "TEST_MODULUS_N") (constant "TEST_EXPONENT_E") kid)
        rust-ds (db/datasource rust-url)
        config {:database-url clj-url :client-id "tools-conformance"
                :contexts {"banking" (as-rust-stored rust-ds "banking" banking/context)
                           "courses" (courses/context (courses/stored-schemas rust-ds "courses"))}
                :identity-provider {:jwks-url (:url jwks) :issuer (constant "TEST_ISSUER")
                                    :audiences [(constant "TEST_AUDIENCE")]}}
        ;; The Role is seeded once the database is provisioned, and skilj-clj
        ;; started again, as the demo seeds its own before it builds.
        _ (let [first-start (skilj/start! config)]
            (seed-admin! (:ds first-start) (jwt-subject jwt))
            (skilj/stop! first-start))
        app (skilj/start! config)
        server (skilj/start-rest-server! app {:host "127.0.0.1"})
        clj-base (str "http://127.0.0.1:" (:port server))
        rust-prep (prepare! (str rust-base "/graphql") rust-base rust-ds jwt)
        clj-prep (prepare! (str clj-base "/graphql") clj-base (:ds app) jwt)
        submit! (fn [graphql]
                  (fn [type account amount]
                    (gql! graphql jwt "mutation($t: String!, $p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: $t, payload: $p) { accepted } }"
                          {"t" type "p" (json/write-str {"account_id" account "amount" amount})})))
        rust (run-tools! {:probe probe :inspector inspector :dir (scratch-dir work "rust")
                          :graphql (str rust-base "/graphql") :base rust-base :url rust-url :temporal rust-temporal
                          :jwt jwt :readers (:readers rust-prep) :ds rust-ds :submit! (submit! (str rust-base "/graphql"))})
        clj (run-tools! {:probe probe :inspector inspector :dir (scratch-dir work "clj")
                         :graphql (str clj-base "/graphql") :base clj-base :url clj-url :temporal clj-temporal
                         :jwt jwt :readers (:readers clj-prep) :ds (:ds app) :submit! (submit! (str clj-base "/graphql"))})
        ;; skilj-tui talking to each as a federation subgraph.
        rust-fed (start-rust-subgraph! rust-server rust-url (str work "/rust-subgraph.log"))
        clj-fed-app (skilj/start! (assoc config :graphql-federation {:prefix "demo" :publish ["banking" "courses"]}))
        clj-fed (skilj/start-rest-server! clj-fed-app {:host "127.0.0.1"})
        rust (assoc rust :tui-fed (try (probe! probe (scratch-dir work "rust-fed") "tui" (str (:base rust-fed) "/graphql")
                                               jwt "banking" "demo")
                                       (finally ((:stop rust-fed)))))
        clj (assoc clj :tui-fed (try (probe! probe (scratch-dir work "clj-fed") "tui"
                                             (str "http://127.0.0.1:" (:port clj-fed) "/graphql") jwt "banking" "demo")
                                     (finally ((:stop clj-fed)) (skilj/stop! clj-fed-app))))
        _ (write-results! work "rust" (assoc rust :writes (:steps rust-prep)))
        _ (write-results! work "clj" (assoc clj :writes (:steps clj-prep)))
        results (concat (compare-steps "the writes, over GraphQL and REST" (:steps rust-prep) (:steps clj-prep))
                        (compare-steps "skilj-tui" (:tui rust) (:tui clj))
                        (compare-steps "skilj-inspector" (:console rust) (:console clj))
                        (compare-steps "skilj-inspector mcp" (:mcp rust) (:mcp clj))
                        (compare-steps "skilj-temporal" (:temporal rust) (:temporal clj))
                        (compare-steps "skilj-tui --graphql-prefix demo, against federation subgraphs"
                                       (:tui-fed rust) (:tui-fed clj)))
        failures (count (remove true? results))]
    (println (count results) "steps compared," failures "differ")
    ((:stop server))
    (skilj/stop! app)
    (db/close-datasource rust-ds)
    ((:stop jwks))
    (System/exit (if (zero? failures) 0 1))))
