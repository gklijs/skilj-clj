(ns skilj.mcp
  "The application's own read-only MCP server for debugging (skilj's
  `skilj::mcp::run`, docs/architecture.md §262): what an agent whose command
  was rejected asks, answered with the application's own declarations -
  what the bounded contexts register, what was stored recently, which events
  a command is decided on and what decide makes of them.

  An application serves it from an entry point of its own, with the config
  it gives `start!`:

    (defn -main [& args]
      (System/exit (skilj.mcp/run args config)))

  It speaks MCP on standard input and output, newline-delimited JSON-RPC 2.0,
  and offers six tools:

  - `list_bounded_contexts` and `describe_bounded_context`: what is stored;
  - `read_events`: a bounded context's newest events, by type and tags;
  - `command_history`: the events a command would be decided on, read with
    the declared consistency query (or the default one, one item per tag
    mapping), its snapshot items and its blind tags;
  - `replay_command`: decide replayed on that history, writing nothing -
    refused when the command type or an event of the history declares a
    sensitive field, since nothing is decrypted here;
  - `reconciliation_state`: what startup would make of the stored types,
    previewed with the doctor (`skilj.doctor`).

  It reads only: every connection has `default_transaction_read_only` on, so
  Postgres refuses a write even if one slipped in. No event or command
  payload is decrypted: sensitive fields are shown as `[redacted: sensitive]`
  and private ones as `[redacted: private]`. It shows every event to whoever
  runs it, so it is for local and development databases, never production.

  With `--local` it serves local mode's running server, skilj's or
  skilj-clj's (`skilj.local/running-database-url`), and starts and stops
  nothing."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [skilj.agent-tools :as agent-tools]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.commands :as commands]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.events :as events]
            [skilj.json :as json]
            [skilj.local :as local]
            [skilj.query :as q]
            [skilj.registry :as registry]
            [skilj.rest :as rest]
            [skilj.rest.body :as body]
            [skilj.schema :as schema]
            [skilj.snapshots :as snapshots])
  (:import (java.io ByteArrayOutputStream InputStream OutputStream Writer)
           (java.nio.charset StandardCharsets)
           (java.time Instant OffsetDateTime ZoneOffset)))

;; --- what the server says ------------------------------------------------------------

(def protocol-versions
  "The handshake-based MCP revisions served, newest first. A client asking for
  one of them gets it; any other gets the newest."
  ["2025-11-25" "2025-06-18" "2025-03-26" "2024-11-05"])

(def sensitive-marker "What a sensitive field's value is shown as." "[redacted: sensitive]")
(def private-marker "What a private field's value is shown as." "[redacted: private]")

(def ^:private default-event-limit 20)
(def ^:private max-event-limit 200)
(def ^:private default-history-limit 50)
(def ^:private max-history-limit max-event-limit)

(def ^:private redaction-note
  (str "Sensitive fields are shown as \"" sensitive-marker "\" and private fields as \"" private-marker
       "\": never decrypted, never as stored."))

(def ^:private instructions
  (str "Read-only debugging tools for a skilj application's database. Nothing is written. " redaction-note
       " This is the application's own server: command_history uses the registered consistency_query(),"
       " replay_command replays decide() without writing, and reconciliation_state previews what startup would"
       " register or skip. For local and development databases only, never production."))

(def ^:private history-limit-note
  (str "It shows the newest limit of the matching events (default " default-history-limit ", at most "
       max-history-limit "): count is how many are shown, total how many match, and truncated whether some are"
       " left out."))

(def ^:private sensitive-refusal
  (str "sensitive fields are never decrypted here, and decide() would be handed them decrypted: the decision isn't"
       " replayed. The history is shown with those fields redacted."))

(def ^:private version
  (delay (or (when-let [r (io/resource "META-INF/maven/io.github.gklijs/skilj-clj/pom.properties")]
               (with-open [in (io/input-stream r)]
                 (.getProperty (doto (java.util.Properties.) (.load in)) "version")))
             "dev")))

;; --- secrets -------------------------------------------------------------------------

(defn- percent-decoded
  "`text` with every `%XX` decoded, anything else kept; read as UTF-8, lossily."
  [^String text]
  (let [bs (.getBytes text StandardCharsets/UTF_8)
        n (alength bs)
        out (ByteArrayOutputStream.)
        ;; The two bytes after a `%`, as Rust's `u8::from_str_radix(_, 16)`
        ;; reads them, which takes a leading `+` too.
        hex (fn [i] (when (< (+ i 2) n)
                      (let [s (String. bs (int (inc i)) 2 StandardCharsets/ISO_8859_1)]
                        (when (re-matches #"[0-9A-Fa-f]{2}|\+[0-9A-Fa-f]" s) (Integer/parseInt s 16)))))]
    (loop [i 0]
      (if (< i n)
        (if-let [b (when (= (aget bs i) (byte \%)) (hex i))]
          (do (.write out (int b)) (recur (+ i 3)))
          (do (.write out (int (aget bs i))) (recur (inc i))))
        (String. (.toByteArray out) StandardCharsets/UTF_8)))))

(defn- url-secrets
  "What of `url` is kept out of every message (skilj's `url_secrets`): the
  password, in the user information or a query parameter whose decoded name
  is `password`, as written and decoded, longest first; and each such
  parameter as written with its replacement."
  [^String url]
  (let [written (volatile! [])
        parameters (volatile! [])
        query-password (fn [query]
                         (doseq [pair (str/split query #"&" -1)
                                 :let [[name value] (str/split pair #"=" 2)]
                                 :when (and value
                                            (= "password" (percent-decoded (str/replace (str/replace name #"[\t\n\r]" "") "+" " ")))
                                            (not= "" value))]
                           (vswap! written conj value (str/replace value "+" " "))
                           (vswap! parameters conj [pair (str name "=***")])))]
    (when-let [[_ rest] (re-matches #"(?s).*?://(.*)" url)]
      (let [authority (first (str/split rest #"[/?#]" 2))
            at (str/last-index-of authority "@")]
        (when at
          (let [userinfo (subs authority 0 at)
                colon (str/index-of userinfo ":")]
            (when colon (vswap! written conj (subs userinfo (inc colon))))))
        (when-let [q (str/index-of rest "?")]
          (query-password (first (str/split (subs rest (inc q)) #"#" 2))))))
    (let [by-length (fn [a b] (let [c (compare (alength (.getBytes ^String b StandardCharsets/UTF_8))
                                               (alength (.getBytes ^String a StandardCharsets/UTF_8)))]
                                (if (zero? c) (compare a b) c)))]
      {:passwords (->> (concat (map percent-decoded @written) @written)
                       (remove empty?)
                       (sort by-length)
                       (dedupe))
       :parameters (->> @parameters
                        (sort (fn [[a ra] [b rb]] (let [c (by-length a b)] (if (zero? c) (compare ra rb) c))))
                        (dedupe))})))

(defn redact-database-password
  "`message` without the password of `url` (skilj's
  `redact_database_password`): wherever it stands in a URL, and anywhere once
  it is eight bytes or longer."
  [^String message ^String url]
  (let [{:keys [passwords parameters]} (url-secrets url)
        message (reduce (fn [^String m [written replacement]] (.replace m ^String written ^String replacement))
                        message parameters)]
    (reduce (fn [^String m ^String password]
              (let [m (-> m
                          (.replace (str ":" password "@") ":***@")
                          (.replace (str "password=" password) "password=***"))]
                (if (>= (alength (.getBytes password StandardCharsets/UTF_8)) 8)
                  (.replace m password "***")
                  m)))
            message passwords)))

;; --- the protocol --------------------------------------------------------------------

(defn- invalid-arguments
  "Arguments a tool refuses: a JSON-RPC -32602 error."
  [message]
  (ex-info message {::invalid-arguments true}))

(defn- failed
  "A tool that ran and failed: a result with `isError`, its structured
  content `details` and the message as `error`."
  ([message] (failed message {}))
  ([message details] (ex-info message {::details details})))

(defn- with-details
  "Tool error `e` with more details."
  [e details]
  (failed (ex-message e) (merge (::details (ex-data e)) details)))

(defn- sql-cause ^java.sql.SQLException [^Throwable t]
  (loop [t t]
    (cond (nil? t) nil
          (instance? java.sql.SQLException t) t
          :else (recur (.getCause t)))))

(defn- tool-error
  "`t` as a tool error: a skilj refusal with its code, message, hint and
  guide (skilj's `ToolError::rejection`), a database error with its detail -
  this is a development tool - or nil for anything else."
  [^Throwable t]
  (let [data (ex-data t)]
    (cond
      (or (::details data) (::invalid-arguments data)) t
      (:skilj/error data) (let [[_ code message] (rest/core-error t)
                                {:keys [hint guide]} (get @rest/guidance code)]
                            (failed message (cond-> {"code" code} hint (assoc "hint" hint) guide (assoc "guide" guide))))
      (sql-cause t) (failed "an internal database error occurred"
                            {"code" "database_error" "detail" (ex-message (sql-cause t))})
      :else nil)))

(defn- threw
  "The error result of a tool call whose code threw something that isn't a
  skilj refusal: the application's decide, a snapshot's fold, or a bug."
  [tool ^Throwable t]
  (binding [*out* *err*] (println (str "skilj.mcp: " tool " threw")) (.printStackTrace t))
  (failed (str tool " threw " t)
          {"hint" (str "the exception came from the code the tool ran - the application's decide, a snapshot's fold,"
                       " or skilj-clj's own; nothing was written, and the server goes on serving")}))

(defn- success [id result] {"jsonrpc" "2.0" "id" id "result" result})
(defn- rpc-error [id code message] {"jsonrpc" "2.0" "id" id "error" {"code" code "message" message}})
(defn- invalid-params [message] (ex-info message {::invalid-params message}))

(defn- call-tool
  "A `tools/call` result; throws `invalid-params` for a -32602 error."
  [{:keys [tools]} params]
  (let [name (when (map? params) (get params "name"))
        _ (when-not (string? name) (throw (invalid-params "tools/call needs the tool's name")))
        tool (or (some #(when (= name (:name %)) %) tools)
                 (throw (invalid-params (if (empty? tools)
                                          (str "unknown tool " name "; this server offers no tools")
                                          (str "unknown tool " name "; the tools are "
                                               (str/join ", " (map :name tools)))))))
        arguments (get params "arguments")
        _ (when-not (or (nil? arguments) (map? arguments))
            (throw (invalid-params (str "the arguments of " name " are a JSON object"))))
        [structured error] (try [((:call tool) (or arguments {}))]
                                (catch Throwable t [nil (or (tool-error t) (threw name t))]))
        result (fn [error? structured]
                 {"content" [{"type" "text" "text" (json/write-pretty structured)}]
                  "structuredContent" structured
                  "isError" error?})]
    (cond
      (nil? error) (result false (if (map? structured) structured {"result" structured}))
      (::invalid-arguments (ex-data error)) (throw (invalid-params (str name ": " (ex-message error))))
      :else (result true (assoc (::details (ex-data error)) "error" (ex-message error))))))

(defn- answer
  "The answer to one JSON-RPC message, or nil for a notification or a
  response."
  [server message]
  (if-not (map? message)
    (rpc-error nil -32600 "invalid request: a message is a JSON object (batches aren't supported)")
    (let [{:strs [id method params]} message]
      (cond
        (not (string? method))
        (when-not (or (contains? message "result") (contains? message "error"))
          (rpc-error id -32600 "invalid request: no method"))

        ;; A notification: notifications/initialized, notifications/cancelled
        ;; and the like. Never answered.
        (not (contains? message "id")) nil

        :else
        (case method
          "initialize" (success id {"protocolVersion" (or (some #{(when (map? params) (get params "protocolVersion"))}
                                                                protocol-versions)
                                                          (first protocol-versions))
                                    "capabilities" {"tools" {}}
                                    "serverInfo" {"name" (:name server) "version" (:version server)}
                                    "instructions" (:instructions server)})
          "ping" (success id {})
          "tools/list" (success id {"tools" (mapv (fn [{:keys [name description input-schema]}]
                                                    {"name" name "description" description "inputSchema" input-schema})
                                                  (:tools server))})
          "tools/call" (try (success id (call-tool server params))
                            (catch clojure.lang.ExceptionInfo e
                              (if-let [message (::invalid-params (ex-data e))]
                                (rpc-error id -32602 message)
                                (throw e))))
          (rpc-error id -32601 (str "method not found: " method)))))))

(defn- scrub-value [scrub x]
  (cond
    (string? x) (scrub x)
    (map? x) (into {} (map (fn [[k v]] [(scrub-value scrub k) (scrub-value scrub v)])) x)
    (sequential? x) (mapv #(scrub-value scrub %) x)
    :else x))

(defn handle-message
  "The answer to one parsed JSON-RPC message (string keys), scrubbed, or nil
  for a notification or a response."
  [server message]
  (some->> (answer server message) (scrub-value (:scrub server identity))))

(defn- utf8-problem
  "Why `bs` isn't UTF-8, as Rust's `Utf8Error` says it, or nil."
  [^bytes bs]
  (let [n (alength bs)
        at (fn [i] (bit-and (aget bs i) 0xff))
        continuation? (fn [b] (= 0x80 (bit-and b 0xc0)))]
    (loop [i 0]
      (when (< i n)
        (let [first-byte (at i)
              width (long (cond (< first-byte 0x80) 1 (< first-byte 0xc2) 0 (< first-byte 0xe0) 2
                                (< first-byte 0xf0) 3 (< first-byte 0xf5) 4 :else 0))
              ;; The byte `k` after the first, or ::end.
              next-byte (fn [k] (if (< (+ i k) n) (at (+ i k)) ::end))
              second-ok? (fn [b] (case width
                                   2 (continuation? b)
                                   3 (case first-byte
                                       0xe0 (<= 0xa0 b 0xbf)
                                       0xed (<= 0x80 b 0x9f)
                                       (<= 0x80 b 0xbf))
                                   4 (case first-byte
                                       0xf0 (<= 0x90 b 0xbf)
                                       0xf4 (<= 0x80 b 0x8f)
                                       (<= 0x80 b 0xbf))))
              problem (fn [len] (if (= ::end len)
                                  (str "incomplete utf-8 byte sequence from index " i)
                                  (str "invalid utf-8 sequence of " len " bytes from index " i)))]
          (if (= 1 width)
            (recur (inc i))
            (or (if (zero? width)
                  (problem 1)
                  (loop [k 1]
                    (when (< k width)
                      (let [b (next-byte k)]
                        (cond
                          (= ::end b) (problem ::end)
                          (not (if (= 1 k) (second-ok? b) (continuation? b))) (problem k)
                          :else (recur (inc k)))))))
                (recur (+ i width)))))))))

(defn- white-space?
  "Unicode's White_Space, what Rust's `str::trim` takes off."
  [c]
  (let [c (int c)]
    (or (<= 0x09 c 0x0d) (= c 0x20) (= c 0x85) (= c 0xa0) (= c 0x1680) (<= 0x2000 c 0x200a)
        (= c 0x2028) (= c 0x2029) (= c 0x202f) (= c 0x205f) (= c 0x3000))))

(defn- read-line-bytes
  "The next line of `in`, with its newline, or nil at the end of input."
  ^bytes [^InputStream in]
  (let [out (ByteArrayOutputStream.)]
    (loop []
      (let [b (.read in)]
        (cond
          (neg? b) (when (pos? (.size out)) (.toByteArray out))
          (= b 10) (do (.write out b) (.toByteArray out))
          :else (do (.write out b) (recur)))))))

(defn- line-answer
  "The answer to one line of input, scrubbed, or nil for a blank line, a
  notification or a response."
  [server ^bytes bs]
  (let [parse-error #(scrub-value (:scrub server identity) (rpc-error nil -32700 (str "parse error: " %)))]
    (if-let [problem (utf8-problem bs)]
      (parse-error (str "the line isn't UTF-8 (" problem ")"))
      (let [line (String. bs StandardCharsets/UTF_8)]
        (when-not (every? white-space? line)
          (let [[message problem] (try [(body/read-json (str/replace line #"[\r\n]+\z" ""))]
                                       (catch clojure.lang.ExceptionInfo e
                                         [nil (or (::body/syntax (ex-data e)) (throw e))]))]
            (if problem
              (parse-error problem)
              (handle-message server message))))))))

(defn serve!
  "Serves `in`'s requests, one JSON-RPC message per line, writing each answer
  as a line to `out`, until `in` ends. A line that isn't JSON, or isn't
  UTF-8, is answered -32700 and serving goes on."
  [server ^InputStream in ^OutputStream out]
  (loop []
    (when-let [bs (read-line-bytes in)]
      (when-let [answer (line-answer server bs)]
        (.write out (.getBytes (str (json/write-str answer) "\n") StandardCharsets/UTF_8))
        (.flush out))
      (recur))))

;; --- reading -------------------------------------------------------------------------

(defn- timestamp-text
  "An instant as jiff displays a `Timestamp`: UTC with `Z`, the fraction's
  trailing zeros left out."
  [^Instant t]
  (let [odt (OffsetDateTime/ofInstant t ZoneOffset/UTC)
        nanos (.getNano odt)]
    (str (format "%04d-%02d-%02dT%02d:%02d:%02d" (.getYear odt) (.getMonthValue odt) (.getDayOfMonth odt)
                 (.getHour odt) (.getMinute odt) (.getSecond odt))
         (when (pos? nanos) (str "." (str/replace (format "%09d" nanos) #"0+$" "")))
         "Z")))

(defn- read-strict
  "`text` parsed, when serde_json would parse it; throws otherwise."
  [^String text]
  (body/parse text)
  (json/read-str text))

(defn- parse-or-text [^String text]
  (try (read-strict text) (catch Exception _ text)))

(defn- json-list [text] (or (json/read-str text) []))

(def ^:private type-columns
  "name, schema, schema_version, owner_tag_key, tag_mappings::text AS tag_mappings,
   sensitive_fields::text AS sensitive_fields, private_fields::text AS private_fields,
   blob_fields::text AS blob_fields")

(defn- context-names [ds]
  (sort (map :name (db/query ds ["SELECT name FROM bounded_contexts"]))))

(defn- require-context!
  "Refuses an unknown bounded context, naming the ones there are."
  [ds context]
  (when-not (db/query-one ds ["SELECT name FROM bounded_contexts WHERE name = ?" context])
    (throw (failed (str "there is no bounded context " context)
                   {"known_bounded_contexts" (vec (context-names ds))}))))

(defn- event-type-rows [ds context]
  (db/query ds [(str "SELECT " type-columns ", external_creation_allowed, direct_creation_allowed,"
                     " system_triggered_schedule, event_read_allowed FROM " (db/schema-ident context)
                     ".event_types ORDER BY name")]))

(defn- command-type-rows [ds context]
  (db/query ds [(str "SELECT " type-columns ", rest_trigger_allowed FROM " (db/schema-ident context)
                     ".command_types ORDER BY name")]))

(defn- stored-blind-tag-keys
  "The tag keys of `context`'s stored blind tags; none when its schema
  predates the table."
  [ds context]
  (let [s (db/schema-ident context)]
    (if (:present (db/query-one ds ["SELECT to_regclass(?) IS NOT NULL AS present" (str s ".blind_tags")]))
      (mapv :tag_key (db/query ds [(str "SELECT tag_key FROM " s ".blind_tags ORDER BY tag_key")]))
      [])))

(defn- blind-tag-keys
  "The tag keys of `context` that are blind: its stored blind tags', and every
  key a stored type maps blind."
  [ds context]
  (into (sorted-set)
        (concat (stored-blind-tag-keys ds context)
                (for [row (concat (event-type-rows ds context) (command-type-rows ds context))
                      m (json-list (:tag_mappings row))
                      :when (get m "blind")]
                  (get m "key")))))

(defn- mappings-json [text]
  (mapv (fn [m] {"key" (get m "key") "field" (get m "field") "blind" (boolean (get m "blind"))}) (json-list text)))

(defn- protections-json [{:keys [sensitive_fields private_fields blob_fields]}]
  {"sensitive_fields" (mapv (fn [f] {"field" (get f "field") "subject_key" (get f "subject_key")
                                     "subject_field" (get f "subject_field")})
                            (json-list sensitive_fields))
   "private_fields" (mapv (fn [f] {"field" (get f "field") "kind" (get f "kind")}) (json-list private_fields))
   "blob_fields" (mapv #(get % "field") (json-list blob_fields))})

(defn- event-type-json [row]
  (merge {"name" (:name row)
          "schema" (parse-or-text (:schema row))
          "schema_version" (:schema_version row)
          "tag_mappings" (mappings-json (:tag_mappings row))
          "owner_tag_key" (:owner_tag_key row)
          "external_creation_allowed" (:external_creation_allowed row)
          "direct_creation_allowed" (:direct_creation_allowed row)
          "system_triggered_schedule" (:system_triggered_schedule row)
          "event_read_allowed" (:event_read_allowed row)}
         (protections-json row)))

(defn- command-type-json [row]
  (merge {"name" (:name row)
          "schema" (parse-or-text (:schema row))
          "schema_version" (:schema_version row)
          "tag_mappings" (mappings-json (:tag_mappings row))
          "owner_tag_key" (:owner_tag_key row)
          "rest_trigger_allowed" (:rest_trigger_allowed row)}
         (protections-json row)))

;; --- events --------------------------------------------------------------------------

(defn redact-payload
  "What a tool shows of a stored payload (skilj-mcp's `redact_payload`): each
  of the `sensitive` and `private` fields holding a value replaced by its
  marker. A payload that isn't JSON, or isn't an object while fields are
  declared, or whose declared `outer.inner` field has an `outer` that isn't
  an object, is shown as a marker of its own: its data might be there in
  another shape."
  [^String payload-json sensitive private]
  (let [parsed (try (read-strict payload-json) (catch Exception _ ::not-json))]
    (cond
      (= ::not-json parsed) "[redacted: a payload that isn't JSON]"
      (not (map? parsed)) (if (or (seq sensitive) (seq private))
                            "[redacted: a payload that isn't a JSON object]"
                            parsed)
      :else
      (reduce (fn [p [^String field marker]]
                (let [[outer inner] (str/split field #"\." 2)]
                  (if inner
                    (let [o (get p outer)]
                      (cond
                        (map? o) (if (some? (get o inner)) (assoc-in p [outer inner] marker) p)
                        (some? o) (reduced "[redacted: a payload whose declared field could not be resolved]")
                        :else p))
                    (if (some? (get p field)) (assoc p field marker) p))))
              parsed
              (concat (map (fn [f] [f sensitive-marker]) sensitive)
                      (map (fn [f] [f private-marker]) private))))))

(defn- fields-of [text] (mapv #(get % "field") (json-list text)))

(defn- blob-count [^String payload-json]
  (try (count (blobs/find-refs (json/read-str payload-json))) (catch Exception _ 0)))

(defn- stances
  "What was said about the events at `sequences`: position to
  `{:retracted :doubted}`, the sequences of a retraction and of an open
  doubt (skilj's `event_stances`)."
  [ds context sequences]
  (if (empty? sequences)
    {}
    (reduce (fn [m {:keys [tag_value sequence event_type_name]}]
              (if-let [position (parse-long tag_value)]
                (update m position (fn [st]
                                     (case event_type_name
                                       "EventRetracted" (assoc st :retracted sequence :doubted nil)
                                       "EventDoubted" (assoc st :doubted sequence)
                                       "DoubtLifted" (assoc st :doubted nil)
                                       (or st {}))))
                m))
            {}
            (db/query ds [(str "SELECT tag_value, sequence, event_type_name FROM " (db/schema-ident context)
                               ".event_tags WHERE tag_key = ANY(?::text[]) AND tag_value = ANY(?::text[])"
                               " ORDER BY sequence")
                          (into-array String ["skilj_retracts" "skilj_doubts"])
                          (into-array String (map str sequences))]))))

(defn- events-json
  "`events` of `context` as the tools give them, newest first: each with its
  metadata, its origin, its payload redacted, what was said about it and its
  blobs."
  [ds context events]
  (let [said (stances ds context (map :sequence events))
        types (registry/event-types ds context (distinct (map :event-type events)))
        command-ids (distinct (keep #(get-in % [:origin :command-id]) events))
        commands (into {} (map (juxt :id identity))
                       (when (seq command-ids)
                         (db/query ds [(str "SELECT id, external_id, command_type_name FROM " (db/schema-ident context)
                                            ".commands WHERE id = ANY(?::bigint[])")
                                       (into-array Long (map long command-ids))])))]
    (vec (for [{:keys [sequence event-type payload-json tags metadata origin]} (sort-by :sequence > events)
               :let [{:keys [retracted doubted]} (get said sequence)
                     type-row (get types event-type)
                     blobs (blob-count payload-json)
                     markers (str (cond retracted (str " [retracted by #" retracted "]")
                                        doubted (str " [in doubt by #" doubted "]"))
                                  (case blobs 0 "" 1 " [1 blob]" (str " [" blobs " blobs]")))
                     command (get commands (:command-id origin))]]
           (merge {"sequence" sequence
                   "event_type" event-type
                   "schema_version" (:version metadata)
                   "created_at" (timestamp-text (:created-at metadata))
                   "client_id" (:client-id metadata)
                   "correlation_id" (:correlation-id metadata)
                   "causation_id" (:causation-id metadata)
                   "origin" (:kind origin)
                   "tags" (mapv q/tag->json tags)
                   "payload" (redact-payload payload-json (fields-of (:sensitive_fields type-row))
                                             (fields-of (:private_fields type-row)))
                   "blob_count" blobs
                   "retracted_by" retracted
                   "in_doubt_by" doubted
                   "markers" (str/trim markers)}
                  (case (:kind origin)
                    "command_triggered" {"command_id" (:external_id command)
                                         "command_type" (:command_type_name command)}
                    ;; The source's content may hold what the type protects; only
                    ;; where it came from is shown.
                    "external_triggered" {"source_context" (:source-context origin)}
                    {}))))))

;; --- arguments -----------------------------------------------------------------------

(defn- string-argument [arguments key]
  (let [v (get arguments key)]
    (if (and (string? v) (not= "" v)) v (throw (invalid-arguments (str key " is required, a string"))))))

(defn- payload-argument
  "The `payload` argument as JSON text: an object, or a string holding one."
  [arguments]
  (let [v (get arguments "payload")]
    (cond
      (map? v) (json/write-str v)
      (string? v) (let [parsed (try (read-strict v) (catch Exception _ nil))]
                    (if (map? parsed)
                      (json/write-str parsed)
                      (throw (invalid-arguments "payload is the command's JSON object"))))
      :else (throw (invalid-arguments "payload is required: the command's JSON object")))))

(defn- limit-argument [arguments default max]
  (let [v (get arguments "limit")]
    (cond
      (nil? v) default
      (and (integer? v) (<= 1 v max)) (long v)
      :else (throw (invalid-arguments (str "limit is an integer from 1 to " max))))))

(def ^:private command-input-schema
  {"type" "object"
   "properties" {"bounded_context" {"type" "string" "description" "The bounded context's name."}
                 "command_type" {"type" "string" "description" "The command type's name."}
                 "payload" {"type" "object" "description" "The command's payload, as it would be submitted."}}
   "required" ["bounded_context" "command_type" "payload"]})

(def ^:private command-history-input-schema
  (assoc-in command-input-schema ["properties" "limit"]
            {"type" "integer" "minimum" 1 "maximum" max-history-limit
             "description" (str "How many of the matching events to show at most, newest first; "
                                default-history-limit " when left out. total counts them all.")}))

;; --- the tools that need only the database -------------------------------------------

(defn- count-rows [ds context table]
  (:n (db/query-one ds [(str "SELECT count(*) AS n FROM " (db/schema-ident context) "." table)])))

(defn- list-bounded-contexts [{:keys [ds]}]
  {:name "list_bounded_contexts"
   :description (str "Lists every bounded context in the database: its name, status, when it was created, and how"
                     " many event types, command types and projections it registers. Start here.")
   :input-schema {"type" "object" "properties" {}}
   :call (fn [_]
           {"bounded_contexts"
            (vec (for [{:keys [name status created_at template]}
                       (sort-by :name (db/query ds ["SELECT name, status, created_at, template FROM bounded_contexts"]))]
                   {"name" name
                    "status" status
                    "created_at" (timestamp-text (db/->instant created_at))
                    "template" template
                    "event_types" (count-rows ds name "event_types")
                    "command_types" (count-rows ds name "command_types")
                    "projections" (count-rows ds name "projections")}))})})

(defn- describe-bounded-context [{:keys [ds]}]
  {:name "describe_bounded_context"
   :description (str "Describes one bounded context as stored: each event type and command type with its schema,"
                     " schema version, tag mappings (blind ones marked), owner tag key, sensitive, private and blob"
                     " fields, and each projection with the event types it consumes.")
   :input-schema {"type" "object"
                  "properties" {"bounded_context" {"type" "string" "description" "The bounded context's name."}}
                  "required" ["bounded_context"]}
   :call (fn [arguments]
           (let [context (string-argument arguments "bounded_context")
                 _ (require-context! ds context)
                 s (db/schema-ident context)
                 consumed (group-by :projection_name
                                    (db/query ds [(str "SELECT j.projection_name, et.name FROM " s ".event_types et"
                                                       " JOIN " s ".projection_consumed_event_types j"
                                                       " ON j.event_type_name = et.name"
                                                       " ORDER BY j.projection_name, et.name")]))]
             {"bounded_context" context
              "event_types" (mapv event-type-json (event-type-rows ds context))
              "command_types" (mapv command-type-json (command-type-rows ds context))
              "projections" (vec (for [p (sort-by :name (db/query ds [(str "SELECT name, schema_version, sync,"
                                                                          " caught_up_to, owner_tag_key FROM " s
                                                                          ".projections")]))]
                                   {"name" (:name p)
                                    "schema_version" (:schema_version p)
                                    "sync" (:sync p)
                                    "consumed_event_types" (mapv :name (get consumed (:name p)))
                                    "caught_up_to" (:caught_up_to p)
                                    "owner_tag_key" (:owner_tag_key p)}))
              "blind_tags" (stored-blind-tag-keys ds context)}))})

(defn- tags-argument [arguments]
  (let [v (get arguments "tags")
        refused #(throw (invalid-arguments "tags are objects with a string key and a string or null value"))]
    (cond
      (nil? v) []
      (sequential? v) (mapv (fn [item]
                              (let [key (when (map? item) (get item "key"))
                                    value (when (map? item) (get item "value"))]
                                (if (and (string? key) (or (nil? value) (string? value)))
                                  {:key key :value value}
                                  (refused))))
                            v)
      :else (throw (invalid-arguments "tags is an array")))))

(defn- read-events [{:keys [ds]}]
  {:name "read_events"
   :description (str "Reads a bounded context's newest events, newest first: of one of event_types (any type when"
                     " left out), carrying every tag in tags, at most limit (default " default-event-limit ", at most "
                     max-event-limit "). Each event has its sequence, type, metadata, tags and payload, and whether it"
                     " is retracted or in doubt. A blind tag can't be filtered on: its stored value is a keyed hash. "
                     redaction-note)
   :input-schema {"type" "object"
                  "properties" {"bounded_context" {"type" "string" "description" "The bounded context's name."}
                                "event_types" {"type" "array" "items" {"type" "string"}
                                               "description" "Only events of these types; every type when left out."}
                                "tags" {"type" "array"
                                        "items" {"type" "object"
                                                 "properties" {"key" {"type" "string"}
                                                               "value" {"type" ["string" "null"]}}
                                                 "required" ["key" "value"]}
                                        "description" "Only events carrying every one of these tags."}
                                "limit" {"type" "integer" "minimum" 1 "maximum" max-event-limit
                                         "description" (str "How many events at most; " default-event-limit
                                                            " when left out.")}}
                  "required" ["bounded_context"]}
   :call (fn [arguments]
           (let [context (string-argument arguments "bounded_context")
                 event-types (let [v (get arguments "event_types")]
                               (cond (nil? v) []
                                     (sequential? v) (if (every? string? v)
                                                       (vec v)
                                                       (throw (invalid-arguments "event_types are strings")))
                                     :else (throw (invalid-arguments "event_types is an array"))))
                 tags (tags-argument arguments)
                 limit (limit-argument arguments default-event-limit max-event-limit)
                 _ (require-context! ds context)
                 blind (blind-tag-keys ds context)]
             (when-let [{:keys [key]} (some #(when (contains? blind (:key %)) %) tags)]
               (throw (failed (str "tag key " key " is a blind tag of bounded context " context ": its stored value"
                                   " is a keyed hash, so a plaintext value can't match it")
                              {"blind_tag_keys" (vec blind)})))
             (let [s (db/schema-ident context)
                   types (into-array String event-types)
                   [first-tag & more] tags
                   found (if first-tag
                           (events/select-events
                            ds context
                            (str "WHERE sequence IN (SELECT r.sequence FROM " s ".event_tag_refs r"
                                 " WHERE r.tag_id = " s ".event_tag_id(?::text, ?::text))"
                                 " AND tags @> ?::jsonb"
                                 " AND (cardinality(?::text[]) = 0 OR event_type_name = ANY(?::text[]))"
                                 " ORDER BY sequence DESC LIMIT ?")
                            [(:key first-tag) (:value first-tag) (json/write-str (mapv q/tag->json more))
                             types types limit])
                           (events/select-events
                            ds context
                            (str "WHERE (cardinality(?::text[]) = 0 OR event_type_name = ANY(?::text[]))"
                                 " ORDER BY sequence DESC LIMIT ?")
                            [types types limit]))]
               {"bounded_context" context
                "count" (count found)
                "events" (events-json ds context found)})))})

;; --- the tools that need the application's declarations ------------------------------

(defn- declaring-context
  "The bounded context whose declaration dispatches `context`: itself, or for
  a tenant its template; nil when this application declares neither."
  [{:keys [ds contexts]} context]
  (if (contains? contexts context)
    context
    (let [t (:dispatch_template (db/query-one ds ["SELECT dispatch_template FROM bounded_contexts WHERE name = ?"
                                                  context]))]
      (when (contains? contexts t) t))))

(defn- definition [app context command-type]
  (when-let [declaring (declaring-context app context)]
    (some #(when (= command-type (:name %)) %) (get-in app [:contexts declaring :command-types]))))

(defn- underivable-blind-tags
  "The blind tag keys the command's tags and query hash in `context` that
  can't be derived as stored, each with why: no blind index key, a key this
  application doesn't declare, a stored tag startup would refuse, or one
  stored without a fingerprint. Checked on every call, on the application's
  own index, which takes in each stored tag's generation."
  [{:keys [ds blind-index key-configured?]} context ct definition]
  (let [mappings (concat (map q/json->mapping (json-list (:tag_mappings ct)))
                         (mapcat :tag-mappings (:consistency-query definition)))
        keys (into (sorted-set) (comp (filter #(or (:blind %) (blind/declares? blind-index context (:key %))))
                                      (map :key))
                   mappings)]
    (cond
      (empty? keys) (sorted-map)

      (not key-configured?)
      (into (sorted-map) (map (fn [k] [k (str "no key: the application's configure sets no blind index key here,"
                                              " so a blind tag's keyed hash can't be derived")]))
            keys)

      :else
      (let [{:keys [problems missing]} (blind/stored-problems ds blind-index false)]
        (into (sorted-map)
              (keep (fn [k]
                      (cond
                        (not (blind/declares? blind-index context k))
                        [k "this application declares no BlindTag for this key in this bounded context"]

                        (some #(and (= context (:context %)) (= k (:tag-key %))) problems)
                        [k (str "the stored blind tag doesn't match this application's: "
                                (ex-message (:error (some #(when (and (= context (:context %)) (= k (:tag-key %))) %)
                                                          problems))))]

                        (some (fn [[c tag-key]] (and (= context c) (= k tag-key))) missing)
                        [k (str "the stored blind tag has no key fingerprint recorded, so the configured key can't be"
                                " shown to be the one it was stored with")])))
              keys)))))

(defn- command-call
  "The command type, payload and blind-tag check every in-process command
  tool starts with."
  [{:keys [ds] :as app} arguments]
  (let [context (string-argument arguments "bounded_context")
        name (string-argument arguments "command_type")
        payload-json (payload-argument arguments)
        hint {"hint" (str "a type this application registers but the database doesn't have was skipped or refused at"
                          " startup: see reconciliation_state")}
        _ (try (require-context! ds context)
               (catch clojure.lang.ExceptionInfo e (throw (with-details e hint))))
        rows (command-type-rows ds context)
        ct (or (some #(when (= name (:name %)) %) rows)
               (throw (failed (str "bounded context " context " has no command type " name " registered")
                              (merge {"code" "unregistered_command_type" "known_command_types" (mapv :name rows)}
                                     hint))))
        _ (when (seq (schema/errors (:schema ct) payload-json))
            (let [{:keys [hint guide]} (get @rest/guidance "payload_does_not_match_schema")]
              (throw (failed "this payload does not validate against its type's registered schema"
                             {"code" "payload_does_not_match_schema" "hint" hint "guide" guide
                              "schema" (parse-or-text (:schema ct))}))))
        definition (definition app context name)]
    {:context context
     :name name
     :payload-json payload-json
     :ct ct
     :definition definition
     :underivable (underivable-blind-tags app context ct definition)}))

(defn- history-error
  "A history read's error as a tool's: a column or table the bounded
  context's schema lacks says the application has to start once."
  [^Throwable t]
  (if (contains? #{"42703" "42P01"} (some-> (sql-cause t) (.getSQLState)))
    (with-details (tool-error t)
      {"hint" (str "the bounded context's schema is behind what this version reads, and this server writes nothing:"
                   " start the application's server once to upgrade it")})
    (throw t)))

(defn- history
  "The history the command is decided on, read without the `without` blind
  tag keys."
  [{:keys [ds blind-index]} {:keys [context payload-json ct definition]} without]
  (let [narrow (fn [mappings] (vec (remove #(contains? without (:key %)) mappings)))
        ct (update ct :tag_mappings #(json/write-str (mapv q/mapping->json (narrow (map q/json->mapping (json-list %))))))
        definition (cond-> definition
                     (:consistency-query definition)
                     (update :consistency-query #(mapv (fn [item] (update item :tag-mappings narrow)) %)))]
    (try (commands/read-history ds context ct payload-json definition blind-index)
         (catch Exception e (throw (history-error e))))))

(defn- history-json
  "A history as the tools give it: its query, tags, snapshot items and
  events, newest first - the newest `limit` of them, or with no limit all."
  [{:keys [ds]} {:keys [context name definition underivable]} {:keys [tags consistency-query matching-events states]}
   limit]
  (let [shown (cond->> (sort-by :sequence > matching-events) limit (take limit))]
    {"bounded_context" context
     "command_type" name
     "query_source" (cond (nil? definition)
                          "default (stored tag mappings): this application doesn't register the command type"
                          (empty? consistency-query)
                          "default (registered tag mappings): the command type declares no consistency_query()"
                          :else "registered consistency_query()")
     "exact" (empty? underivable)
     "underivable_tags" (mapv (fn [[k reason]] {"key" k "reason" reason}) underivable)
     "consistency_tags" (mapv q/tag->json tags)
     "query" (mapv q/item->json (q/effective-query consistency-query tags))
     ;; skilj's older form, a snapshot named beside decide(), isn't offered.
     "snapshot" nil
     "snapshot_items" (mapv (fn [{:keys [snapshot tag-value folded-through]}]
                              {"snapshot" snapshot "tag_value" tag-value "folded_through" folded-through})
                            states)
     "count" (count shown)
     "total" (count matching-events)
     "truncated" (< (count shown) (count matching-events))
     "events" (events-json ds context shown)}))

(defn- command-history [app]
  {:name "command_history"
   :description (str "Shows the events a command of command_type with payload would be decided on, newest first: read"
                     " with the registered consistency_query() (or the default query, one item per tag mapping, when the"
                     " command type declares none), its snapshot and its blind tags, as the server reads them. `exact` is"
                     " false when a blind tag couldn't be derived as stored (listed in underivable_tags with the reason):"
                     " the history shown is then read without that tag, broader than the one decide() sees. "
                     history-limit-note " " redaction-note)
   :input-schema command-history-input-schema
   :call (fn [arguments]
           (let [limit (limit-argument arguments default-history-limit max-history-limit)
                 call (command-call app arguments)]
             ;; The whole history is read, as decide sees it; only what is shown
             ;; is limited.
             (history-json app call (history app call (set (keys (:underivable call)))) limit)))})

(defn- sensitive-fields
  "The sensitive fields the command type and the event types of `events`
  declare: what a replay refuses on."
  [{:keys [ds]} {:keys [context name ct]} events]
  (let [types (registry/event-types ds context (distinct (map :event-type events)))]
    (into (mapv (fn [f] {"command_type" name "field" f}) (fields-of (:sensitive_fields ct)))
          (for [t (distinct (map :event-type events))
                f (fields-of (:sensitive_fields (get types t)))]
            {"event_type" t "field" f}))))

(defn- refused-sensitive [app call history]
  (when-let [sensitive (seq (sensitive-fields app call (:matching-events history)))]
    {"replayed" false
     "reason" sensitive-refusal
     "sensitive_fields" (vec sensitive)
     "history" (history-json app call history nil)}))

(defn- needs-a-key?
  "Whether one of the would-be `events` has a sensitive field naming a
  subject: what a key provider would encrypt, which a replay doesn't show."
  [{:keys [ds]} context events]
  (let [types (registry/event-types ds context (distinct (map :event-type events)))]
    (boolean (some (fn [{:keys [event-type payload-json]}]
                     (let [fields (enc/sensitive-fields (:sensitive_fields (get types event-type)))]
                       (and (seq fields) (seq (enc/subjects fields (json/read-str payload-json))))))
                   events))))

(defn- replay-command [{:keys [ds blind-index] :as app}]
  {:name "replay_command"
   :description (str "Replays the decision for a command of command_type with payload: reads the history"
                     " command_history shows and runs the registered decide() on it, writing nothing. Answers outcome"
                     " accepted with the events it would append, or rejected with its reason and kind, and the events"
                     " decided on. Not replayed (replayed: false, with the reason and the history) when the command type"
                     " or an event of the history declares a sensitive field - nothing is decrypted here - or when a"
                     " blind tag can't be derived as stored. " redaction-note " The rejection reason and any error"
                     " message are the application's own text and are not redacted, and decide() is handed private"
                     " fields in plaintext, as a GraphQL or REST dry run is: a reason that echoes one shows it.")
   :input-schema command-input-schema
   :call (fn [arguments]
           (let [{:keys [context name payload-json definition underivable] :as call} (command-call app arguments)
                 without (set (keys underivable))
                 read (history app call without)
                 refused (when (empty? underivable) (refused-sensitive app call read))]
             (cond
               (seq underivable)
               {"replayed" false
                "reason" (str "a blind tag of the command can't be derived as stored (see underivable_tags): the history"
                              " decide() would see can't be read, so the decision isn't replayed")
                "history" (history-json app call read nil)}

               refused refused

               (nil? (:decide definition))
               (throw (tool-error (ex-info "no decide" {:skilj/error :no-decider})))

               :else
               (let [result (try (commands/dry-run ds context name nil definition
                                                   {:raw-payload payload-json :blind-index blind-index
                                                    :any-status? true})
                                 (catch clojure.lang.ExceptionInfo e
                                   (if (#{:sensitive-history-unavailable :encryption-master-key-not-configured}
                                        (:skilj/error (ex-data e)))
                                     ::sensitive
                                     (throw (history-error e))))
                                 (catch Exception e (throw (history-error e))))
                     ;; A sensitive event committed since the read above is a
                     ;; refusal, not an acceptance.
                     again #(history app call without)]
                 (cond
                   (= ::sensitive result)
                   (let [read (again)]
                     (or (refused-sensitive app call read)
                         (throw (failed "the history decide() was handed is sensitive" {}))))

                   (and (:accepted result) (needs-a-key? app context (:events result)))
                   (let [read (again)]
                     (or (refused-sensitive app call read)
                         {"replayed" true
                          "outcome" "accepted"
                          "events" nil
                          "note" (str "decide() accepted the command, and the command or an event it would append"
                                      " carries a sensitive field, which is never shown here: the events aren't shown")
                          "matching_events" (events-json ds context (:matching-events read))}))

                   (:accepted result)
                   (let [types (registry/event-types ds context (distinct (map :event-type (:events result))))]
                     {"replayed" true
                      "outcome" "accepted"
                      "events" (mapv (fn [{:keys [event-type tags payload-json]}]
                                       (let [t (get types event-type)]
                                         {"event_type" event-type
                                          "tags" (mapv q/tag->json tags)
                                          "payload" (redact-payload payload-json (fields-of (:sensitive_fields t))
                                                                    (fields-of (:private_fields t)))}))
                                     (:events result))
                      "matching_events" (events-json ds context (:all-matching-events result))})

                   :else
                   {"replayed" true
                    "outcome" "rejected"
                    "reason" (:reason result)
                    "kind" (:kind result)
                    "matching_events" (events-json ds context (:all-matching-events result))})))))})

(def ^:private preview-note
  "what startup would do now, not a record of what the running instance did")

(defn- reconciliation-state
  "skilj's `reconciliation_state`: the doctor's errors and warnings for the
  application, read only, and the preflight's verdict."
  [{:keys [ds config]}]
  {:name "reconciliation_state"
   :description (str "Previews what startup would do with this application's registrations now, computed read-only"
                     " with the doctor's checks: every error and warning finding - a registration skipped for lack of"
                     " access (skipped_no_access), a schema startup refuses (schema_incompatible), a stored blind tag"
                     " or key that differs, and the like - each with its code, message, hint and guide, and the"
                     " preflight's verdict. It is " preview-note ".")
   :input-schema {"type" "object" "properties" {}}
   :call (fn [_]
           (let [report ((requiring-resolve 'skilj.doctor/doctor)
                         (-> config (dissoc :database-url) (assoc :datasource ds)))]
             {"preview" preview-note
              "has_errors" ((requiring-resolve 'skilj.doctor/has-errors?) report)
              "findings" (vec (for [{:keys [severity] :as f} (:findings report)
                                    :when (not= :info severity)]
                                {"severity" (name severity) "code" (:code f) "bounded_context" (:bounded-context f)
                                 "kind" (:kind f) "name" (:name f) "fields" (:fields f) "message" (:message f)
                                 "hint" (:hint f) "guide" (:guide f)}))
              "preflight" (when-let [{:keys [verdict] :as preflight} (:preflight report)]
                            {"verdict" (str/replace (name verdict) "-" "_")
                             "summary" ((requiring-resolve 'skilj.preflight/summary) preflight)})}))})

;; --- the server ----------------------------------------------------------------------

(def ^:private config-keys
  "What the debugging server reads of `start!`'s config: the declarations,
  and what the doctor checks them with."
  [:contexts :blind-index-key :previous-blind-index-keys :key-provider :legacy-encryption-master-key
   :master-key-rotation :application-version :graphql-federation :agent-endpoint :identity-provider])

(defn server
  "The debugging server for the application `config` declares - the config
  `start!` takes; its declarations and keys are read, and what
  reconciliation_state's doctor checks them with - on `ds`, which should be read only
  (see `skilj.db/datasource`'s `:read-only?`). `:scrub` is applied to every
  string the server sends."
  ([ds config] (server ds config {}))
  ([ds {:keys [contexts blind-index-key previous-blind-index-keys] :as config*} {:keys [scrub]}]
   (let [config (select-keys config* config-keys)
         contexts (snapshots/attach contexts)
         app {:ds ds
              :config config
              :contexts contexts
              :key-configured? (some? blind-index-key)
              :blind-index (blind/index (cond-> (vec previous-blind-index-keys) blind-index-key (conj blind-index-key))
                                        (into {} (for [[c {:keys [blind-tags]}] contexts, d blind-tags]
                                                   [[c (:tag-key d)] d]))
                                        (fn [c] (when-not (contains? contexts c)
                                                  (:dispatch_template (db/query-one ds ["SELECT dispatch_template FROM
                                                                                        bounded_contexts WHERE name = ?"
                                                                                        c])))))}]
     {:name "skilj"
      :version @version
      :instructions instructions
      :scrub (or scrub identity)
      :tools (mapv #(% app) [list-bounded-contexts describe-bounded-context read-events command-history
                             replay-command reconciliation-state])})))

;; --- the command line ----------------------------------------------------------------

(def ^:private usage
  "usage: mcp [--local]
       mcp agent-tools

A read-only MCP server on standard input and output for debugging this
application (docs/architecture.md §262 in the skilj repository). It writes
nothing and decrypts no event or command. For local and development
databases, never production.

  DATABASE_URL        the database it serves, a postgres:// or jdbc: URL;
                      without it, the config's :database-url
  --local             finds the running local-mode server's embedded
                      Postgres (start the application in local mode first);
                      starts and stops nothing

Exits 0 when its input ends, 1 when it can't start, and 2 for a usage
error.

`mcp agent-tools` prints the tool definitions of the command types marked
:agent-callable as JSON, [{name, description, inputSchema}], for an agent
framework's function calling (docs/architecture.md §263), and exits 0;
it connects to nothing. Exits 1 when a marked command type can't be a
tool.")

(defn- usage-error [^Writer err problem]
  (.write err (str "mcp: " problem "\n\n" usage "\n"))
  (.flush err)
  2)

(defn- print-agent-tools [contexts ^OutputStream out ^Writer err]
  (try
    (let [text (str (json/write-pretty (agent-tools/definitions contexts)) "\n")]
      (.write out (.getBytes text StandardCharsets/UTF_8))
      (.flush out)
      0)
    (catch clojure.lang.ExceptionInfo e
      (if (:skilj/error (ex-data e))
        (do (.write err (str "mcp agent-tools: " (ex-message e) "\n")) (.flush err) 1)
        (throw e)))))

(defn- serve-database [config url ^InputStream in ^OutputStream out ^Writer err]
  (let [scrub #(redact-database-password % url)
        ds (try (db/datasource url {:read-only? true})
                (catch Exception e
                  (.write err (str "mcp: could not connect to the database: " (scrub (str (ex-message e))) "\n"))
                  (.flush err)
                  nil))]
    (if-not ds
      1
      (try
        (serve! (server ds config {:scrub scrub}) in out)
        0
        (catch java.io.IOException e
          (.write err (str "mcp: " (scrub (str (ex-message e))) "\n"))
          (.flush err)
          1)
        (finally (db/close-datasource ds))))))

(defn run
  "The front end of an application's `mcp` entry point (skilj's
  `skilj::mcp::run`): serves `config`'s application - the config `start!`
  takes - over MCP on standard input and output until the input ends, from
  the database `DATABASE_URL` names, or the config's `:database-url`.
  `args` may hold `--help`, or `agent-tools`, which prints the agent tool
  definitions of the command types marked `:agent-callable` and connects to
  nothing. Answers the exit status: 0 when the input ended, 1 when it
  couldn't start, 2 for a usage error.

  While it serves, `System/out` and `*out*` go to standard error, so nothing
  the application prints mixes with the protocol. The options replace the
  environment (`:env`, a function of a variable's name), the input and output
  streams (`:in`, `:out`) and the writer errors go to (`:err`), for tests."
  ([args config] (run args config {}))
  ([args config {:keys [env in out err]}]
   (let [env (or env #(System/getenv ^String %))
         err (or err (java.io.OutputStreamWriter. System/err StandardCharsets/UTF_8))
         [status flags] (reduce (fn [[_ flags] arg]
                                  (case arg
                                    ("-h" "--help") (reduced [:help flags])
                                    "agent-tools" [nil (conj flags :agent-tools)]
                                    "--local" [nil (conj flags :local)]
                                    (reduced [(str "unknown argument " arg) flags])))
                                [nil #{}] args)]
     (cond
       (= :help status) (do (.write ^Writer err (str usage "\n")) (.flush ^Writer err) 0)
       status (usage-error err status)
       (and (:agent-tools flags) (:local flags)) (usage-error err "agent-tools takes no other argument")
       (:agent-tools flags) (print-agent-tools (:contexts config) (or out System/out) err)
       (and (:local flags) (not-empty (env "DATABASE_URL")))
       (usage-error err "--local serves local mode's running server; unset DATABASE_URL, or leave out --local")
       :else
       (let [local-config (when (:local flags)
                            (try (local/config-from-env env)
                                 (catch clojure.lang.ExceptionInfo e e)))
             found (when (and local-config (not (instance? Throwable local-config)))
                     (try (local/running-database-url local-config)
                          (catch clojure.lang.ExceptionInfo e e)))
             url (if (:local flags) found (or (not-empty (env "DATABASE_URL")) (:database-url config)))]
         (cond
           (instance? Throwable local-config)
           (usage-error err (str "local mode's settings: " (ex-message local-config)))

           (instance? Throwable found)
           (do (.write ^Writer err (str "mcp: finding local mode's server failed: " (ex-message found) "\n"))
               (.flush ^Writer err)
               1)

           (and (:local flags) (nil? found))
           (do (.write ^Writer err (str "mcp: local mode's server isn't running on " (:data-dir local-config)
                                        "; start the application in local mode first (this server starts and"
                                        " stops nothing)\n"))
               (.flush ^Writer err)
               2)

           (nil? url) (usage-error err "set DATABASE_URL, or pass --local to use local mode's running server")
           out (serve-database config url (or in System/in) out err)
           :else
           ;; The protocol keeps standard output to itself.
           (let [stdout System/out]
             (System/setOut System/err)
             (try
               (binding [*out* *err*]
                 (serve-database config url (or in System/in) stdout err))
               (finally (System/setOut stdout))))))))))
