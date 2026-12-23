(ns skilj.rest
  "skilj's REST surface (skilj-rest), served by skilj-clj: the same routes
  under `/v1`, the same request and response bodies, status codes and error
  bodies, authenticated by the same `Authorization: Bearer <id>.<secret>`
  access tokens. A client - an adapter, a broker bridge, a workflow - can't
  tell which runtime answered.

  `handler` is a plain function from a request map to a response map, to be
  mounted in any web server; `start-server!` serves it on http-kit, with
  GraphQL's WebSocket subscriptions (`skilj.graphql.ws`).

    request  {:method \"POST\" :path \"/v1/commands/trigger\" :query \"a=b\"
              :headers {\"authorization\" \"Bearer ..\"} :body \"{..}\"}
    response {:status 200 :headers {\"content-type\" \"application/json\"} :body \"{..}\"}

  Header names are matched case-insensitively."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.adapters :as adapters]
            [skilj.json :as json]
            [skilj.rest.body :as body]
            [skilj.timestamp :as ts]
            [skilj.tokens :as tokens]
            [org.httpkit.server :as hk]))

;; --- errors ------------------------------------------------------------------

(defn- tsv-resource [name]
  (->> (slurp (io/resource name) :encoding "UTF-8")
       str/split-lines
       (remove #(or (str/blank? %) (str/starts-with? % "#")))
       (map #(str/split % #"\t" -1))))

(def ^:private messages
  "skilj's message template per error code."
  (delay (into {} (map (fn [[code msg]] [code msg])) (tsv-resource "skilj/error_messages.tsv"))))

(def guidance
  "skilj's hint and guide per error code (a delay)."
  (delay (into {} (map (fn [[code hint guide]] [code {:hint hint :guide guide}]))
               (tsv-resource "skilj/error_guidance.tsv"))))

(defn- debug-str
  "A string as Rust's `{:?}` shows it."
  [s]
  (json/write-ordered (str s)))

(defn message-for
  "skilj's message for `code`, its placeholders filled from `args`."
  [code args]
  (when-let [template (@messages code)]
    (str/replace template #"\{([A-Za-z0-9_]*)(:\?)?\}"
                 (fn [[_ k debug?]]
                   (let [v (get args k (get args (keyword k)))]
                     (cond (nil? v) (str "{" k "}")
                           debug? (debug-str v)
                           :else (str v)))))))

(defn- error-response
  "skilj's error body for `code`, with its hint and guide when skilj has
  them."
  [status code message]
  (let [{:keys [hint guide]} (@guidance code)]
    {:status status
     :body (cond-> (array-map "code" code "message" message)
             hint (assoc "hint" hint)
             guide (assoc "guide" guide))}))

(defn- refuse
  "Ends the request with skilj's error `code` and `status`."
  ([status code] (refuse status code (message-for code {})))
  ([status code message]
   (throw (ex-info message {::status status ::code code ::message message}))))

(def ^:private statuses
  "skilj-rest's status per error code (`status_for`); anything else is 500."
  {"token_not_active" 403 "grant_not_active" 403 "insufficient_access_level" 403
   "unscoped_admin_required" 403 "grant_bounded_context_mismatch" 403 "grant_scope_mismatch" 403
   "bounded_context_archived" 409 "not_manual_ack_cursor" 409 "no_read_cursor" 409
   "acknowledgement_regresses" 409 "invalid_filter" 400 "cursor_ack_mode_mismatch" 400
   "external_creation_not_allowed" 403 "direct_creation_not_allowed" 403
   "event_read_not_allowed" 403 "rest_trigger_not_allowed" 403
   "payload_does_not_match_schema" 400 "payload_too_large" 413
   "reserved_idempotency_key_prefix" 400 "idempotency_key_too_long" 400
   "dedupe_and_idempotency_key" 400 "epoch_changed" 409 "sync_projection_not_declared" 503
   "schema_incompatible" 409 "tag_mapping_key_dropped" 409 "not_processed" 409})

(def ^:private codes
  "skilj's code for each `:skilj/error` the port raises, where the two
  spell it differently."
  {:invalid-credential "unrecognised_credential"
   :wrong-token-kind "wrong_token_variant"
   :invalid-payload "payload_does_not_match_schema"
   :invalid-event-payload "payload_does_not_match_schema"
   :malformed-dedupe "dedupe_and_idempotency_key"
   :too-many-items "batch_too_large"
   :unknown-command-type "no_decider_registered"
   :after-past-latest "invalid_request"
   :no-decider "no_decider_registered"})

(defn core-error
  "The status, code and message of an ex-info a skilj-clj function threw."
  [^Exception e]
  (let [{error :skilj/error :as data} (ex-data e)
        code (or (codes error) (str/replace (name error) "-" "_"))
        status (case code
                 "unrecognised_credential" 401
                 "wrong_token_variant" 403
                 "invalid_request" 400
                 "batch_too_large" 400
                 (statuses code 500))
        message (or (::message data)
                    (message-for code (merge (into {} (map (fn [[k v]] [(name k) v])) data)
                                             (when-let [v (or (:projection data) (:event-type data))] {"0" v})
                                             {"CORRELATION_ID_MAX_LEN" 200 "SUBJECT_KEY" "secret"}))
                    (.getMessage e))]
    [status code message]))

(defn- item-error
  "A failed batch item's `{\"error\": ..}`."
  [status code message]
  (let [{:keys [hint guide]} (@guidance code)]
    (array-map "error" (cond-> (array-map "status" status "code" code "message" message)
                         hint (assoc "hint" hint)
                         guide (assoc "guide" guide)))))

;; --- requests ----------------------------------------------------------------

(defn- header [request name]
  (some (fn [[k v]] (when (.equalsIgnoreCase ^String name ^String k) v)) (:headers request)))

(defn- credential
  "The bearer credential, as skilj-rest's `BearerCredential` reads it."
  [request]
  (let [h (or (header request "authorization") (refuse 401 "missing_credential"
                                                       "missing Authorization: Bearer <id>.<secret> header"))
        malformed #(refuse 401 "malformed_credential"
                           "Authorization header is not a well-formed \"<id>.<secret>\" bearer credential")
        c (if (str/starts-with? h "Bearer ") (subs h 7) (malformed))
        i (str/index-of c ".")]
    (when (or (nil? i) (zero? i) (= i (dec (count c)))) (malformed))
    c))

(defn- token-for
  "The token of `kind` the credential names, as skilj-rest's `resolve_token`
  tells the outcomes apart: an unknown id or a wrong secret is 401, another
  kind's token 403, a revoked one `token_not_active`."
  [engine request kind]
  (let [c (credential request)
        token (tokens/authenticate (:ds engine) c)]
    (cond
      (nil? token) (refuse 401 "unrecognised_credential" "no AccessToken matches this credential")
      (not= kind (:kind token)) (refuse 403 "wrong_token_variant"
                                        "this AccessToken's kind doesn't authorize this route")
      (not= :active (:status token)) (refuse 403 "token_not_active")
      :else (assoc token :credential c))))

(defn- json-content-type? [request]
  (when-let [ct (header request "content-type")]
    (let [mime (str/lower-case (str/trim (first (str/split ct #";"))))]
      (or (= mime "application/json")
          (and (str/starts-with? mime "application/") (str/ends-with? mime "+json"))))))

(defn- plain [status text]
  (throw (ex-info text {::status status ::plain text})))

(defn- body-of
  "The request body decoded into `shape` as axum's `Json` extractor does it:
  a JSON content type, well-formed JSON, and a body that fits, or the
  plain-text rejection skilj-rest answers."
  [request shape]
  (when-not (json-content-type? request)
    (plain 415 "Expected request with `Content-Type: application/json`"))
  (try (body/decode (:body request) shape)
       (catch clojure.lang.ExceptionInfo e
         (let [{::body/keys [syntax shape]} (ex-data e)]
           (cond syntax (plain 400 (str "Failed to parse the request body as JSON: " syntax))
                 shape (plain 422 (str "Failed to deserialize the JSON body into the target type: " shape))
                 :else (throw e))))))

(def ^:private dedupe-shape
  {:name "DedupeRequest" :fields [["partitionKey" :string true] ["sequence" :integer true]]})

(def ^:private shapes
  {:external {:name "ExternalEventRequest"
              :fields [["payload" :any true] ["sourceContent" :string true] ["sourceContext" :string false]
                       ["dedupe" dedupe-shape false] ["correlationId" :string false] ["causationId" :string false]]}
   :external-batch {:name "ExternalEventBatchRequest"
                    :fields [["events" [:array {:name "ExternalEventBatchRequestItem"
                                                :fields [["payload" :any true] ["sourceContent" :string true]
                                                         ["sourceContext" :string false] ["dedupe" dedupe-shape false]
                                                         ["idempotencyKey" :string false]
                                                         ["correlationId" :string false]
                                                         ["causationId" :string false]]}] true]
                             ["stopAtFirstFailure" :boolean false]]}
   :direct {:name "DirectEventRequest"
            :fields [["payload" :any true] ["correlationId" :string false] ["causationId" :string false]]}
   :trigger {:name "CommandTriggerRequest"
             :fields [["payload" :any true] ["correlationId" :string false] ["causationId" :string false]]}
   :trigger-batch {:name "CommandTriggerBatchRequest"
                   :fields [["commands" [:array {:name "CommandTriggerBatchItem"
                                                 :fields [["payload" :any true] ["idempotencyKey" :string false]
                                                          ["correlationId" :string false]
                                                          ["causationId" :string false]]}] true]
                            ["stopAtFirstFailure" :boolean false]]}
   :dry-run {:name "CommandDryRunRequest" :fields [["payload" :any true]]}})

(defn- dedupe-cursor [d]
  (when d {:partition-key (get d "partitionKey") :sequence (get d "sequence")}))

(defn- ids-of [m]
  {:correlation-id (get m "correlationId") :causation-id (get m "causationId")})

(def ^:private reserved-prefixes
  ["skilj-cross-context-route:" "skilj-deadline:" "skilj-parked-delivery:" "skilj-approval:"])

(defn- check-idempotency-key!
  "skilj-rest's `reject_reserved_idempotency_key`: at most 255 characters,
  and none of the prefixes skilj keeps for its own keys."
  [key]
  (when key
    (when (> (.codePointCount ^String key 0 (count key)) 255)
      (refuse 400 "idempotency_key_too_long" (or (message-for "idempotency_key_too_long" {})
                                                 "an idempotency key is at most 255 characters")))
    (when (some #(str/starts-with? key %) reserved-prefixes)
      (refuse 400 "reserved_idempotency_key_prefix"
              (message-for "reserved_idempotency_key_prefix"
                           {"RESERVED_IDEMPOTENCY_KEY_PREFIX" (first reserved-prefixes)})))))

;; --- responses ---------------------------------------------------------------

(defn- ok [status body] {:status status :body body})

(defn- external-response [{:keys [outcome event sequence]}]
  (array-map "sequence" (if (= :created outcome) (:sequence event) sequence)
             "redelivered" (= :redelivered outcome)))

(defn- trigger-response [{:keys [outcome events sequences command kind reason proposal-id]}]
  (case outcome
    :pending-approval (array-map "accepted" false "deduplicated" false "pendingApproval" true "proposalId" proposal-id)
    :accepted (array-map "accepted" true "triggeredEventSequences" (mapv :sequence events)
                         "deduplicated" false
                         "correlationId" (get-in command [:metadata :correlation-id]))
    :deduplicated (array-map "accepted" true "triggeredEventSequences" (vec sequences) "deduplicated" true)
    :rejected (array-map "accepted" false "rejectionReason" reason "rejectionKind" kind "deduplicated" false)))

(defn- batch-outcome
  "One batch item's outcome as skilj-rest answers it."
  [respond {:keys [outcome error message data] :as o}]
  (case outcome
    :failed (let [[status code msg] (core-error (ex-info message (assoc data :skilj/error error)))]
              (item-error status code msg))
    :not-processed (item-error 409 "not_processed" (message-for "not_processed" {}))
    :rest-refused (let [{::keys [status code message]} o] (item-error status code message))
    (respond o)))

;; --- routes ------------------------------------------------------------------

(defn- core [] (requiring-resolve 'skilj.core/trigger!))

(defn- post-events-external [engine request]
  (let [token (token-for engine request :external-event)
        b (body-of request (shapes :external))
        d (dedupe-cursor (get b "dedupe"))
        key (when-not d (header request "idempotency-key"))]
    (check-idempotency-key! key)
    (ok 201 (external-response
             ((requiring-resolve 'skilj.core/submit-external-event!)
              engine (:credential token)
              (cond-> (merge (ids-of b) {:payload (get b "payload") :source-content (get b "sourceContent")
                                         :source-context (get b "sourceContext")})
                d (assoc :dedupe d)
                key (assoc :idempotency-key key)))))))

(defn- check-batch-size! [engine items]
  (let [max (:max-items-per-batch engine adapters/default-max-items-per-batch)]
    (when (> (count items) max)
      (refuse 400 "batch_too_large" (str "a batch carries at most " max " items, this one " (count items))))))

(defn- rest-refusal [^Exception e]
  (merge {:outcome :rest-refused} (ex-data e)))

(defn- post-events-external-batch [engine request]
  (let [b (body-of request (shapes :external-batch))
        events (get b "events")
        stop (boolean (get b "stopAtFirstFailure"))
        _ (check-batch-size! engine events)
        token (token-for engine request :external-event)
        ;; skilj-rest's own checks come first, item by item.
        checked (loop [[e & more :as todo] events refused? false acc []]
                  (if (empty? todo)
                    acc
                    (if (and stop refused?)
                      (recur more true (conj acc {:outcome :not-processed}))
                      (let [d (dedupe-cursor (get e "dedupe"))
                            key (when-not d (get e "idempotencyKey"))
                            item (cond-> (merge (ids-of e) {:payload (get e "payload")
                                                            :source-content (get e "sourceContent")
                                                            :source-context (get e "sourceContext")})
                                   d (assoc :dedupe d)
                                   key (assoc :idempotency-key key))
                            refusal (try (check-idempotency-key! key) nil
                                         (catch clojure.lang.ExceptionInfo x (rest-refusal x)))]
                        (recur more (boolean (or refused? refusal)) (conj acc (or refusal {::item item})))))))
        created ((requiring-resolve 'skilj.core/submit-external-events!)
                 engine (:credential token) (vec (keep ::item checked)) {:stop-at-first-failure stop})
        outcomes (loop [[c & more :as todo] checked created created acc []]
                   (cond (empty? todo) acc
                         (::item c) (recur more (rest created) (conj acc (first created)))
                         :else (recur more created (conj acc c))))]
    (ok 200 (array-map "outcomes" (mapv #(batch-outcome external-response %) outcomes)))))

(defn- post-events-direct [engine request]
  (let [token (token-for engine request :direct-creation)
        b (body-of request (shapes :direct))
        {:keys [event]} ((requiring-resolve 'skilj.core/create-direct-event!)
                         engine (:credential token) (assoc (ids-of b) :payload (get b "payload")))]
    (ok 201 (array-map "sequence" (:sequence event)))))

(defn- post-commands-trigger [engine request]
  (let [token (token-for engine request :command)
        b (body-of request (shapes :trigger))
        key (header request "idempotency-key")]
    (check-idempotency-key! key)
    (ok 200 (trigger-response
             ((core) engine (:credential token) (get b "payload")
              (cond-> (ids-of b) key (assoc :idempotency-key key)))))))

(defn- post-commands-trigger-batch [engine request]
  (let [b (body-of request (shapes :trigger-batch))
        commands (get b "commands")
        stop (boolean (get b "stopAtFirstFailure"))
        _ (check-batch-size! engine commands)
        token (token-for engine request :command)
        outcomes (adapters/batch
                  commands Long/MAX_VALUE stop
                  (fn [c]
                    (let [key (get c "idempotencyKey")]
                      (try (check-idempotency-key! key)
                           (catch clojure.lang.ExceptionInfo x
                             (throw (ex-info (::message (ex-data x))
                                             {:skilj/error (keyword (str/replace (::code (ex-data x)) "_" "-"))
                                              ::message (::message (ex-data x))}))))
                      ((core) engine (:credential token) (get c "payload")
                       (cond-> (ids-of c) key (assoc :idempotency-key key))))))]
    (ok 200 (array-map "outcomes" (mapv #(batch-outcome trigger-response %) outcomes)))))

(defn- post-commands-dry-run [engine request]
  (let [token (token-for engine request :command)
        b (body-of request (shapes :dry-run))
        {:keys [accepted kind reason]} ((requiring-resolve 'skilj.core/dry-run-trigger)
                                        engine (:credential token) (get b "payload"))]
    (ok 200 (if accepted
              (array-map "accepted" true)
              (array-map "accepted" false "rejectionReason" reason "rejectionKind" kind)))))

;; --- parked deliveries -----------------------------------------------------------

(defn- request-as
  "`request` (a parked delivery's own request) read as the route's request
  type would read it, or `invalid_parked_delivery_request` with serde's
  message."
  [request shape]
  (try (body/decode (json/write-ordered request) shape)
       (catch clojure.lang.ExceptionInfo e
         (let [{::body/keys [shape syntax]} (ex-data e)
               msg (str/replace (or shape syntax "") #" at line \d+ column \d+$" "")
               ;; serde_json::from_value reports no path or position.
               msg (str/replace msg #"^[^ ]*: (?=(missing|invalid|unknown))" "")]
           (refuse 400 "invalid_parked_delivery_request"
                   (message-for "invalid_parked_delivery_request" {"0" msg}))))))

(defn- owner-scope! [token row payload]
  (when-let [scope (:scope token)]
    (when-let [owner (:owner_tag_key row)]
      (let [tags ((requiring-resolve 'skilj.query/derive-tags)
                  (remove :blind (mapv (requiring-resolve 'skilj.query/json->mapping) (json/read-str (:tag_mappings row))))
                  payload)]
        (when-not (some #(and (= owner (:key %)) (= scope (:value %))) tags)
          (refuse 403 "grant_scope_mismatch"))))))

(defn- protected-row! [row]
  (when-let [p (seq (cond-> ((requiring-resolve 'skilj.registry/protections) row)
                      (seq (json/read-str (or (:sensitive_fields row) "[]"))) (conj :sensitive-fields)))]
    (refuse 500 "unsupported" (str (:name row) " declares " (vec p) ", which skilj-clj can't park yet"))))

(defn- post-parked-deliveries [engine request]
  (let [b (body-of request {:name "ParkedDeliveryRequest"
                            :fields [["source" :string true]
                                     ["kind" [:enum "external_event" "command_trigger"] true]
                                     ["identifier" :string true] ["error" :string true]
                                     ["attemptCount" :i32 true] ["firstFailedAt" :timestamp true]
                                     ["request" :any true] ["idempotencyKey" :string false]]})
        kind (get b "kind")
        ds (:ds engine)
        external? (= "external_event" kind)
        token (token-for engine request (if external? :external-event :command))
        context (:bounded-context token)
        s ((requiring-resolve 'skilj.db/schema-ident) context)
        db-query-one (requiring-resolve 'skilj.db/query-one)
        row (if external?
              (db-query-one ds [(str "SELECT name, owner_tag_key, external_creation_allowed AS allowed,"
                                     " tag_mappings::text AS tag_mappings, sensitive_fields::text AS sensitive_fields,"
                                     " private_fields::text AS private_fields, blob_fields::text AS blob_fields"
                                     " FROM " s ".event_types WHERE name = ?") (:event-type token)])
              (db-query-one ds [(str "SELECT name, owner_tag_key, rest_trigger_allowed AS allowed,"
                                     " tag_mappings::text AS tag_mappings, sensitive_fields::text AS sensitive_fields,"
                                     " private_fields::text AS private_fields, blob_fields::text AS blob_fields"
                                     " FROM " s ".command_types WHERE name = ?") (:command-type token)]))
        _ (when-not (:allowed row)
            (refuse 403 (if external? "external_creation_not_allowed" "rest_trigger_not_allowed")))
        _ (when-not (= "active" (:status (db-query-one ds ["SELECT status FROM bounded_contexts WHERE name = ?" context])))
            (refuse 409 "bounded_context_archived"))
        req (get b "request")
        _ (request-as req (shapes (if external? :external :trigger)))
        _ (owner-scope! token row (get req "payload"))
        _ (protected-row! row)
        key (get b "idempotencyKey")
        _ (check-idempotency-key! key)
        _ (when (and key external? (some? (get req "dedupe")))
            (refuse 400 "dedupe_and_idempotency_key"))
        req (cond-> req
              key (assoc "idempotencyKey" key)
              ;; skilj's `protect_source_content` (sensitive and blob fields
              ;; are refused above).
              (and external? (seq (json/read-str (or (:private_fields row) "[]"))))
              (assoc "sourceContent" "[redacted]"))
        parse-time #(java.time.OffsetDateTime/ofInstant (ts/parse %)
                                                        java.time.ZoneOffset/UTC)
        delivery
        (db-query-one
         ds [(str "WITH et_token AS MATERIALIZED ("
                  "SELECT et.tag_mappings FROM " s ".access_tokens tok JOIN " s ".event_types et"
                  " ON et.name = tok.event_type_name WHERE ? = 'external_event' AND tok.id = ?"
                  " AND tok.kind = 'external_event' FOR SHARE OF et),"
                  " ct_token AS MATERIALIZED ("
                  "SELECT ct.tag_mappings FROM " s ".access_tokens tok JOIN " s ".command_types ct"
                  " ON ct.name = tok.command_type_name WHERE ? = 'command_trigger' AND tok.id = ?"
                  " AND tok.kind = 'command' FOR SHARE OF ct)"
                  " INSERT INTO " s ".parked_deliveries (id, source, kind, identifier, access_token_id,"
                  " target_bounded_context, target_command_type, request_json, error, attempt_count,"
                  " first_failed_at, last_failed_at, tags)"
                  " SELECT ?, ?, ?, ?, ?, NULL, NULL, ?::jsonb, ?, ?, ?, ?, COALESCE(CASE"
                  " WHEN ? = 'external_event' AND jsonb_exists(?::jsonb, 'payload') THEN "
                  s ".extract_plain_tags(et_token.tag_mappings, (?::jsonb->'payload')::text)"
                  " WHEN ? = 'command_trigger' AND jsonb_exists(?::jsonb, 'payload') THEN "
                  s ".extract_plain_tags(ct_token.tag_mappings, (?::jsonb->'payload')::text)"
                  " ELSE '[]'::jsonb END, '[]'::jsonb)"
                  " FROM (VALUES (1)) _seed LEFT JOIN et_token ON TRUE LEFT JOIN ct_token ON TRUE"
                  " ON CONFLICT (source, kind, identifier, (COALESCE(access_token_id, ''))) DO UPDATE SET"
                  " target_bounded_context = EXCLUDED.target_bounded_context,"
                  " target_command_type = EXCLUDED.target_command_type, request_json = EXCLUDED.request_json,"
                  " error = EXCLUDED.error, attempt_count = EXCLUDED.attempt_count,"
                  " last_failed_at = EXCLUDED.last_failed_at, tags = EXCLUDED.tags RETURNING id")
             kind (:id token) kind (:id token)
             ((requiring-resolve 'skilj.ids/token-id)) (get b "source") kind (get b "identifier") (:id token)
             (json/write-str req) (get b "error") (get b "attemptCount")
             (parse-time (get b "firstFailedAt")) ((requiring-resolve 'skilj.ids/now))
             kind (json/write-str req) (json/write-str req) kind (json/write-str req) (json/write-str req)])]
    (ok 201 (array-map "id" (:id delivery)))))

;; --- reads ---------------------------------------------------------------------

(defn- decode-component
  "skilj-rest's `decode_query_component`: `+` is a space, `%xx` a byte, and
  a `%` not followed by two hex digits stays as it is."
  [^String raw]
  (let [bytes (.getBytes raw java.nio.charset.StandardCharsets/UTF_8)
        out (java.io.ByteArrayOutputStream.)
        n (alength bytes)
        hex (fn [b] (Character/digit (char b) 16))]
    (loop [i 0]
      (when (< i n)
        (let [b (aget bytes i)]
          (cond
            (= b (byte \+)) (do (.write out (int \space)) (recur (inc i)))
            (and (= b (byte \%)) (< (+ i 2) n) (>= (hex (aget bytes (inc i))) 0) (>= (hex (aget bytes (+ i 2))) 0))
            (do (.write out (int (+ (* 16 (hex (aget bytes (inc i)))) (hex (aget bytes (+ i 2)))))) (recur (+ i 3)))
            :else (do (.write out (int b)) (recur (inc i)))))))
    (String. (.toByteArray out) java.nio.charset.StandardCharsets/UTF_8)))

(defn- query-pairs [raw]
  (->> (str/split (or raw "") #"&")
       (remove empty?)
       (map (fn [pair] (let [i (str/index-of pair "=")]
                         (if i
                           [(decode-component (subs pair 0 i)) (decode-component (subs pair (inc i)))]
                           [(decode-component pair) ""]))))))

(defn- query-params
  "The query string as skilj-rest reads it: the last value of each name, and
  every `filter`."
  [request]
  (reduce (fn [m [k v]] (if (= "filter" k) (update m "filter" (fnil conj []) v) (assoc m k v)))
          {} (query-pairs (:query request))))

(def ^:private operator-names
  "equals, contains, is_like, greater_than, less_than, near, similar_color, in_subnet, in")

(defn- parse-filter [raw]
  (let [[field op value :as parts] (str/split raw #":" 3)]
    (when (< (count parts) 3)
      (refuse 400 "invalid_request" (str "malformed filter " (debug-str raw) " - expected field:op:value")))
    (if-let [operator (get @(requiring-resolve 'skilj.filters/operators) op)]
      {:field field :operator operator :value value}
      (refuse 400 "invalid_request" (str "unknown filter operator " (debug-str op) " - expected one of "
                                         operator-names)))))

(defn- wire-time
  "skilj's `wire_time::rfc3339_z`: UTC, `Z`, and the fraction in groups of
  three digits, none when it is zero."
  [^java.time.Instant t]
  (let [odt (java.time.OffsetDateTime/ofInstant t java.time.ZoneOffset/UTC)
        nanos (.getNano odt)
        fraction (cond (zero? nanos) ""
                       (zero? (mod nanos 1000000)) (format ".%03d" (quot nanos 1000000))
                       (zero? (mod nanos 1000)) (format ".%06d" (quot nanos 1000))
                       :else (format ".%09d" nanos))]
    (format "%04d-%02d-%02dT%02d:%02d:%02d%sZ" (.getYear odt) (.getMonthValue odt) (.getDayOfMonth odt)
            (.getHour odt) (.getMinute odt) (.getSecond odt) fraction)))

(defn- event-dto [{:keys [sequence event-type payload-json tags metadata]}]
  (array-map "sequence" sequence
             "eventType" event-type
             "payload" (json/canonical (json/read-str payload-json))
             "tags" (mapv (fn [{:keys [key value]}] (array-map "key" key "value" value)) tags)
             "metadata" (cond-> (array-map "type" (:type metadata) "version" (:version metadata)
                                           "clientId" (:client-id metadata)
                                           "createdAt" (wire-time (:created-at metadata)))
                          (:correlation-id metadata) (assoc "correlationId" (:correlation-id metadata))
                          (:causation-id metadata) (assoc "causationId" (:causation-id metadata)))))

(defn- event-type-fields [m row-type]
  (assoc m "eventTypeName" (:name row-type) "eventTypeSchema" (:schema row-type)
         "eventTypeSchemaVersion" (:schema_version row-type)))

(defn- parse-after [raw]
  (let [[sequence epoch] (let [i (str/index-of raw "@")] (if i [(subs raw 0 i) (subs raw (inc i))] [raw nil]))
        n (try (Long/parseLong sequence) (catch Exception _ nil))]
    (when (or (nil? n) (not (re-matches #"[+-]?\d+" sequence)))
      (refuse 400 "invalid_request" (str "after " (debug-str raw) " is not a cursor - pass a nextCursor this"
                                         " route returned, or a sequence")))
    (when (= "" epoch)
      (refuse 400 "invalid_request" (str "after " (debug-str raw) " names no epoch after its '@'")))
    [n epoch]))

(defn- max-events [engine] (:max-events-per-read engine @(requiring-resolve 'skilj.reads/default-max-events-per-read)))

(defn- get-events [engine request]
  (let [params (query-params request)
        filters (mapv parse-filter (get params "filter" []))
        token (token-for engine request :event-read)
        read-type (requiring-resolve 'skilj.reads/read-type)
        _ (read-type (:ds engine) token filters)
        [after cursor-epoch] (some-> (get params "after") parse-after)
        up-to-raw (get params "upToSequence")
        result (try
                 ((requiring-resolve 'skilj.reads/fetch)
                  (:ds engine) token
                  {:filters filters :after after :cursor-epoch cursor-epoch :epoch (get params "epoch")
                   :correlation-id (get params "correlationId") :max (max-events engine)
                   :up-to (when up-to-raw
                            (or (when (re-matches #"[+-]?\d+" up-to-raw) (try (Long/parseLong up-to-raw) (catch Exception _ nil)))
                                ::invalid))
                   :check-after (fn []
                                  (when (and up-to-raw (not (re-matches #"[+-]?\d+" up-to-raw)))
                                    (refuse 400 "invalid_request" (str "upToSequence " (debug-str up-to-raw)
                                                                       " is not a sequence"))))})
                 (catch clojure.lang.ExceptionInfo e
                   (let [{:keys [after latest] error :skilj/error} (ex-data e)]
                     (if (= :after-past-latest error)
                       (refuse 400 "invalid_request"
                               (str "after " after " is past the latest committed sequence " latest " - pass a"
                                    " nextCursor this route returned, or omit it to read from the start"))
                       (throw e)))))]
    (ok 200 (-> (array-map "events" (mapv event-dto (:events result))
                           "nextCursor" (:next-cursor result)
                           "epoch" (:epoch result))
                (event-type-fields (:event-type result))))))

(defn- get-events-consume [engine request]
  (let [params (query-params request)
        filters (mapv parse-filter (get params "filter" []))
        token (token-for engine request :event-read)
        mode (case (get params "mode")
               nil nil
               "auto" :auto-advance
               "manual" :manual-ack
               (refuse 400 "invalid_request" "mode must be \"auto\" or \"manual\""))
        result ((requiring-resolve 'skilj.reads/consume)
                (:ds engine) token {:mode mode :filters filters :max (max-events engine)
                                    :lease (:read-cursor-checkout-lease engine
                                                                        @(requiring-resolve 'skilj.reads/default-checkout-lease))})]
    (ok 200 (-> (array-map "events" (mapv event-dto (:events result)) "epoch" (:epoch result))
                (event-type-fields (:event-type result))))))

(defn- post-events-consume-ack [engine request]
  (let [token (token-for engine request :event-read)
        b (body-of request {:name "AckRequest" :fields [["sequence" :integer true] ["epoch" :string false]]})]
    ((requiring-resolve 'skilj.reads/acknowledge) (:ds engine) token (get b "sequence") (get b "epoch"))
    (ok 200 (array-map))))

(defn- get-used-tags [engine request]
  (let [params (query-params request)
        token (token-for engine request :event-read)
        _ ((requiring-resolve 'skilj.reads/read-type) (:ds engine) token [])
        key (or (get params "key") (refuse 400 "invalid_request" "key is required"))
        limit-raw (get params "limit")
        limit (if limit-raw
                (or (when (re-matches #"\+?\d+" limit-raw) (try (Long/parseLong limit-raw) (catch Exception _ nil)))
                    (refuse 400 "invalid_request" "limit must be a non-negative integer"))
                20)
        limit (min limit (max-events engine) 100)]
    (ok 200 (array-map "tags" (mapv (fn [{:keys [key value]}] (array-map "key" key "value" value))
                                    ((requiring-resolve 'skilj.reads/search-used-tags)
                                     (:ds engine) token key (get params "prefix" "") limit))))))

(def ^:private routes
  {"/v1/events/external" {"POST" post-events-external}
   "/v1/events/external/batch" {"POST" post-events-external-batch}
   "/v1/events/direct" {"POST" post-events-direct}
   "/v1/commands/trigger" {"POST" post-commands-trigger}
   "/v1/commands/trigger/batch" {"POST" post-commands-trigger-batch}
   "/v1/commands/dry-run" {"POST" post-commands-dry-run}
   "/v1/events" {"GET" get-events}
   "/v1/events/consume" {"GET" get-events-consume}
   "/v1/events/consume/ack" {"POST" post-events-consume-ack}
   "/v1/events/tags" {"GET" get-used-tags}
   "/v1/parked-deliveries" {"POST" post-parked-deliveries}})

(defn- render [{:keys [status body] :as response}]
  (if (string? body)
    response
    (-> response
        (assoc :body (json/write-ordered body))
        (assoc-in [:headers "content-type"] "application/json"))))

(defn handler
  "The REST surface for `engine` (what `skilj.core/start!` returns), as a
  function from a request map to a response map."
  [engine]
  (fn [{:keys [method path] :as request}]
    (if (and (= "/graphql" path) (:identity-provider engine))
      (((requiring-resolve 'skilj.graphql/handler) engine) request)
    (render
     (if-let [methods (routes path)]
       (if-let [route (methods (str/upper-case (or method "")))]
         (try
           (route engine request)
           (catch clojure.lang.ExceptionInfo e
             (let [{::keys [status code message plain] :as data} (ex-data e)]
               (cond
                 plain {:status status :headers {"content-type" "text/plain; charset=utf-8"} :body plain}
                 code (error-response status code message)
                 (:skilj/error data) (let [[status code message] (core-error e)]
                                       (error-response status code message))
                 :else (throw e))))
           (catch Exception e
             (log/error e "skilj: answering a REST request failed")
             (error-response 500 "database_error" "an internal database error occurred")))
         {:status 405 :headers {"allow" (str/join "," (sort (keys methods)))} :body ""})
       {:status 404 :headers {} :body ""})))))

;; --- serving -----------------------------------------------------------------

(defn- ring->request
  "An http-kit (Ring) request as `handler` takes it."
  [{:keys [request-method uri query-string headers body]}]
  {:method (str/upper-case (name request-method))
   :path (try (.getPath (java.net.URI. uri)) (catch Exception _ uri))
   :query query-string
   :headers headers
   :body (if body (slurp body :encoding "UTF-8") "")})

(defn start-server!
  "Serves the REST surface - and, with an identity provider, GraphQL on
  `/graphql`, subscriptions included - on http-kit. `opts`: `:port` (0 for
  any free one, the default), `:host` (default \"0.0.0.0\"), `:threads`
  (default 16). Returns `{:port .. :stop (fn [])}`."
  [engine {:keys [port host threads] :or {port 0 host "0.0.0.0" threads 16}}]
  (let [handle (handler engine)
        ws (delay (requiring-resolve 'skilj.graphql.ws/handler))
        server (hk/run-server
                (fn [request]
                  (try
                    (if (and (:websocket? request) (= "/graphql" (:uri request)) (:identity-provider engine))
                      (@ws engine request)
                      (let [{:keys [status headers body]} (handle (ring->request request))]
                        {:status status :headers headers :body (or body "")}))
                    (catch Throwable t
                      (log/error t "skilj: an HTTP request failed")
                      {:status 500 :headers {} :body ""})))
                {:ip host :port port :thread threads :legacy-return-value? false})]
    {:port (hk/server-port server)
     :stop (fn [] @(hk/server-stop! server {:timeout 1000}))}))
