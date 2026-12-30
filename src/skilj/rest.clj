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
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.adapters :as adapters]
            [skilj.agent :as agent]
            [skilj.errors :as errors]
            [skilj.json :as json]
            [skilj.rest.body :as body]
            [skilj.timestamp :as ts]
            [skilj.tokens :as tokens]
            [org.httpkit.server :as hk]))

;; --- errors ------------------------------------------------------------------

(def guidance
  "skilj's hint and guide per error code (a delay); see skilj.errors."
  errors/guidance)

(def message-for
  "skilj's message for `code`, its placeholders filled from `args`; see
  skilj.errors."
  errors/message-for)

(defn- debug-str
  "A string as Rust's `{:?}` shows it."
  [s]
  (json/write-ordered (str s)))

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
   "schema_incompatible" 409 "tag_mapping_key_dropped" 409 "not_processed" 409
   "blob_too_large" 413 "blob_reference_invalid" 400 "invalid_blob_field" 400 "subject_key_reserved" 400
   "blob_upload_not_allowed" 403 "blob_not_found" 404
   "not_superadmin" 403 "role_not_active" 403 "unrecognised_subject" 401
   "external_subject_already_claimed" 409 "duplicate_active_mapping" 409
   "encryption_key_not_active" 403 "event_type_not_in_bounded_context" 403
   "command_type_not_in_bounded_context" 403 "triggered_event_not_in_bounded_context" 403
   "after_command_not_in_bounded_context" 403 "invalid_tag_mapping" 400 "invalid_sensitive_field" 400
   "sensitive_field_without_subject" 400 "sensitive_field_unresolvable" 400
   "snapshot_retracted_meanwhile" 409 "invalid_parked_delivery_request" 400
   "missing_schedule_or_policy" 400 "sensitive_field_tag_overlap" 400
   "sensitive_field_subject_alias" 400 "invalid_blind_tag_mapping" 400 "blind_tag_mismatch" 409
   "encryption_key_provider_unavailable" 503 "blind_tag_lookup_not_granted" 403
   "command_proposal_not_found" 404 "insufficient_approval_role" 403
   "command_proposal_not_pending" 409 "command_proposal_expired" 409 "invalid_approval_policy" 409
   "self_approval_not_allowed" 409 "command_proposal_subject_forgotten" 409})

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
                    ({"blob_store_error" "an internal blob store error occurred"} code)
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

(def ^:private max-json-body-bytes
  "Matches axum's default 2 MiB JSON request body limit."
  (* 2 1024 1024))

(defn- token-for
  "The token of `kind` (a keyword or a set of allowed kinds) the credential
  names, as skilj-rest's `resolve_token` tells the outcomes apart: an unknown
  id or a wrong secret is 401, another kind's token 403, a revoked one
  `token_not_active`."
  [engine request kind]
  (let [c (credential request)
        token (tokens/authenticate (:ds engine) c)
        allowed? (if (set? kind) (contains? kind (:kind token)) (= kind (:kind token)))]
    (cond
      (nil? token) (refuse 401 "unrecognised_credential" "no AccessToken matches this credential")
      (not allowed?) (refuse 403 "wrong_token_variant"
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
  a JSON content type, a body within the 2 MiB JSON limit, well-formed JSON,
  and a body that fits, or the plain-text rejection skilj-rest answers."
  [request shape]
  (when-not (json-content-type? request)
    (plain 415 "Expected request with `Content-Type: application/json`"))
  (let [text (or (body/read-body request max-json-body-bytes)
                 (plain 413 "Failed to buffer the request body: length limit exceeded"))]
    (try (body/decode text shape)
         (catch clojure.lang.ExceptionInfo e
           (let [{::body/keys [syntax shape]} (ex-data e)]
             (cond syntax (plain 400 (str "Failed to parse the request body as JSON: " syntax))
                   shape (plain 422 (str "Failed to deserialize the JSON body into the target type: " shape))
                   :else (throw e)))))))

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
  (let [token (token-for engine request :external-event)
        b (body-of request (shapes :external-batch))
        events (get b "events")
        stop (boolean (get b "stopAtFirstFailure"))
        _ (check-batch-size! engine events)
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
  (let [token (token-for engine request :command)
        b (body-of request (shapes :trigger-batch))
        commands (get b "commands")
        stop (boolean (get b "stopAtFirstFailure"))
        _ (check-batch-size! engine commands)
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
  (when (seq (json/read-str (or (:sensitive_fields row) "[]")))
    (refuse 500 "unsupported" (str (:name row) " declares [:sensitive-fields], which skilj-clj can't park yet"))))

(defn- post-parked-deliveries [engine request]
  (let [token (token-for engine request #{:external-event :command})
        b (body-of request {:name "ParkedDeliveryRequest"
                            :fields [["source" :string true]
                                     ["kind" [:enum "external_event" "command_trigger"] true]
                                     ["identifier" :string true] ["error" :string true]
                                     ["attemptCount" :i32 true] ["firstFailedAt" :timestamp true]
                                     ["request" :any true] ["idempotencyKey" :string false]]})
        kind (get b "kind")
        ds (:ds engine)
        external? (= "external_event" kind)
        _ (when-not (= (if external? :external-event :command) (:kind token))
            (refuse 403 "wrong_token_variant"
                    "this AccessToken's kind doesn't authorize this route"))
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
              ;; skilj's `protect_source_content` (sensitive fields are
              ;; refused above).
              (and external? (or (seq (json/read-str (or (:private_fields row) "[]")))
                                 ((requiring-resolve 'skilj.blobs/subject-encrypted?)
                                  ((requiring-resolve 'skilj.blobs/fields-of) (:blob_fields row)))))
              (assoc "sourceContent" "[redacted]"))
        parse-time #(java.time.OffsetDateTime/ofInstant (ts/parse %)
                                                        java.time.ZoneOffset/UTC)
        blob-fields ((requiring-resolve 'skilj.blobs/fields-of) (:blob_fields row))
        delivery-id
        ((requiring-resolve 'skilj.blobs/park-holding!)
         ds context blob-fields (get req "payload") ((requiring-resolve 'skilj.ids/now))
         (fn [tx]
        (:id (db-query-one
         tx [(str "WITH et_token AS MATERIALIZED ("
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
             kind (json/write-str req) (json/write-str req) kind (json/write-str req) (json/write-str req)]))))]
    (ok 201 (array-map "id" delivery-id))))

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

;; --- blobs (skilj-rest's blobs.rs) ----------------------------------------------

(defn- blob-caller
  "Who a blob route's `Authorization: Bearer` header names: a JWT (three
  dot-separated parts) is a Role, `<id>.<secret>` a token."
  [engine request]
  (let [h (or (header request "authorization") (refuse 401 "missing_credential"
                                                       "missing Authorization: Bearer <id>.<secret> header"))
        malformed #(refuse 401 "malformed_credential"
                           "Authorization header is not a well-formed \"<id>.<secret>\" bearer credential")
        unrecognised #(refuse 401 "unrecognised_credential" "no AccessToken matches this credential")
        c (if (str/starts-with? h "Bearer ") (subs h 7) (malformed))]
    (if (= 2 (count (filter #{\.} c)))
      (let [idp (or (:identity-provider engine) (unrecognised))]
        {:role (try ((requiring-resolve 'skilj.access/role-for-jwt) (:ds engine) idp c)
                    (catch Exception _ (unrecognised)))})
      (let [i (str/index-of c ".")]
        (when (or (nil? i) (zero? i) (= i (dec (count c)))) (malformed))
        {:token (tokens/authenticate (:ds engine) c)}))))

(defn- valid-subject-component? [^String v max-chars]
  (let [cps (.toArray (.codePoints v))]
    (and (pos? (alength cps)) (<= (alength cps) max-chars)
         (not-any? #(Character/isISOControl (int %)) cps))))

(defn- upload-subject
  "The paired `?subjectKey` / `?subjectValue`, validated, or nil."
  [{:strs [subjectKey subjectValue]}]
  (cond
    (and (nil? subjectKey) (nil? subjectValue)) nil
    (and subjectKey subjectValue)
    (do (when-not (valid-subject-component? subjectKey 256)
          (refuse 400 "invalid_request" "subjectKey must be 1..=256 non-control characters"))
        (when-not (valid-subject-component? subjectValue 1024)
          (refuse 400 "invalid_request" "subjectValue must be 1..=1024 non-control characters"))
        (when (= "secret" subjectKey) (refuse 400 "subject_key_reserved" (message-for "subject_key_reserved" {"SUBJECT_KEY" "secret"})))
        [subjectKey subjectValue])
    :else (refuse 400 "invalid_request" "subjectKey and subjectValue go together")))

(defn- type-ties-subject-to-owner?
  "skilj-rest's `type_ties_subject_to_owner`."
  [subject-key {:keys [owner mappings blob-fields]}]
  (boolean
   (when owner
     (or (= owner subject-key)
         (let [matching (filter #(= subject-key (:subject-key %)) blob-fields)]
           (and (seq matching)
                (every? (fn [{:keys [subject-field]}]
                          (or (nil? subject-field)
                              (some #(and (not (get % "blind")) (= owner (get % "key")) (= subject-field (get % "field")))
                                    mappings)))
                        matching)))))))

(defn- role-ties-subject-to-owner?
  "skilj-rest's `role_ties_subject_to_owner`."
  [subject-key types]
  (or (boolean (some #(= subject-key (:owner %)) types))
      (let [declaring (filter (fn [t] (some #(= subject-key (:subject-key %)) (:blob-fields t))) types)]
        (and (seq declaring) (every? #(type-ties-subject-to-owner? subject-key %) declaring)))))

(defn- type-meta [row]
  {:owner (:owner_tag_key row)
   :mappings (or (json/read-str (or (:tag_mappings row) "[]")) [])
   :blob-fields ((requiring-resolve 'skilj.blobs/fields-of) (:blob_fields row))})

(def ^:private type-meta-columns
  "owner_tag_key, tag_mappings::text AS tag_mappings, blob_fields::text AS blob_fields")

(defn- upload-token-policy
  "A writing token's upload policy: active, its type opted in, its bounded
  context active; anything that isn't such a token of this bounded context
  is `unrecognised_credential`."
  [engine context token]
  (let [unrecognised #(refuse 401 "unrecognised_credential" "no AccessToken matches this credential")
        _ (when-not (and token (#{:external-event :direct-creation :command} (:kind token))
                         (= context (:bounded-context token)))
            (unrecognised))
        s ((requiring-resolve 'skilj.db/schema-ident) context)
        q (requiring-resolve 'skilj.db/query-one)
        row (if (= :command (:kind token))
              (q (:ds engine) [(str "SELECT " type-meta-columns ", rest_trigger_allowed AS allowed FROM " s
                                    ".command_types WHERE name = ?") (:command-type token)])
              (q (:ds engine) [(str "SELECT " type-meta-columns ", " (if (= :external-event (:kind token))
                                                                       "external_creation_allowed"
                                                                       "direct_creation_allowed")
                                    " AS allowed FROM " s ".event_types WHERE name = ?") (:event-type token)]))]
    (when-not row (unrecognised))
    (when-not (= :active (:status token)) (refuse 403 "token_not_active"))
    (when-not (:allowed row)
      (refuse 403 (case (:kind token)
                    :external-event "external_creation_not_allowed"
                    :direct-creation "direct_creation_not_allowed"
                    :command "rest_trigger_not_allowed")))
    (when-not (= "active" (:status (q (:ds engine) ["SELECT status FROM bounded_contexts WHERE name = ?" context])))
      (refuse 409 "bounded_context_archived"))
    (assoc (type-meta row) :scope (:scope token))))

(defn- db-query [ds sql-params] ((requiring-resolve 'skilj.db/query) ds sql-params))

(defn- post-blob [engine request context]
  (let [caller (blob-caller engine request)
        ds (:ds engine)
        q (requiring-resolve 'skilj.db/query-one)
        bc (or (q ds ["SELECT status FROM bounded_contexts WHERE name = ?" context])
               (refuse 401 "unrecognised_credential" "no AccessToken matches this credential"))
        auth (if-let [role (:role caller)]
               (let [gr ((requiring-resolve 'skilj.access/grant) ds (:id role) context)]
                 (when-not (and gr (contains? (:capabilities gr) "blob-upload"))
                   (refuse 403 "blob_upload_not_allowed" "this grant doesn't hold the blob-upload capability"))
                 {:role gr})
               {:token (upload-token-policy engine context (:token caller))})
        _ (when-not (= "active" (:status bc)) (refuse 409 "bounded_context_archived"))
        [subject-key subject-value :as subject] (upload-subject (query-params request))
        s ((requiring-resolve 'skilj.db/schema-ident) context)]
    (if-let [gr (:role auth)]
      (let [types (mapv type-meta (concat (db-query ds [(str "SELECT " type-meta-columns " FROM " s ".event_types")])
                                          (db-query ds [(str "SELECT " type-meta-columns " FROM " s ".command_types")])))]
        (when-not (some (fn [t] (some #(= subject-key (:subject-key %)) (:blob-fields t))) types)
          (refuse 400 "invalid_request"
                  "no registered event or command type in this bounded context declares a blob field for this subject"))
        (when (and subject (:scope gr) (role-ties-subject-to-owner? subject-key types) (not= subject-value (:scope gr)))
          (refuse 403 "grant_scope_mismatch")))
      (let [policy (:token auth)]
        (when-not (some #(= subject-key (:subject-key %)) (:blob-fields policy))
          (refuse 400 "invalid_request" "this token's type declares no blob field for this subject"))
        (when (and subject (:scope policy) (type-ties-subject-to-owner? subject-key policy)
                   (not= subject-value (:scope policy)))
          (refuse 403 "grant_scope_mismatch"))))
    (let [media-type (let [ct (header request "content-type")]
                       (if (and (string? ct) (seq ct) (<= (alength (.getBytes ^String ct "UTF-8")) 255))
                         ct
                         (refuse 400 "invalid_request" "a blob upload needs a Content-Type")))
          body (or (:body-stream request) (:body request) "")
          reference ((requiring-resolve 'skilj.blobs/upload!)
                     ds (:blob-store engine) context media-type body
                     {:max-bytes (:max-blob-bytes engine) :subject-key subject-key :subject-value subject-value
                      :key-service (:key-service engine)})]
      (ok 201 reference))))

(defn- by-key [k rows] (into {} (map (juxt k identity)) rows))

(defn blob-readable-by-grant?
  "skilj's `blob_access_for_mapping`: some event (or, for an admin grant,
  command) referencing the blob shows it rendered for the grant - owner
  scope, private field grants - and for a blob with a subject the grant may
  read that subject's sensitive fields."
  [engine context id gr role]
  (let [ds (:ds engine)
        blob ((requiring-resolve 'skilj.blobs/blob) ds context id)
        s ((requiring-resolve 'skilj.db/schema-ident) context)
        query (requiring-resolve 'skilj.db/query)
        scoped? (fn [owner tags-text]
                  (or (nil? (:scope gr)) (nil? owner)
                      (some #(and (= owner (get % "key")) (= (:scope gr) (get % "value")))
                            (json/read-str (or tags-text "[]")))))]
    (boolean
     (when (and blob (= :active (:status gr)))
       (when (if-let [[k v] (:subject blob)]
               (or (:can-read-sensitive gr)
                   (and (= (:external-subject role) v)
                        (or (nil? (:identity-subject-key role)) (= k (:identity-subject-key role)))))
               true)
         (let [render (requiring-resolve 'skilj.graphql.resolvers/render)
               grants ((requiring-resolve 'skilj.graphql.resolvers/grantee-grants) ds context (:role-id gr))
               ctx {:engine (dissoc engine :key-service)}
               admin? (= :admin (:level gr))]
           ((requiring-resolve 'skilj.blobs/readable?)
            ds context id
            ;; A page's events, and for an admin grant its commands, each in
            ;; one statement, as skilj's batched lookup reads them (§279).
            (fn [conn page]
              (let [sequences (distinct (keep :event_sequence page))
                    command-ids (when admin? (distinct (keep #(when-not (:event_sequence %) (:command_id %)) page)))]
                {:events (by-key :sequence
                                 (when (seq sequences)
                                   (query conn [(str "SELECT e.sequence, e.payload, e.metadata_client_id, e.tags::text AS tags,"
                                                     " t.owner_tag_key, t.sensitive_fields::text AS s, t.private_fields::text AS p"
                                                     " FROM " s ".events e JOIN " s ".event_types t ON t.name = e.event_type_name"
                                                     " WHERE e.sequence = ANY(?::bigint[])")
                                                (into-array Long (map long sequences))])))
                 :commands (by-key :id
                                   (when (seq command-ids)
                                     (query conn [(str "SELECT c.id, c.payload, c.metadata_client_id, c.consistency_tags::text AS tags,"
                                                       " t.owner_tag_key, t.sensitive_fields::text AS s, t.private_fields::text AS p FROM "
                                                       s ".commands c JOIN " s ".command_types t ON t.name = c.command_type_name"
                                                       " WHERE c.id = ANY(?::bigint[])")
                                                  (into-array Long (map long command-ids))])))}))
            (fn [{:keys [events commands]} {:keys [event_sequence command_id]}]
              (cond
                event_sequence
                (when-let [e (get events event_sequence)]
                  (when (scoped? (:owner_tag_key e) (:tags e))
                    (render ctx gr role {:payload-json (:payload e) :sensitive-fields (json/read-str (:s e))
                                         :private-fields (json/read-str (:p e)) :client-id (:metadata_client_id e)
                                         :event-sequence event_sequence}
                            grants context)))
                (and command_id admin?)
                (when-let [c (get commands command_id)]
                  (when (scoped? (:owner_tag_key c) (:tags c))
                    (render ctx gr role {:payload-json (:payload c) :sensitive-fields (json/read-str (:s c))
                                         :private-fields (json/read-str (:p c)) :client-id (:metadata_client_id c)
                                         :command-id command_id}
                            grants context))))))))))))

(defn blob-readable-by-token?
  "skilj's `blob_access_for_token`: an event of the token's own type
  references it with the field visible under REST's redaction (private
  fields null); a blob with a subject never, since REST never decrypts."
  [engine context id token]
  (let [ds (:ds engine)
        blob ((requiring-resolve 'skilj.blobs/blob) ds context id)
        s ((requiring-resolve 'skilj.db/schema-ident) context)
        q (requiring-resolve 'skilj.db/query-one)
        query (requiring-resolve 'skilj.db/query)
        t (q ds [(str "SELECT owner_tag_key, event_read_allowed, private_fields::text AS p FROM " s
                      ".event_types WHERE name = ?") (:event-type token)])
        private (keep #(get % "field") (json/read-str (or (:p t) "[]")))]
    (boolean
     (when (and blob (nil? (:subject blob)) (:event_read_allowed t))
       ((requiring-resolve 'skilj.blobs/readable?)
        ds context id
        ;; A page's events of the token's type in one statement (§279).
        (fn [conn page]
          (let [sequences (distinct (keep :event_sequence page))]
            (by-key :sequence
                    (when (seq sequences)
                      (query conn [(str "SELECT sequence, payload, tags::text AS tags FROM " s ".events"
                                        " WHERE sequence = ANY(?::bigint[]) AND event_type_name = ?")
                                   (into-array Long (map long sequences)) (:event-type token)])))))
        (fn [events {:keys [event_sequence]}]
          (when-let [e (and event_sequence (get events event_sequence))]
            (when (or (nil? (:scope token)) (nil? (:owner_tag_key t))
                      (some #(and (= (:owner_tag_key t) (get % "key")) (= (:scope token) (get % "value")))
                            (json/read-str (or (:tags e) "[]"))))
              (json/write-str (reduce (fn [p f]
                                        (let [[outer inner] (str/split f #"\." 2)]
                                          (cond (nil? inner) (if (contains? p outer) (assoc p outer nil) p)
                                                (and (map? (get p outer)) (contains? (get p outer) inner))
                                                (assoc-in p [outer inner] nil)
                                                :else p)))
                                      (json/read-str (:payload e)) private))))))))))

(defn- get-blob [engine request context id]
  (let [caller (blob-caller engine request)
        ds (:ds engine)
        q (requiring-resolve 'skilj.db/query-one)
        not-found #(refuse 404 "blob_not_found" "no such blob")]
    (when-not (q ds ["SELECT 1 FROM bounded_contexts WHERE name = ?" context]) (not-found))
    (when-not (if-let [role (:role caller)]
                (if-let [gr ((requiring-resolve 'skilj.access/grant) ds (:id role) context)]
                  (blob-readable-by-grant? engine context id gr role)
                  false)
                (let [token (:token caller)]
                  (when-not (and token (= :event-read (:kind token)))
                    (refuse 401 "unrecognised_credential" "no AccessToken matches this credential"))
                  (and (= :active (:status token)) (= context (:bounded-context token))
                       (blob-readable-by-token? engine context id token))))
      (not-found))
    (let [{:keys [reference stream]} (or ((requiring-resolve 'skilj.blobs/read-blob)
                                          ds (:blob-store engine) context id (:key-service engine))
                                         (not-found))]
      {:status 200
       :headers {"content-disposition" "attachment"
                 "x-content-type-options" "nosniff"
                 "content-type" (get reference "media_type")
                 "content-length" (str (get reference "size"))}
       :body stream})))

(defn- blob-route
  "The blob route `path` names, as `[methods handler]`, or nil."
  [path]
  (when-let [[_ rest] (re-matches #"/v1/blobs/(.+)" path)]
    (let [parts (str/split rest #"/" -1)]
      (cond
        (and (= 1 (count parts)) (seq (first parts)))
        {"POST" (fn [engine request] (post-blob engine request (first parts)))}
        (and (= 2 (count parts)) (every? seq parts))
        {"GET" (fn [engine request] (get-blob engine request (first parts) (second parts)))}))))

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
  (if (or (string? body) (instance? java.io.InputStream body))
    response
    (-> response
        (assoc :body (json/write-ordered body))
        (assoc-in [:headers "content-type"] "application/json"))))

(defn handler
  "The REST surface for `engine` (what `skilj.core/start!` returns), with
  GraphQL and the agent endpoint (`skilj.agent`) when it has them, as a
  function from a request map to a response map."
  [engine]
  (fn [{:keys [method path] :as request}]
    (try
      (cond
        (and (= "/graphql" path) (:identity-provider engine))
        (((requiring-resolve 'skilj.graphql/handler) engine) request)
        (agent/serves? engine path) (agent/handle engine request)
        :else
        (render
         (if-let [methods (or (routes path) (blob-route path))]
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
           {:status 404 :headers {} :body ""})))
      (finally
        (body/close-stream! request)))))

;; --- serving -----------------------------------------------------------------

(defn- ring->request
  "An http-kit (Ring) request as `handler` takes it, passing any `InputStream`
  body through unread so each route can enforce its own limit."
  [{:keys [request-method uri query-string headers body]}]
  (let [stream? (instance? java.io.InputStream body)]
    (cond-> {:method (str/upper-case (name request-method))
             :path (try (.getPath (java.net.URI. uri)) (catch Exception _ uri))
             :query query-string
             :headers headers}
      stream? (assoc :body-stream body)
      (and body (not stream?)) (assoc :body body))))

(defn start-server!
  "Serves the REST surface - and, with an identity provider, GraphQL on
  `/graphql`, subscriptions included, and with `:agent-endpoint` the agent
  endpoint on `/v1/mcp` - on http-kit. `opts`: `:port` (0 for
  any free one, the default), `:host` (default \"0.0.0.0\"), `:threads`
  (default 16). Returns `{:port .. :stop (fn [])}`."
  [engine {:keys [port host threads] :or {port 0 host "0.0.0.0" threads 16}}]
  (let [handle (handler engine)
        graphql-max (:max-request-body-bytes ((requiring-resolve 'skilj.graphql.limits/of) engine))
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
                {:ip host :port port :thread threads :legacy-return-value? false
                 ;; An upload is refused past the blob limit by the route itself.
                 ;; /graphql answers a body over its limit itself, as skilj does.
                 :max-body (int (min Integer/MAX_VALUE (max 8388608 (+ 1024 (or (:max-blob-bytes engine) 0))
                                                           (+ 1024 graphql-max))))
                 :max-ws (int (min Integer/MAX_VALUE graphql-max))})]
    {:port (hk/server-port server)
     :stop (fn [] @(hk/server-stop! server {:timeout 1000}))}))
