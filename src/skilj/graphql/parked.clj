(ns skilj.graphql.parked
  "skilj-graphql's parked delivery administration: `parkedDeliveries`,
  `discardParkedDelivery` and `retryParkedDelivery`, each delivery shown as
  skilj's `render_parked_delivery` shows it to the caller's grant."
  (:require [clojure.string :as str]
            [next.jdbc]
            [skilj.access :as access]
            [skilj.db :as db]
            [skilj.erasure :as erasure]
            [skilj.graphql :as g]
            [skilj.graphql.resolvers :as r]
            [skilj.json :as json]
            [skilj.query :as q]))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

(def ^:private columns
  "id, source, kind, identifier, access_token_id, target_bounded_context, target_command_type,
   request_json::text AS request_json, error, attempt_count, first_failed_at, last_failed_at")

(defn in-scope-sql
  "skilj's `parked_delivery_in_scope_db` as a predicate on `p`: the
  delivery's type resolves, and its owner tag (from the delivery's stored
  tags) is the scope - or the type has no owner. Parameters: the bounded
  context, then the scope."
  [schema]
  (str "COALESCE((SELECT CASE WHEN r.owner_tag_key IS NULL THEN TRUE ELSE EXISTS ("
       " SELECT 1 FROM jsonb_array_elements(p.tags) AS t WHERE t->>'key' = r.owner_tag_key"
       " AND jsonb_typeof(t->'value') = 'string' AND t->>'value' = ?::text) END"
       " FROM (SELECT"
       " CASE WHEN p.kind IN ('cross_context_route', 'deadline') AND p.target_bounded_context = ?::text THEN"
       " (SELECT ct.owner_tag_key FROM " schema ".command_types ct WHERE ct.name = p.target_command_type)"
       " WHEN p.kind = 'external_event' AND p.access_token_id IS NOT NULL AND jsonb_exists(p.request_json, 'payload') THEN"
       " (SELECT et.owner_tag_key FROM " schema ".access_tokens tok JOIN " schema ".event_types et"
       " ON et.name = tok.event_type_name WHERE tok.id = p.access_token_id AND tok.kind = 'external_event')"
       " WHEN p.kind = 'command_trigger' AND p.access_token_id IS NOT NULL AND jsonb_exists(p.request_json, 'payload') THEN"
       " (SELECT ct.owner_tag_key FROM " schema ".access_tokens tok JOIN " schema ".command_types ct"
       " ON ct.name = tok.command_type_name WHERE tok.id = p.access_token_id AND tok.kind = 'command')"
       " END AS owner_tag_key,"
       " CASE WHEN p.kind IN ('cross_context_route', 'deadline') AND p.target_bounded_context = ?::text THEN"
       " EXISTS (SELECT 1 FROM " schema ".command_types ct WHERE ct.name = p.target_command_type)"
       " WHEN p.kind = 'external_event' AND p.access_token_id IS NOT NULL AND jsonb_exists(p.request_json, 'payload') THEN"
       " EXISTS (SELECT 1 FROM " schema ".access_tokens tok JOIN " schema ".event_types et"
       " ON et.name = tok.event_type_name WHERE tok.id = p.access_token_id AND tok.kind = 'external_event')"
       " WHEN p.kind = 'command_trigger' AND p.access_token_id IS NOT NULL AND jsonb_exists(p.request_json, 'payload') THEN"
       " EXISTS (SELECT 1 FROM " schema ".access_tokens tok JOIN " schema ".command_types ct"
       " ON ct.name = tok.command_type_name WHERE tok.id = p.access_token_id AND tok.kind = 'command')"
       " ELSE FALSE END AS rule_resolved) r WHERE r.rule_resolved), FALSE)"))

(defn- scope-params [context scope] [scope context context])

(defn- delivery-payload-key [kind] (when (#{"external_event" "command_trigger"} kind) "payload"))

(defn- has-field? [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (and (map? payload)
         (if inner
           (let [o (get payload outer)] (and (map? o) (contains? o inner)))
           (contains? payload outer)))))

(defn- set-field [payload field v]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner (assoc-in payload [outer inner] v) (assoc payload outer v))))

(defn- get-field [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner (get-in payload [outer inner]) (get payload outer))))

(defn render
  "skilj's `render_parked_delivery`: the request with what the grant may not
  see nulled - a protected source redacted, sensitive fields the grant can't
  read and every private field."
  [ctx gr rules {:keys [kind request_json]}]
  (let [request (json/read-str request_json)
        protects-source (or (nil? rules) (erasure/protects-source? rules))
        r (delay (access/role (ds ctx) (:role-id gr)))]
    (cond
      (not (map? request)) (if protects-source nil request)
      :else
      (let [request (if (and (= "external_event" kind) protects-source (contains? request "sourceContent"))
                      (assoc request "sourceContent" "[redacted]")
                      request)
            k (delivery-payload-key kind)
            payload (if k (get request k ::absent) request)
            put (fn [v] (if k (assoc request k v) v))]
        (cond
          (= ::absent payload) request
          (nil? rules) (put nil)
          (not (map? payload)) (if (erasure/protects-source? rules) (put nil) request)
          :else
          (let [result (reduce (fn [p {:strs [field subject_key subject_field]}]
                                 (if-not (has-field? p field)
                                   (reduced ::null)
                                   (let [subject (some-> (get-field payload subject_field) q/scalar->string)
                                         granted (and subject
                                                      (or (:can-read-sensitive gr)
                                                          (and (= subject (:external-subject @r))
                                                               (or (nil? (:identity-subject-key @r))
                                                                   (= subject_key (:identity-subject-key @r))))))]
                                     (if granted p (set-field p field nil)))))
                               payload (:sensitive rules))
                result (if (= ::null result)
                         ::null
                         (reduce (fn [p {:strs [field]}]
                                   (if (has-field? p field) (set-field p field nil) (reduced ::null)))
                                 result (:private rules)))]
            (put (when-not (= ::null result) result))))))))

(defn- delivery-object [ctx gr d]
  (let [rules (erasure/delivery-rules (ds ctx) d)
        first-failed (db/->instant (:first_failed_at d))]
    {"id" (:id d) "source" (:source d) "kind" (str/upper-case (:kind d)) "identifier" (:identifier d)
     "accessTokenId" (:access_token_id d) "targetBoundedContext" (:target_bounded_context d)
     "targetCommandType" (:target_command_type d)
     "requestJson" (json/write-str (render ctx gr rules d))
     "error" (:error d) "attemptCount" (:attempt_count d)
     "firstFailedAt" (r/rfc3339 first-failed) "lastFailedAt" (r/rfc3339 (db/->instant (:last_failed_at d)))
     "cursor" (r/cursor first-failed (:id d))}))

(r/resolve! "parkedDeliveries"
  (fn [ctx {:strs [boundedContext after]} _]
    (let [gr (r/admin-grant! ctx boundedContext)
          cursor (when after
                   (or (r/decode-cursor after)
                       (throw (g/coded-error "invalid_cursor" (str (json/write-ordered after) " is not a parkedDeliveries cursor")))))
          s (db/schema-ident boundedContext)
          limit (max 1 (get-in ctx [:engine :max-events-per-read] 1000))
          rows (db/query (ds ctx)
                         (cond-> [(str "SELECT " columns " FROM " s ".parked_deliveries p WHERE TRUE"
                                       (when cursor " AND (p.first_failed_at, p.id) < (?, ?)")
                                       (when (:scope gr) (str " AND " (in-scope-sql s)))
                                       " ORDER BY p.first_failed_at DESC, p.id DESC LIMIT ?")]
                           cursor (into cursor)
                           (:scope gr) (into (scope-params boundedContext (:scope gr)))
                           true (conj limit)))]
      (mapv #(delivery-object ctx gr %) rows))))

(defn- visible-delivery!
  "The delivery `id`, when the grant's scope reaches it; else not found."
  [ctx gr context id]
  (let [s (db/schema-ident context)
        d (or (db/query-one (ds ctx) [(str "SELECT " columns " FROM " s ".parked_deliveries WHERE id = ?") id])
              (throw (r/not-found "ParkedDelivery" id)))]
    (when (:scope gr)
      (let [request (json/read-str (:request_json d))
            k (delivery-payload-key (:kind d))]
        (when (or (and k (not (and (map? request) (contains? request k))))
                  (not (:ok (db/query-one (ds ctx) (into [(str "SELECT " (in-scope-sql s) " AS ok FROM " s
                                                               ".parked_deliveries p WHERE p.id = ?")]
                                                         (conj (scope-params context (:scope gr)) id))))))
          (throw (r/not-found "ParkedDelivery" id)))))
    d))

(r/resolve! "discardParkedDelivery"
  (fn [ctx {:strs [boundedContext id]} _]
    (let [gr (r/admin-grant! ctx boundedContext)
          d (visible-delivery! ctx gr boundedContext id)
          shown (delivery-object ctx gr d)]
      (when (zero? (:next.jdbc/update-count
                    (first (db/execute! (ds ctx) [(str "DELETE FROM " (db/schema-ident boundedContext)
                                                       ".parked_deliveries WHERE id = ?") id]))))
        (throw (r/not-found "ParkedDelivery" id)))
      shown)))

;; --- retrying -------------------------------------------------------------------------

(defn- describe [v]
  (cond (string? v) (str "string " (json/write-ordered v))
        (boolean? v) (str "boolean `" v "`")
        (integer? v) (str "integer `" v "`")
        (number? v) (str "floating point `" v "`")
        (map? v) "map"
        (sequential? v) "sequence"
        :else "null"))

(defn- invalid-request [msg]
  (throw (ex-info msg {:skilj/error :invalid-parked-delivery-request "0" msg})))

(defn- decode-request
  "serde's reading of a stored request as skilj's redrive struct `name`:
  `required` and `optional` string fields besides the payload (any JSON)."
  [request struct-name required optional]
  (when-not (map? request)
    (invalid-request (str "invalid type: " (describe request) ", expected struct " struct-name)))
  (doseq [[k v] (sort-by key request)]
    (when (and (or (some #{k} required) (some #{k} optional)) (some? v) (not (string? v)))
      (invalid-request (str "invalid type: " (describe v) ", expected a string")))
    (when (and (some #{k} required) (nil? v))
      (invalid-request "invalid type: null, expected a string")))
  (doseq [k (cons "payload" required)]
    (when-not (contains? request k) (invalid-request (str "missing field `" k "`"))))
  request)

(defn- subject-forgotten-since?
  "skilj's `payload_subject_forgotten_since`: a subject the payload's
  sensitive fields name had its key destroyed at or after `since`."
  [ds context sensitive payload since]
  (let [fields (mapv (fn [{:strs [field subject_key subject_field]}]
                       {:field field :subject-key subject_key :subject-field subject_field})
                     sensitive)]
    (boolean
     (some (fn [[k v]]
             (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".encryption_keys WHERE subject_key = ?"
                                    " AND subject_value = ? AND status = 'destroyed' AND destroyed_at >= ?") k v since]))
           (when (and (seq fields) (map? payload))
             ((requiring-resolve 'skilj.encryption/subjects) fields payload))))))

(defn- reserved-key! [key]
  (when-let [prefix (and key (some #(when (str/starts-with? key %) %)
                                   ["skilj-cross-context-route:" "skilj-deadline:" "skilj-parked-delivery:" "skilj-approval:"]))]
    (throw (ex-info "reserved" {:skilj/error :reserved-idempotency-key-prefix :prefix prefix}))))

(defn- engine-opts [ctx context]
  (let [engine (:engine ctx)]
    {:instance-id (:instance-id engine) :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)
     :sync-projections (into {} (map (juxt :name identity)) (filter :sync (:projections (r/declared-context ctx context))))}))

(defn- definition! [ctx context command-type]
  (or (r/command-definition ctx context command-type)
      (throw (g/coded-error "no_decider_registered" "this CommandType has no decide() registered in the running process"))))

(defn- gone
  "skilj's `row_not_found`: a database error, with skilj's message for it."
  []
  (throw (g/coded-error "database_error" "a record this request needed no longer exists")))

(defn- redrive!
  "skilj-graphql's `redrive_parked_delivery`: the delivery sent again, as
  its kind sends it."
  [ctx {:keys [id kind source identifier access_token_id target_bounded_context target_command_type
               request_json first_failed_at]}]
  (let [ds (ds ctx)
        engine (:engine ctx)
        request (json/read-str request_json)]
    (case kind
      ("cross_context_route" "deadline")
      (let [ct (or (r/command-type-row ds target_bounded_context target_command_type) (gone))
            payload-json (json/write-str request)]
        (when-not (subject-forgotten-since? ds target_bounded_context (json/read-str (:sensitive_fields ct))
                                            request first_failed_at)
          (let [[client key] (if (= "deadline" kind)
                               ["deadline" (str "skilj-deadline:" identifier)]
                               ["cross-context-route"
                                (if (str/starts-with? source "cross-context-route:")
                                  (str "skilj-cross-context-route:" (subs source (count "cross-context-route:")) ":" identifier)
                                  (str "skilj-parked-delivery:" id))])]
            ((requiring-resolve 'skilj.commands/submit!)
             ds target_bounded_context target_command_type nil (definition! ctx target_bounded_context target_command_type)
             (merge (engine-opts ctx target_bounded_context)
                    {:raw-payload payload-json :client-id client :idempotency-key key
                     :slow-warnings (get-in ctx [:engine :slow-warnings])})))))

      "external_event"
      (let [token (let [t (some->> access_token_id ((requiring-resolve 'skilj.tokens/token) ds))]
                    (if (= :external-event (:kind t)) t (gone)))
            context (:bounded-context token)
            {:strs [payload sourceContent sourceContext correlationId causationId idempotencyKey]}
            (decode-request request "ExternalEventRedrive" ["sourceContent"]
                            ["sourceContext" "correlationId" "causationId" "idempotencyKey"])
            et (or (r/event-type-row ds context (:event-type token)) (gone))]
        (when-not (subject-forgotten-since? ds context (json/read-str (:sensitive_fields et)) payload first_failed_at)
          (reserved-key! idempotencyKey)
          ((requiring-resolve 'skilj.adapters/create-as!)
           ds ((requiring-resolve 'skilj.adapters/token-adapter) ds token :external-event)
           (cond-> {:payload payload :source-content sourceContent :source-context sourceContext
                    :correlation-id correlationId :causation-id causationId}
             idempotencyKey (assoc :idempotency-key idempotencyKey)
             (nil? idempotencyKey) (assoc :dedupe {:partition-key (str "skilj-parked-delivery:" id) :sequence 1}))
           (engine-opts ctx context))))

      "command_trigger"
      (let [token (let [t (some->> access_token_id ((requiring-resolve 'skilj.tokens/token) ds))]
                    (if (= :command (:kind t)) t (gone)))
            context (:bounded-context token)
            {:strs [payload correlationId causationId idempotencyKey]}
            (decode-request request "CommandTriggerRedrive" [] ["correlationId" "causationId" "idempotencyKey"])
            ct (or (r/command-type-row ds context (:command-type token)) (gone))]
        (when-not (subject-forgotten-since? ds context (json/read-str (:sensitive_fields ct)) payload first_failed_at)
          ((requiring-resolve 'skilj.adapters/check-command-token) ds token)
          (reserved-key! idempotencyKey)
          ((requiring-resolve 'skilj.commands/submit!)
           ds context (:command-type token) payload (definition! ctx context (:command-type token))
           (merge (engine-opts ctx context)
                  {:client-id (:id token) :correlation-id correlationId :causation-id causationId
                   :slow-warnings (get-in ctx [:engine :slow-warnings])
                   :idempotency-key (or idempotencyKey (str "skilj-parked-delivery:" id))
                   :authorise ((requiring-resolve 'skilj.adapters/owner-scope-check) token)})))))))

(r/resolve! "retryParkedDelivery"
  (fn [ctx {:strs [boundedContext id]} _]
    (let [gr (r/admin-grant! ctx boundedContext)
          s (db/schema-ident boundedContext)]
      (next.jdbc/with-transaction [lock (ds ctx)]
        (when-not (:locked (db/query-one lock ["SELECT pg_try_advisory_xact_lock(hashtext(?)::bigint) AS locked"
                                               (str "parked_delivery:" boundedContext ":" id)]))
          (throw (g/coded-error "ParkedDelivery_retry_in_progress"
                                (str "ParkedDelivery " (json/write-ordered id) " is already being retried"))))
        (let [d (visible-delivery! ctx gr boundedContext id)]
          (try
            (redrive! ctx d)
            (catch Exception e
              (let [[_ message] (g/error-of e)]
                (db/execute! (ds ctx) [(str "UPDATE " s ".parked_deliveries SET error = ?, attempt_count = attempt_count + 1,"
                                            " last_failed_at = ? WHERE id = ?")
                                       message (java.time.OffsetDateTime/now java.time.ZoneOffset/UTC) id]))
              (throw e)))
          (let [removed (db/query-one (ds ctx) [(str "DELETE FROM " s ".parked_deliveries WHERE id = ? RETURNING "
                                                     columns) id])]
            (delivery-object ctx gr (or removed d))))))))
